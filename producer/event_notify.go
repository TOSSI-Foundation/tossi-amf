// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	ctxt "context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/producer/callback"
)

// Namf_EventExposure Notify (TS 29.518 §5.3.2.4) for the events the AMF raises on a UE state
// change: REGISTRATION_STATE_REPORT whenever a UE's RM state is set, CONNECTIVITY_STATE_REPORT
// when its N2 connection comes or goes, and UES_IN_AREA_REPORT for an S-NSSAI area when the number
// of UEs on the slice changes (ues_in_area.go). Other event types are still reported only
// immediately, in the create response.
//
// The reports are built from the AMF's subscription, not from the copies the UEs carry: those
// exist only for the UEs present at creation, and a UE restored from the database carries the
// copies of an earlier process, whose IDs the new process hands out again. So a subscription for
// any UE, or for a group, also covers UEs that appear after it was created.
//
// A report that repeats the state last sent for the UE is not sent: a UE re-registering passes
// through Registered again. maxReports applies to each event and each UE (TS 29.518 Table
// 6.2.6.2.6-1); a subscription without options is ONE_TIME (Table 6.2.6.2.2-1), which is taken
// as one report per event and UE. A subscription for one UE ends when every event has used its
// reports. PERIODIC reporting is not implemented: such subscriptions get no reports on change.
//
// Each subscription has its own queue and sender, so a consumer that does not answer delays only
// its own reports.

const (
	eventNotifyTimeout = 10 * time.Second
	// statePruneInterval is how often the per-UE state of UEs no longer in the pool is dropped.
	statePruneInterval = time.Minute
)

// eventNotifyQueueSize bounds the reports waiting for one subscription's consumer.
var eventNotifyQueueSize = 256

// beforeNotifierCreated, when set (tests only), runs in CreateAMFEventSubscriptionProcedure after
// the immediate reports are built and before the notifier records them: the window in which a UE
// change is raised for a subscription that is stored but not yet recorded.
var beforeNotifierCreated func()

// subscriptionNotifier is the notifier's state for one AMF event subscription.
type subscriptionNotifier struct {
	id string
	// subscription is the one this state belongs to: IDs come back after a restart, and the
	// consumer's say-so must end only the subscription it was told about.
	subscription *context.AMFContextEventSubscription
	// limit is the number of reports per event and UE; 0 means no limit.
	limit    int32
	periodic bool
	// sent is the state last reported and count the reports sent, by SUPI and event type.
	sent  map[string]string
	count map[string]int32
	queue chan models.AmfEventNotification
	// stopped is closed when the subscription's sender (run) has returned.
	stopped chan struct{}
	// dropped counts the reports dropped because the queue was full (logged, never per UE).
	dropped uint64
}

type eventNotifier struct {
	// mu orders raising reports: what was last sent, the report counts and each queue move
	// together, so two state changes of one UE reach the consumer in the order they happened.
	// The subscriptions' expiry and event list, which a PATCH changes, are read and written under
	// it too.
	mu            sync.Mutex
	subscriptions map[string]*subscriptionNotifier
	lastPrune     time.Time
	send          func(ctxt.Context, string, models.AmfEventNotification) (int, string, error)
}

var notifier = &eventNotifier{
	subscriptions: map[string]*subscriptionNotifier{},
	send:          callback.SendAmfEventNotification,
}

// EnableEventNotify connects the notifier to the UEs' state changes. service/init.go calls it
// when the AMF serves namf-evts; without it no report is sent.
func EnableEventNotify() {
	context.SetUeEventHook(reportUeEvent)
}

// newSubscriptionNotifier starts the state and sender of a subscription. maxReports is the
// subscription's value as created. n.mu is held.
func (n *eventNotifier) newSubscriptionNotifier(id string, subscription *context.AMFContextEventSubscription,
	maxReports *int32,
) *subscriptionNotifier {
	state := &subscriptionNotifier{
		id: id, subscription: subscription,
		sent: map[string]string{}, count: map[string]int32{},
		queue:   make(chan models.AmfEventNotification, eventNotifyQueueSize),
		stopped: make(chan struct{}),
	}
	state.limit, state.periodic = reportLimit(subscription, maxReports)
	if old := n.subscriptions[id]; old != nil {
		close(old.queue)
	}
	n.subscriptions[id] = state
	go n.run(state, subscription.EventSubscription.GetEventNotifyUri())
	return state
}

// reportLimit is the number of reports per event and UE (0: no limit) and whether reporting is
// periodic, for a subscription and its maxReports as created.
func reportLimit(subscription *context.AMFContextEventSubscription, maxReports *int32) (int32, bool) {
	switch mode := subscription.EventSubscription.Options; {
	case mode == nil, mode.Trigger == models.AMFEVENTTRIGGER_ONE_TIME:
		return 1, false
	case mode.Trigger == models.AMFEVENTTRIGGER_PERIODIC:
		return 0, true
	case maxReports != nil:
		return *maxReports, false
	}
	return 0, false
}

// created records a new subscription and the immediate reports of its create response, so that
// they count against its reports and are not sent again as changes.
//
// The subscription is visible to reportUeEvent from the moment it is stored, before the
// immediate reports are built: a UE change in between has already been raised, with a state
// (raise) whose sender may have sent it. That state is kept, and what it sent for a UE and event
// is newer than, or the same as, the immediate report, which then counts but does not replace it.
// Replacing it would lose the change, or later suppress the UE's next one as a repeat.
func (n *eventNotifier) created(id string, subscription *context.AMFContextEventSubscription, maxReports *int32,
	immediate []models.AmfEventReport,
) {
	n.mu.Lock()
	defer n.mu.Unlock()
	state := n.subscriptions[id]
	if state == nil || state.subscription != subscription {
		state = n.newSubscriptionNotifier(id, subscription, maxReports)
	} else {
		state.limit, state.periodic = reportLimit(subscription, maxReports)
	}
	for _, report := range immediate {
		key := report.GetSupi() + "|" + string(report.Type)
		reported := reportedState(report)
		if report.Type == models.AMFEVENTTYPE_UES_IN_AREA_REPORT && len(report.AreaList) == 1 && report.AreaList[0].SNssai != nil {
			key, reported = uesInAreaKey(*report.AreaList[0].SNssai), strconv.Itoa(int(report.GetNumberOfUes()))
		}
		if report.Type == models.AMFEVENTTYPE_LOCATION_REPORT && report.Location != nil {
			// The location sent, at the subscription's granularity (location_report.go).
			if s, ok := locationState(*report.Location, locationFilters(subscription.EventSubscription.EventList)); ok {
				reported = s
			}
		}
		if _, raised := state.sent[key]; !raised {
			state.sent[key] = reported
		}
		state.count[key]++
	}
}

// forget stops the sender of a deleted subscription once its queue is drained. n.mu is held.
func (n *eventNotifier) forget(id string) {
	if state := n.subscriptions[id]; state != nil {
		delete(n.subscriptions, id)
		close(state.queue)
	}
}

// reportUeEvent is the context.UeEventHook: it raises a report of eventType for every
// subscription that covers ue and asks for that event.
func reportUeEvent(ue *context.AmfUe, eventType models.AmfEventType) {
	supi := ue.GetSupi()
	if supi == "" {
		// Not yet identified; the Registered entry reports again once it is.
		return
	}
	type ended struct {
		id           string
		subscription *context.AMFContextEventSubscription
	}
	var finished []ended
	now := time.Now().UTC()
	notifier.mu.Lock()
	context.AMF_Self().EventSubscriptions.Range(func(key, value any) bool {
		id, subscription := key.(string), value.(*context.AMFContextEventSubscription)
		done := notifier.raise(ue, supi, eventType, id, subscription, now)
		// A registration change can change the number of UEs on a slice or in a tracking area,
		// and a connectivity change can come with a new TAI (ues_in_area.go).
		if (eventType == models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT || eventType == models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT) &&
			notifier.raiseUesInArea(id, subscription, now) {
			done = true
		}
		if done {
			finished = append(finished, ended{id, subscription})
		}
		return true
	})
	notifier.prune(now)
	notifier.mu.Unlock()
	for _, f := range finished {
		terminateEventSubscription(f.id, f.subscription)
	}
}

// raise queues one report, and says whether the subscription ends with it. n.mu is held.
func (n *eventNotifier) raise(ue *context.AmfUe, supi string, eventType models.AmfEventType, id string,
	subscription *context.AMFContextEventSubscription, now time.Time,
) (finished bool) {
	eventSubscription := subscription.EventSubscription
	switch {
	case subscription.IsAnyUe:
	case subscription.IsGroupUe:
		if ue.GroupID != eventSubscription.GetGroupId() {
			return false
		}
	case eventSubscription.GetSupi() != supi:
		return false
	}
	if !slices.ContainsFunc(eventSubscription.EventList, func(e models.AmfEvent) bool { return e.Type == eventType }) {
		return false
	}
	if subscription.Expiry != nil && !now.Before(*subscription.Expiry) {
		return true
	}
	state := n.subscriptions[id]
	if state == nil || state.subscription != subscription {
		// Not created through CreateAMFEventSubscriptionProcedure (e.g. restored); no immediate
		// reports to account for.
		var maxReports *int32
		if eventSubscription.Options != nil {
			maxReports = eventSubscription.Options.MaxReports
		}
		state = n.newSubscriptionNotifier(id, subscription, maxReports)
	}
	if state.periodic {
		return false
	}

	report := buildReport(ue, supi, eventType, subscription.IsAnyUe || subscription.IsGroupUe, now)
	key := supi + "|" + string(eventType)
	reported := reportedState(report)
	if eventType == models.AMFEVENTTYPE_LOCATION_REPORT {
		// One snapshot for the report and the comparison, at the granularity the subscription asks
		// for (location_report.go); no 3GPP location yet: nothing to report.
		loc := ue.GetLocation()
		minimal, ok := minimalLocation(loc)
		if !ok {
			return false
		}
		report.SetLocation(minimal)
		if reported, ok = locationState(loc, locationFilters(eventSubscription.EventList)); !ok {
			return false
		}
	}
	if state.sent[key] == reported || (state.limit > 0 && state.count[key] >= state.limit) {
		return false
	}
	report.State.SetActive(true)
	if subscription.Expiry != nil {
		report.State.SetRemainDuration(int32(subscription.Expiry.Sub(now).Seconds()))
	}
	if state.limit > 0 {
		report.State.SetRemainReports(state.limit - state.count[key] - 1)
	}
	finished = state.limit > 0 && !subscription.IsAnyUe && !subscription.IsGroupUe &&
		usedUp(state, supi, eventSubscription.EventList, key)
	if finished {
		report.State = models.AmfEventState{Active: false}
	}
	notification := models.AmfEventNotification{ReportList: []models.AmfEventReport{report}}
	notification.SetNotifyCorrelationId(eventSubscription.GetNotifyCorrelationId())
	select {
	case state.queue <- notification:
		state.sent[key] = reported
		state.count[key]++
		return finished
	default:
		// Not recorded as sent or counted: the next change of this UE is reported. The log names
		// no subscriber (P1): the subscription, the event type and the count of drops.
		state.dropped++
		logger.EeLog.Warnf("event notification queue of subscription %s full: %s report dropped (%d dropped so far)",
			id, eventType, state.dropped)
		return false
	}
}

// usedUp says whether every event of the list has used its reports for the UE, counting the
// report about to be sent for key.
func usedUp(state *subscriptionNotifier, supi string, events []models.AmfEvent, key string) bool {
	for _, event := range events {
		k := supi + "|" + string(event.Type)
		used := state.count[k]
		if k == key {
			used++
		}
		if used < state.limit {
			return false
		}
	}
	return true
}

// buildReport is a report of the UE's current state (TS 29.518 §6.2.6.2.5).
func buildReport(ue *context.AmfUe, supi string, eventType models.AmfEventType, anyUe bool, at time.Time,
) models.AmfEventReport {
	report := models.AmfEventReport{Type: eventType, TimeStamp: at}
	report.SetSupi(supi)
	if gpsi := ue.GetGpsi(); gpsi != "" {
		report.SetGpsi(gpsi)
	}
	if anyUe {
		report.SetAnyUe(true)
	}
	accessTypes := []models.AccessType{models.ACCESSTYPE__3_GPP_ACCESS, models.ACCESSTYPE_NON_3_GPP_ACCESS}
	switch eventType {
	case models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT:
		for _, accessType := range accessTypes {
			rmInfo := models.RmInfo{RmState: models.RMSTATE_DEREGISTERED, AccessType: accessType}
			if state := ue.State[accessType]; state != nil && state.Is(context.Registered) {
				rmInfo.RmState = models.RMSTATE_REGISTERED
			}
			report.RmInfoList = append(report.RmInfoList, rmInfo)
		}
	case models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT:
		// The N2 association, not the RanUe entry: a UE restored from the database carries
		// placeholder entries for every access type (HasLiveRanConnection).
		for _, accessType := range accessTypes {
			cmInfo := models.CmInfo{CmState: models.CMSTATE_IDLE, AccessType: accessType}
			if ue.HasLiveRanConnection(accessType) {
				cmInfo.CmState = models.CMSTATE_CONNECTED
			}
			report.CmInfoList = append(report.CmInfoList, cmInfo)
		}
	}
	return report
}

// reportedState is what a report says about the UE, the part compared to what was last sent.
// The lists are sorted: the AMF's own reports (NewAmfEventReport) build rmInfoList by ranging a
// map, and the immediate reports are recorded as sent.
func reportedState(report models.AmfEventReport) string {
	rmInfos := slices.SortedFunc(slices.Values(report.RmInfoList), func(a, b models.RmInfo) int {
		return strings.Compare(string(a.AccessType), string(b.AccessType))
	})
	cmInfos := slices.SortedFunc(slices.Values(report.CmInfoList), func(a, b models.CmInfo) int {
		return strings.Compare(string(a.AccessType), string(b.AccessType))
	})
	state, err := json.Marshal(struct {
		RmInfoList []models.RmInfo `json:"rmInfoList,omitempty"`
		CmInfoList []models.CmInfo `json:"cmInfoList,omitempty"`
	}{rmInfos, cmInfos})
	if err != nil {
		return ""
	}
	return string(state)
}

// prune drops, at most once a statePruneInterval, the per-UE state of UEs no longer in the pool.
// n.mu is held.
func (n *eventNotifier) prune(now time.Time) {
	if now.Sub(n.lastPrune) < statePruneInterval {
		return
	}
	n.lastPrune = now
	pooled := map[string]bool{}
	context.AMF_Self().UePool.Range(func(_, value any) bool {
		pooled[value.(*context.AmfUe).GetSupi()] = true
		return true
	})
	for _, state := range n.subscriptions {
		for key := range state.sent {
			if strings.HasPrefix(key, uesInAreaKeyPrefix) {
				continue // the subscription's, not a UE's
			}
			if supi, _, _ := strings.Cut(key, "|"); !pooled[supi] {
				delete(state.sent, key)
				delete(state.count, key)
			}
		}
	}
}

// run sends a subscription's reports in order until it is deleted and its queue drained.
func (n *eventNotifier) run(state *subscriptionNotifier, notifyURI string) {
	defer close(state.stopped)
	for notification := range state.queue {
		ctx, cancel := ctxt.WithTimeout(ctxt.Background(), eventNotifyTimeout)
		status, cause, err := n.send(ctx, notifyURI, notification)
		cancel()
		switch {
		case err != nil:
			logger.EeLog.Warnw("Event notification for subscription to failed", "id", state.id, "notify_uri", notifyURI, "error", err)
		case status == http.StatusNotFound || (status == http.StatusBadRequest && cause == "RESOURCE_CONTEXT_NOT_FOUND"):
			// TS 29.518 §5.3.2.4.1: the consumer no longer knows the subscription.
			logger.EeLog.Infow("Consumer answered to a notification, terminating event subscription", "status", status, "cause", cause, "id", state.id)
			terminateEventSubscription(state.id, state.subscription)
		case status >= http.StatusMultipleChoices:
			logger.EeLog.Warnw("Event notification for subscription to answered", "id", state.id, "notify_uri", notifyURI, "status", status, "cause", cause)
		}
	}
}

// terminateEventSubscription deletes subscription, unless its ID has meanwhile been deleted
// and given to another.
func terminateEventSubscription(id string, subscription *context.AMFContextEventSubscription) {
	if current, ok := context.AMF_Self().FindEventSubscription(id); !ok || current != subscription {
		return
	}
	if problem := DeleteAMFEventSubscriptionProcedure(id); problem != nil {
		logger.EeLog.Debugw("Terminating event subscription", "id", id, "detail", problem.GetDetail())
	}
}

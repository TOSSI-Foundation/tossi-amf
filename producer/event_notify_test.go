// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/google/uuid"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/gmm"
)

// consumerNfID is the NF instance ID of the subscribing consumer (the NWDAF) in every test.
const consumerNfID = "8ac0f7c0-0000-4000-8000-000000000001"

// The consumer side of Namf_EventExposure Notify is an httptest server: what is under test is
// what the AMF sends and how it treats the answer. SUPIs are synthetic (test PLMN 001/01).

type notifySink struct {
	srv *httptest.Server

	mu       sync.Mutex
	status   int
	body     string
	hold     chan struct{} // when set, each answer waits for it to be closed
	received []models.AmfEventNotification
	paths    []string
	arrived  chan struct{}
}

func newNotifySink(t *testing.T) *notifySink {
	t.Helper()
	s := &notifySink{status: http.StatusNoContent, arrived: make(chan struct{}, 64)}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read notification: %v", err)
		}
		var n models.AmfEventNotification
		if err := json.Unmarshal(raw, &n); err != nil {
			t.Errorf("notification body %s: %v", raw, err)
		}
		s.mu.Lock()
		s.received = append(s.received, n)
		s.paths = append(s.paths, r.URL.Path)
		status, body, hold := s.status, s.body, s.hold
		s.mu.Unlock()
		if hold != nil {
			s.arrived <- struct{}{}
			<-hold
		}
		if body != "" {
			w.Header().Set("Content-Type", "application/problem+json")
		}
		w.WriteHeader(status)
		if _, err := io.WriteString(w, body); err != nil {
			t.Errorf("write answer: %v", err)
		}
		if hold == nil {
			s.arrived <- struct{}{}
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *notifySink) answer(status int, body string) {
	s.mu.Lock()
	s.status, s.body = status, body
	s.mu.Unlock()
}

// next waits for the next notification.
func (s *notifySink) next(t *testing.T) models.AmfEventNotification {
	t.Helper()
	select {
	case <-s.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no notification arrived")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.received[len(s.received)-1]
}

func (s *notifySink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.received)
}

// The UEs report to the notifier as service/init.go wires it.
func init() { EnableEventNotify() }

type subscribeOpts struct {
	noOptions  bool // no options: ONE_TIME (TS 29.518 Table 6.2.6.2.2-1)
	immediate  bool // immediateFlag on every event
	anyUe      bool
	supi       string
	trigger    models.AmfEventTrigger
	maxReports *int32
	expiry     time.Time
}

func subscribe(t *testing.T, sink *notifySink, corr string, events []models.AmfEventType, o subscribeOpts) string {
	t.Helper()
	list := make([]models.AmfEvent, len(events))
	for i, e := range events {
		list[i] = models.AmfEvent{Type: e}
		if o.immediate {
			list[i].SetImmediateFlag(true)
		}
	}
	subscription := models.AmfEventSubscription{
		EventList:           list,
		EventNotifyUri:      sink.srv.URL + "/nnwdaf-callback/v1/amf-events/" + corr,
		NotifyCorrelationId: corr,
		NfId:                consumerNfID,
	}
	if o.anyUe {
		subscription.SetAnyUE(true)
	} else {
		subscription.SetSupi(o.supi)
	}
	trigger := o.trigger
	if trigger == "" {
		trigger = models.AMFEVENTTRIGGER_CONTINUOUS
	}
	mode := models.NewAmfEventMode(trigger)
	mode.MaxReports = o.maxReports
	if !o.expiry.IsZero() {
		mode.SetExpiry(o.expiry)
	}
	if !o.noOptions {
		subscription.Options = mode
	}
	created, problem := CreateAMFEventSubscriptionProcedure(models.AmfCreateEventSubscription{Subscription: subscription})
	if problem != nil {
		t.Fatalf("creating the subscription: %+v", problem)
	}
	id := created.GetSubscriptionId()
	t.Cleanup(func() { _ = DeleteAMFEventSubscriptionProcedure(id) })
	return id
}

func pooledUe(t *testing.T, supi string) *context.AmfUe {
	t.Helper()
	ue := context.AMF_Self().NewAmfUe(supi)
	t.Cleanup(func() { context.AMF_Self().UePool.Delete(supi) })
	return ue
}

// setRegistered moves the 3GPP access of ue to state and raises what gmm raises on entry.
func setRegistered(ue *context.AmfUe, state bool) {
	if state {
		ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Registered)
	} else {
		ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Deregistered)
	}
	context.ReportUeEvent(ue, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)
}

func rmState(t *testing.T, report models.AmfEventReport) models.RmState {
	t.Helper()
	for _, rm := range report.RmInfoList {
		if rm.AccessType == models.ACCESSTYPE__3_GPP_ACCESS {
			return rm.RmState
		}
	}
	t.Fatalf("no 3GPP rmInfo in %+v", report.RmInfoList)
	return ""
}

func cmState(t *testing.T, report models.AmfEventReport) models.CmState {
	t.Helper()
	for _, cm := range report.CmInfoList {
		if cm.AccessType == models.ACCESSTYPE__3_GPP_ACCESS {
			return cm.CmState
		}
	}
	t.Fatalf("no 3GPP cmInfo in %+v", report.CmInfoList)
	return ""
}

// An any-UE subscription reports registration changes of a UE that appeared after it was
// created, once per change, with the subscription's correlation ID and remaining duration.
func TestNotifyRegistrationStateOfLaterUe(t *testing.T) {
	sink := newNotifySink(t)
	subscribe(t, sink, "corr-rm-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{anyUe: true, expiry: time.Now().Add(time.Hour)})
	supi := "imsi-001010000000101"
	ue := pooledUe(t, supi)

	before := time.Now().UTC().Add(-time.Second)
	setRegistered(ue, true)
	n := sink.next(t)
	if n.GetNotifyCorrelationId() != "corr-rm-1" || len(n.ReportList) != 1 {
		t.Fatalf("notification %+v", n)
	}
	if got := sink.paths[0]; got != "/nnwdaf-callback/v1/amf-events/corr-rm-1" {
		t.Errorf("posted to %s, want the eventNotifyUri", got)
	}
	report := n.ReportList[0]
	if report.Type != models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT || report.GetSupi() != supi || !report.GetAnyUe() {
		t.Errorf("report %+v", report)
	}
	if rmState(t, report) != models.RMSTATE_REGISTERED {
		t.Errorf("rmInfoList %+v, want 3GPP REGISTERED", report.RmInfoList)
	}
	if report.TimeStamp.Before(before) {
		t.Errorf("timeStamp %v is not the time of the event", report.TimeStamp)
	}
	if !report.State.Active || report.State.GetRemainDuration() <= 0 || report.State.GetRemainDuration() > 3600 {
		t.Errorf("state %+v, want active with the remaining duration", report.State)
	}

	// Re-registration passes through Registered again; nothing changed, nothing is sent.
	setRegistered(ue, true)
	setRegistered(ue, false)
	n = sink.next(t)
	if rmState(t, n.ReportList[0]) != models.RMSTATE_DEREGISTERED {
		t.Errorf("second report %+v, want DEREGISTERED", n.ReportList[0].RmInfoList)
	}
	if got := sink.count(); got != 2 {
		t.Errorf("%d notifications, want 2: the repeated Registered was sent", got)
	}
}

// CONNECTIVITY_STATE_REPORT follows the UE's N2 connection: attaching a RanUe is CM-CONNECTED,
// removing it CM-IDLE.
func TestNotifyConnectivityStateOnN2(t *testing.T) {
	sink := newNotifySink(t)
	subscribe(t, sink, "corr-cm-1", []models.AmfEventType{models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT},
		subscribeOpts{anyUe: true})
	ue := pooledUe(t, "imsi-001010000000102")

	ranUe := liveRanUe(t, 7)
	ue.AttachRanUe(ranUe)
	if got := cmState(t, sink.next(t).ReportList[0]); got != models.CMSTATE_CONNECTED {
		t.Errorf("after attach: %s, want CONNECTED", got)
	}
	if err := ranUe.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if got := cmState(t, sink.next(t).ReportList[0]); got != models.CMSTATE_IDLE {
		t.Errorf("after release: %s, want IDLE", got)
	}
}

// TS 29.518 §5.3.2.4.1: 404, or 400 RESOURCE_CONTEXT_NOT_FOUND, from the consumer ends the
// subscription. Other errors do not.
func TestNotifyConsumerGoneTerminatesSubscription(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		terminate bool
	}{
		{"404", http.StatusNotFound, `{"status":404,"cause":"SUBSCRIPTION_NOT_FOUND"}`, true},
		{"400 RESOURCE_CONTEXT_NOT_FOUND", http.StatusBadRequest, `{"status":400,"cause":"RESOURCE_CONTEXT_NOT_FOUND"}`, true},
		{"400 other cause", http.StatusBadRequest, `{"status":400,"cause":"MANDATORY_IE_INCORRECT"}`, false},
		{"500", http.StatusInternalServerError, `{"status":500,"cause":"SYSTEM_FAILURE"}`, false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := newNotifySink(t)
			sink.answer(tc.status, tc.body)
			id := subscribe(t, sink, fmt.Sprintf("corr-gone-%d", i),
				[]models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT}, subscribeOpts{anyUe: true})
			ue := pooledUe(t, fmt.Sprintf("imsi-00101000000020%d", i))
			setRegistered(ue, true)
			sink.next(t)

			deadline := time.Now().Add(2 * time.Second)
			for {
				_, exists := context.AMF_Self().FindEventSubscription(id)
				if !tc.terminate {
					// The answer is handled after it is sent; give it the time a termination takes.
					time.Sleep(200 * time.Millisecond)
					if _, exists = context.AMF_Self().FindEventSubscription(id); !exists {
						t.Fatal("subscription terminated")
					}
					return
				}
				if !exists {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("subscription still exists")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// maxReports applies to each event and each UE (TS 29.518 Table 6.2.6.2.6-1): a UE that used its
// reports for an event gets no more for it, its other events and other UEs still report, and a
// subscription for any UE stays.
func TestNotifyMaxReportsPerUeAndEvent(t *testing.T) {
	sink := newNotifySink(t)
	one := int32(1)
	id := subscribe(t, sink, "corr-max-1",
		[]models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT, models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT},
		subscribeOpts{anyUe: true, maxReports: &one})
	first, second := pooledUe(t, "imsi-001010000000301"), pooledUe(t, "imsi-001010000000302")

	setRegistered(first, true)
	if s := sink.next(t).ReportList[0].State; !s.Active || s.GetRemainReports() != 0 {
		t.Errorf("state %+v, want active with no report left for this event and UE", s)
	}
	first.AttachRanUe(liveRanUe(t, 31))
	if r := sink.next(t).ReportList[0]; r.Type != models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT {
		t.Errorf("report %+v, want the UE's connectivity: its own budget", r)
	}
	setRegistered(first, false) // used up for this UE
	setRegistered(second, true)
	if r := sink.next(t).ReportList[0]; r.GetSupi() != second.Supi {
		t.Errorf("report %+v, want the other UE's", r)
	}
	sink.quiet(t, 3)
	if _, exists := context.AMF_Self().FindEventSubscription(id); !exists {
		t.Error("a subscription for any UE ended on one UE's budget")
	}
}

// For one UE, the subscription ends when every event has used its reports, and the last report
// says so. Without options the trigger is ONE_TIME (TS 29.518 Table 6.2.6.2.2-1).
func TestNotifyOneTimeWithoutOptions(t *testing.T) {
	sink := newNotifySink(t)
	ue := pooledUe(t, "imsi-001010000000303")
	id := subscribe(t, sink, "corr-once-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{supi: ue.Supi, noOptions: true})
	setRegistered(ue, true)
	if s := sink.next(t).ReportList[0].State; s.Active {
		t.Errorf("state %+v, want inactive: the only report", s)
	}
	if _, exists := context.AMF_Self().FindEventSubscription(id); exists {
		t.Error("ONE_TIME subscription outlived its report")
	}
	setRegistered(ue, false)
	sink.quiet(t, 1)
}

// The immediate report in the create response counts as sent: an unchanged state is not
// reported again.
func TestNotifyImmediateReportNotRepeated(t *testing.T) {
	sink := newNotifySink(t)
	ue := pooledUe(t, "imsi-001010000000304")
	ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Registered)
	subscribe(t, sink, "corr-imm-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{anyUe: true, immediate: true})
	setRegistered(ue, true) // a re-registration
	setRegistered(ue, false)
	if got := rmState(t, sink.next(t).ReportList[0]); got != models.RMSTATE_DEREGISTERED {
		t.Errorf("first notification %s, want the change to DEREGISTERED", got)
	}
	sink.quiet(t, 1)
}

// A network-initiated deregistration of an idle UE sets the state without the FSM
// (NetworkInitiatedDeregistrationProcedure → SetDeregisteredState); it is reported.
func TestNotifyNetworkInitiatedDeregistration(t *testing.T) {
	sink := newNotifySink(t)
	subscribe(t, sink, "corr-nwdereg-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{anyUe: true})
	ue := pooledUe(t, "imsi-001010000000305")
	setRegistered(ue, true)
	sink.next(t)
	gmm.SetDeregisteredState(ue, nasMessage.AccessType3GPP)
	if got := rmState(t, sink.next(t).ReportList[0]); got != models.RMSTATE_DEREGISTERED {
		t.Errorf("after SetDeregisteredState: %s, want DEREGISTERED", got)
	}
}

// A UE restored from the database carries placeholder RanUe entries without an N2 association;
// it is not CM-CONNECTED, and its first real N2 connection is reported.
func TestNotifyRestoredUeConnects(t *testing.T) {
	sink := newNotifySink(t)
	subscribe(t, sink, "corr-restored-1", []models.AmfEventType{models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT},
		subscribeOpts{anyUe: true})
	ue := pooledUe(t, "imsi-001010000000306")
	ue.RanUe[models.ACCESSTYPE__3_GPP_ACCESS] = &context.RanUe{} // as UnmarshalJSON leaves it
	ue.AttachRanUe(liveRanUe(t, 36))
	if got := cmState(t, sink.next(t).ReportList[0]); got != models.CMSTATE_CONNECTED {
		t.Errorf("after the first real attach: %s, want CONNECTED", got)
	}
}

// Each subscription has its own sender: a consumer that does not answer holds up only its own
// reports. PERIODIC subscriptions get no reports on change.
func TestNotifySlowConsumerIsolated(t *testing.T) {
	stuck, healthy, periodic := newNotifySink(t), newNotifySink(t), newNotifySink(t)
	stuck.hold = make(chan struct{})
	t.Cleanup(func() { close(stuck.hold) })
	for i, sink := range []*notifySink{stuck, healthy} {
		subscribe(t, sink, fmt.Sprintf("corr-slow-%d", i), []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
			subscribeOpts{anyUe: true})
	}
	subscribe(t, periodic, "corr-periodic-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{anyUe: true, trigger: models.AMFEVENTTRIGGER_PERIODIC})
	first, second := pooledUe(t, "imsi-001010000000307"), pooledUe(t, "imsi-001010000000308")
	setRegistered(first, true)
	setRegistered(second, true)
	healthy.next(t)
	healthy.next(t)
	periodic.quiet(t, 0)
}

// An expired subscription sends nothing more and is removed. The expiry is the subscription's,
// as an update leaves it, not the one the UE was given.
func TestNotifyAfterExpiry(t *testing.T) {
	sink := newNotifySink(t)
	id := subscribe(t, sink, "corr-exp-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{anyUe: true, expiry: time.Now().Add(time.Hour)})
	items := []models.AmfUpdateEventOptionItem{*models.NewAmfUpdateEventOptionItem("replace", "/options/expiry",
		time.Now().Add(-time.Minute))}
	if _, problem := ModifyAMFEventSubscriptionProcedure(id,
		models.ArrayOfAmfUpdateEventOptionItemAsModifySubscriptionRequest(&items)); problem != nil {
		t.Fatalf("updating the expiry: %+v", problem)
	}
	ue := pooledUe(t, "imsi-001010000000401")
	setRegistered(ue, true)
	time.Sleep(200 * time.Millisecond)
	if got := sink.count(); got != 0 {
		t.Errorf("%d notifications after expiry", got)
	}
	if _, exists := context.AMF_Self().FindEventSubscription(id); exists {
		t.Error("expired subscription was not removed")
	}
}

// A subscription for one UE reports that UE only, and only the events it lists.
func TestNotifyOnlyWhatWasSubscribed(t *testing.T) {
	sink := newNotifySink(t)
	target := pooledUe(t, "imsi-001010000000501")
	other := pooledUe(t, "imsi-001010000000502")
	subscribe(t, sink, "corr-one-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{supi: target.Supi})

	setRegistered(other, true)
	context.ReportUeEvent(target, models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT)
	setRegistered(target, true)
	n := sink.next(t)
	if n.ReportList[0].GetSupi() != target.Supi || n.ReportList[0].GetAnyUe() {
		t.Errorf("report %+v, want the subscribed UE", n.ReportList[0])
	}
	if got := sink.count(); got != 1 {
		t.Errorf("%d notifications, want 1", got)
	}
}

// Updates of a subscription and the reports raised for it run on different goroutines: the
// expiry and the event list a PATCH changes are what the notifier reads. Run with -race.
func TestNotifyConcurrentWithUpdates(t *testing.T) {
	sink := newNotifySink(t)
	id := subscribe(t, sink, "corr-race-1",
		[]models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT, models.AMFEVENTTYPE_LOCATION_REPORT},
		subscribeOpts{anyUe: true, expiry: time.Now().Add(time.Hour)})
	ue := pooledUe(t, "imsi-001010000000701")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 50 {
			items := []models.AmfUpdateEventOptionItem{*models.NewAmfUpdateEventOptionItem("replace", "/options/expiry",
				time.Now().Add(time.Hour+time.Duration(i)*time.Second))}
			if _, problem := ModifyAMFEventSubscriptionProcedure(id,
				models.ArrayOfAmfUpdateEventOptionItemAsModifySubscriptionRequest(&items)); problem != nil {
				t.Errorf("update: %+v", problem)
				return
			}
			replacement := models.AmfEvent{Type: models.AMFEVENTTYPE_LOCATION_REPORT}
			if _, problem := ModifyAMFEventSubscriptionProcedure(id,
				newEventListPatchRequest("replace", "/eventList/1", &replacement)); problem != nil {
				t.Errorf("event list update: %+v", problem)
				return
			}
		}
	}()
	for i := range 50 {
		setRegistered(ue, i%2 == 0)
	}
	wg.Wait()
	for range 50 {
		sink.next(t)
	}
}

// liveRanUe is a RanUe on an N2 association: a connection the AMF would send on.
func liveRanUe(t *testing.T, id int64) *context.RanUe {
	t.Helper()
	ran := context.NewAmfRanDefault()
	ran.AnType = models.ACCESSTYPE__3_GPP_ACCESS
	conn, peer := net.Pipe()
	t.Cleanup(func() {
		_ = conn.Close()
		_ = peer.Close()
	})
	ran.Conn = conn
	ranUe, err := ran.NewRanUe(id)
	if err != nil {
		t.Fatalf("NewRanUe: %v", err)
	}
	return ranUe
}

// quiet waits long enough for a queued notification to have been delivered.
func (s *notifySink) quiet(t *testing.T, want int) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	if got := s.count(); got != want {
		t.Fatalf("%d notifications, want %d", got, want)
	}
}

// An update of the expiry is answered with the new expiry, and so is the next update: the
// v3.3.2 AMF kept answering the expiry the subscription was created with, which made a consumer
// renew in a loop and re-subscribe at the old expiry, leaving the first subscription behind.
func TestModifyExpiryAnswered(t *testing.T) {
	sink := newNotifySink(t)
	id := subscribe(t, sink, "corr-renew-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{anyUe: true, expiry: time.Now().Add(time.Hour)})
	for _, ahead := range []time.Duration{2 * time.Hour, 3 * time.Hour} {
		expiry := time.Now().Add(ahead).UTC().Truncate(time.Second)
		items := []models.AmfUpdateEventOptionItem{*models.NewAmfUpdateEventOptionItem("replace", "/options/expiry", expiry)}
		updated, problem := ModifyAMFEventSubscriptionProcedure(id,
			models.ArrayOfAmfUpdateEventOptionItemAsModifySubscriptionRequest(&items))
		if problem != nil {
			t.Fatalf("update: %+v", problem)
		}
		options := updated.Subscription.Options
		if options == nil || options.Expiry == nil || !options.Expiry.Equal(expiry) ||
			options.Trigger != models.AMFEVENTTRIGGER_CONTINUOUS {
			t.Errorf("answered options %+v, want CONTINUOUS until %s", options, expiry)
		}
	}
}

// drain consumes the sink's arrival signals, for tests that do not wait for each notification.
func (s *notifySink) drain(t *testing.T) {
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case <-s.arrived:
			case <-done:
				return
			}
		}
	}()
}

// Subscribe, modify and unsubscribe run concurrently with UE events (run with -race): no two
// live subscriptions share an ID, every modify and delete finds its subscription, nothing is
// left afterwards, and an event after the deletions is reported to nobody.
func TestEventSubscriptionConcurrentLifecycle(t *testing.T) {
	sink := newNotifySink(t)
	sink.drain(t)
	ue := pooledUe(t, "imsi-001010000000801")
	var (
		mu   sync.Mutex
		live = map[string]bool{}
		all  []string
		wg   sync.WaitGroup
	)
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 25 {
				corr := fmt.Sprintf("corr-life-%d-%d", g, i)
				subscription := models.AmfEventSubscription{
					EventList:           []models.AmfEvent{{Type: models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT}},
					EventNotifyUri:      sink.srv.URL + "/nnwdaf-callback/v1/amf-events/" + corr,
					NotifyCorrelationId: corr,
					NfId:                consumerNfID,
				}
				subscription.SetAnyUE(true)
				mode := models.NewAmfEventMode(models.AMFEVENTTRIGGER_CONTINUOUS)
				mode.SetExpiry(time.Now().Add(time.Hour))
				subscription.Options = mode
				created, problem := CreateAMFEventSubscriptionProcedure(models.AmfCreateEventSubscription{Subscription: subscription})
				if problem != nil {
					t.Errorf("create: %+v", problem)
					return
				}
				id := created.GetSubscriptionId()
				mu.Lock()
				if live[id] {
					t.Errorf("subscription ID %s given to two live subscriptions", id)
				}
				live[id] = true
				all = append(all, id)
				mu.Unlock()
				items := []models.AmfUpdateEventOptionItem{*models.NewAmfUpdateEventOptionItem("replace", "/options/expiry",
					time.Now().Add(2*time.Hour))}
				if _, problem := ModifyAMFEventSubscriptionProcedure(id,
					models.ArrayOfAmfUpdateEventOptionItemAsModifySubscriptionRequest(&items)); problem != nil {
					t.Errorf("modify %s: %+v", id, problem)
				}
				// Under mu: the ID may be given out again as soon as the delete frees it, and the
				// creator checks it only once it is no longer live here.
				mu.Lock()
				if problem := DeleteAMFEventSubscriptionProcedure(id); problem != nil {
					t.Errorf("delete %s: %+v", id, problem)
				}
				delete(live, id)
				mu.Unlock()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 100 {
			setRegistered(ue, i%2 == 0)
		}
	}()
	wg.Wait()
	for _, id := range all {
		if _, ok := context.AMF_Self().FindEventSubscription(id); ok {
			t.Errorf("subscription %s left after its delete", id)
		}
	}
	// Reports queued before the deletes are still sent (the queue is drained), so a later report
	// is told apart by its UE: one that had no event before.
	later := pooledUe(t, "imsi-001010000000802")
	setRegistered(later, true)
	setRegistered(later, false)
	time.Sleep(500 * time.Millisecond)
	if n := sink.reportsFor("imsi-001010000000802"); n != 0 {
		t.Errorf("%d reports of an event after every subscription was deleted", n)
	}
}

// reportsFor counts the received reports about supi.
func (s *notifySink) reportsFor(supi string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, notification := range s.received {
		for _, report := range notification.ReportList {
			if report.GetSupi() == supi {
				n++
			}
		}
	}
	return n
}

// Subscription IDs are never given out twice, so a consumer's late DELETE (or PATCH) for a
// subscription that ended cannot reach a newer one, of any consumer. The v3.3.2 generator freed
// the integer at delete and started again at 1 after a restart.
func TestSubscriptionIDNotReused(t *testing.T) {
	sink := newNotifySink(t)
	first := subscribe(t, sink, "corr-id-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{anyUe: true, expiry: time.Now().Add(time.Hour)})
	if _, err := uuid.Parse(first); err != nil {
		t.Errorf("subscription ID %q is not a UUID: %v", first, err)
	}
	if problem := DeleteAMFEventSubscriptionProcedure(first); problem != nil {
		t.Fatalf("delete: %+v", problem)
	}
	second := subscribe(t, sink, "corr-id-2", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{anyUe: true, expiry: time.Now().Add(time.Hour)})
	if second == first {
		t.Fatalf("ID %s given out again after its delete", first)
	}
	// The first holder's late DELETE: 404, and the newer subscription stays.
	if problem := DeleteAMFEventSubscriptionProcedure(first); problem == nil || problem.GetStatus() != http.StatusNotFound {
		t.Errorf("late delete answered %+v, want 404", problem)
	}
	if _, ok := context.AMF_Self().FindEventSubscription(second); !ok {
		t.Error("the late delete removed the newer subscription")
	}
}

// A UE change raised while the subscription is being created, after its immediate report was
// built, is sent, and the UE's next change is not suppressed as a repeat of the stale immediate
// report (agent review EE-1, 2026-10-22).
func TestNotifyChangeDuringCreate(t *testing.T) {
	sink := newNotifySink(t)
	ue := pooledUe(t, "imsi-001010000000320")
	ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Registered)
	beforeNotifierCreated = func() { setRegistered(ue, false) }
	t.Cleanup(func() { beforeNotifierCreated = nil })
	subscribe(t, sink, "corr-race-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{anyUe: true, immediate: true})
	beforeNotifierCreated = nil
	if got := rmState(t, sink.next(t).ReportList[0]); got != models.RMSTATE_DEREGISTERED {
		t.Fatalf("change during create notified %s, want DEREGISTERED", got)
	}
	setRegistered(ue, true)
	if got := rmState(t, sink.next(t).ReportList[0]); got != models.RMSTATE_REGISTERED {
		t.Errorf("next change notified %s, want REGISTERED", got)
	}
	sink.quiet(t, 2)
}

// createImmediate creates a subscription with immediate reports for one registered UE and
// returns the create response.
func createImmediate(t *testing.T, sink *notifySink, ue *context.AmfUe, corr string, mode *models.AmfEventMode) *models.AmfCreatedEventSubscription {
	t.Helper()
	ev := models.AmfEvent{Type: models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT}
	ev.SetImmediateFlag(true)
	subscription := models.AmfEventSubscription{
		EventList:           []models.AmfEvent{ev},
		EventNotifyUri:      sink.srv.URL + "/nnwdaf-callback/v1/amf-events/" + corr,
		NotifyCorrelationId: corr,
		NfId:                consumerNfID,
		Options:             mode,
	}
	subscription.SetSupi(ue.Supi)
	created, problem := CreateAMFEventSubscriptionProcedure(models.AmfCreateEventSubscription{Subscription: subscription})
	if problem != nil {
		t.Fatalf("creating the subscription: %+v", problem)
	}
	t.Cleanup(func() { _ = DeleteAMFEventSubscriptionProcedure(created.GetSubscriptionId()) })
	if created.ReportList == nil || len(created.ReportList) != 1 {
		t.Fatalf("immediate reports %+v, want one", created.ReportList)
	}
	return created
}

// M-AMF-1: the immediate report's state follows the subscription's options (TS 29.518
// AmfEventState): the UE's copy of the subscription carries them. Without them every
// immediate report said active, with no remaining duration, whatever the trigger.
func TestImmediateReportStateFollowsOptions(t *testing.T) {
	sink := newNotifySink(t)
	sink.drain(t)

	t.Run("CONTINUOUS with expiry: active, remaining duration", func(t *testing.T) {
		ue := pooledUe(t, "imsi-001010000000390")
		ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Registered)
		mode := models.NewAmfEventMode(models.AMFEVENTTRIGGER_CONTINUOUS)
		mode.SetExpiry(time.Now().Add(time.Hour))
		state := createImmediate(t, sink, ue, "corr-opt-1", mode).ReportList[0].State
		if !state.Active || state.RemainDuration == nil || *state.RemainDuration < 3500 || *state.RemainDuration > 3600 {
			t.Errorf("state %+v, want active with about 3600 s remaining", state)
		}
	})

	t.Run("ONE_TIME: the immediate report is the only one", func(t *testing.T) {
		ue := pooledUe(t, "imsi-001010000000391")
		ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Registered)
		created := createImmediate(t, sink, ue, "corr-opt-2", models.NewAmfEventMode(models.AMFEVENTTRIGGER_ONE_TIME))
		if created.ReportList[0].State.Active {
			t.Errorf("state %+v, want inactive", created.ReportList[0].State)
		}
		if _, ok := ue.GetEventSubscription(created.GetSubscriptionId()); ok {
			t.Error("the UE keeps a ONE_TIME subscription after its only report")
		}
	})

	t.Run("CONTINUOUS, maxReports 1: used up by the immediate report", func(t *testing.T) {
		ue := pooledUe(t, "imsi-001010000000392")
		ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Registered)
		mode := models.NewAmfEventMode(models.AMFEVENTTRIGGER_CONTINUOUS)
		one := int32(1)
		mode.MaxReports = &one
		created := createImmediate(t, sink, ue, "corr-opt-3", mode)
		if created.ReportList[0].State.Active {
			t.Errorf("state %+v, want inactive: maxReports used up", created.ReportList[0].State)
		}
	})

	t.Run("no options: active (unchanged)", func(t *testing.T) {
		ue := pooledUe(t, "imsi-001010000000393")
		ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Registered)
		if state := createImmediate(t, sink, ue, "corr-opt-4", nil).ReportList[0].State; !state.Active || state.RemainDuration != nil {
			t.Errorf("state %+v, want active, no remaining duration", state)
		}
	})
}

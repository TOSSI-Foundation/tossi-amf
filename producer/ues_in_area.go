// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

// UES_IN_AREA_REPORT: the number of UEs served by the AMF in an area of interest, for two kinds of
// AmfEventArea (TS 29.518 Table 6.2.6.2.16-1):
//   - an S-NSSAI area (sNssai only): the UEs registered on an access whose Allowed NSSAI for that
//     access holds the S-NSSAI (TS 23.288 Table 6.3.2-1, "Number of UEs served by the AMF ... per
//     S-NSSAI");
//   - a tracking area list (presenceInfo with trackingAreaList only): the UEs registered on 3GPP
//     access whose last known TAI is in the list (TS 23.288 Table 6.6.2-2, "Number of UEs in an
//     Area of Interest", the input of Network Performance analytics).
//
// Reports carry numberOfUes and the area, and never a UE identity (Table 6.2.6.2.5-1 NOTE 1).
// Served for any UE only. The immediate report gives the number at creation; then a report is
// sent whenever the number changes (a UE registers, deregisters, or, for a tracking area list, is
// seen in another TA at a registration or connectivity change), under the subscription's
// maxReports and expiry like the other events. PERIODIC reporting is not implemented, as for the
// other events. Other areas (presence reporting area IDs, cell or RAN node lists, LADN, NSI ID)
// are not served.

// uesInAreaKeyPrefix marks, in a subscription's sent and count maps, the entries of
// UES_IN_AREA_REPORT, which belong to the subscription rather than to a UE.
const uesInAreaKeyPrefix = "ues-in-area|"

// ueArea is the area of a UES_IN_AREA_REPORT event: its key in the sent and count maps, and how
// to count the UEs in it.
type ueArea struct {
	area  models.AmfEventArea
	key   string
	count func() int32
}

// areaOf returns the area of a UES_IN_AREA_REPORT event, if the event has exactly one area and
// it is an S-NSSAI only or a tracking area list only.
func areaOf(event models.AmfEvent) (ueArea, bool) {
	if len(event.AreaList) != 1 {
		return ueArea{}, false
	}
	area := event.AreaList[0]
	if area.LadnInfo != nil || area.NsiId != nil {
		return ueArea{}, false
	}
	switch p := area.PresenceInfo; {
	case area.SNssai != nil && p == nil:
		slice := *area.SNssai
		return ueArea{area, uesInAreaKey(slice), func() int32 { return sliceUes(slice) }}, true
	case area.SNssai == nil && p != nil && len(p.TrackingAreaList) > 0 && p.PraId == nil && p.AdditionalPraId == nil &&
		len(p.EcgiList) == 0 && len(p.NcgiList) == 0 && len(p.GlobalRanNodeIdList) == 0 && len(p.GlobaleNbIdList) == 0:
		tais := slices.Clone(p.TrackingAreaList)
		for _, t := range tais {
			if !validTai(t) {
				return ueArea{}, false
			}
		}
		return ueArea{area, uesInTaisKey(tais), func() int32 { return taUes(tais) }}, true
	}
	return ueArea{}, false
}

// validTai: a PLMN ID of 3 + 2 or 3 digits and a TAC of 4 or 6 hexadecimal digits (TS 29.571).
func validTai(t models.Tai) bool {
	digits := func(s string) bool { return strings.Trim(s, "0123456789") == "" }
	hexa := strings.Trim(strings.ToLower(t.Tac), "0123456789abcdef") == ""
	return len(t.PlmnId.Mcc) == 3 && digits(t.PlmnId.Mcc) && (len(t.PlmnId.Mnc) == 2 || len(t.PlmnId.Mnc) == 3) &&
		digits(t.PlmnId.Mnc) && (len(t.Tac) == 4 || len(t.Tac) == 6) && hexa
}

// sameTai compares PLMN, TAC (case-insensitive) and NID.
func sameTai(a, b models.Tai) bool {
	return a.PlmnId == b.PlmnId && strings.EqualFold(a.Tac, b.Tac) && strings.EqualFold(a.GetNid(), b.GetNid())
}

// taUes counts the UEs registered on 3GPP access whose last known TAI is one of tais.
func taUes(tais []models.Tai) int32 {
	var n int32
	context.AMF_Self().UePool.Range(func(_, value any) bool {
		ue := value.(*context.AmfUe)
		state := ue.State[models.ACCESSTYPE__3_GPP_ACCESS]
		if state == nil || !state.Is(context.Registered) {
			return true
		}
		at := ue.GetTai()
		if slices.ContainsFunc(tais, func(t models.Tai) bool { return sameTai(t, at) }) {
			n++
		}
		return true
	})
	return n
}

// uesInTaisKey is the sent/count key of the event for a tracking area list.
func uesInTaisKey(tais []models.Tai) string {
	keys := make([]string, 0, len(tais))
	for _, t := range tais {
		keys = append(keys, t.PlmnId.Mcc+t.PlmnId.Mnc+"-"+strings.ToLower(t.Tac)+"-"+strings.ToLower(t.GetNid()))
	}
	slices.Sort(keys)
	return uesInAreaKeyPrefix + "tai|" + strings.Join(keys, ",")
}

// uesInAreaProblem checks the UES_IN_AREA_REPORT events of a subscription: 400
// MANDATORY_IE_INCORRECT unless it is for any UE and each such event has one area that is an
// S-NSSAI or a tracking area list.
func uesInAreaProblem(subscription models.AmfEventSubscription) *models.ProblemDetails {
	for i, event := range subscription.EventList {
		if event.Type != models.AMFEVENTTYPE_UES_IN_AREA_REPORT {
			continue
		}
		if !subscription.GetAnyUE() {
			return utils.ProblemDetailsWithCause("Mandatory IE incorrect", http.StatusBadRequest,
				"UES_IN_AREA_REPORT is served for any UE only", utils.CauseMandatoryIeIncorrect)
		}
		if _, ok := areaOf(event); !ok {
			return utils.ProblemDetailsWithCause("Mandatory IE incorrect", http.StatusBadRequest,
				fmt.Sprintf("eventList[%d]: UES_IN_AREA_REPORT is served for one area that is an S-NSSAI only "+
					"or a trackingAreaList only", i),
				utils.CauseMandatoryIeIncorrect)
		}
	}
	return nil
}

// sliceUes counts the UEs registered on an access whose Allowed NSSAI for it holds slice.
func sliceUes(slice models.Snssai) int32 {
	var n int32
	context.AMF_Self().UePool.Range(func(_, value any) bool {
		ue := value.(*context.AmfUe)
		for access, state := range ue.State {
			if state != nil && state.Is(context.Registered) && ue.InAllowedNssai(slice, access) {
				n++
				break
			}
		}
		return true
	})
	return n
}

// uesInAreaKey is the sent/count key of the event for slice.
func uesInAreaKey(slice models.Snssai) string {
	return uesInAreaKeyPrefix + strconv.Itoa(int(slice.Sst)) + "-" + strings.ToLower(slice.GetSd())
}

// uesInAreaReport is a report of n UEs in area at the given time, active.
func uesInAreaReport(area models.AmfEventArea, n int32, at time.Time) models.AmfEventReport {
	report := models.AmfEventReport{
		Type: models.AMFEVENTTYPE_UES_IN_AREA_REPORT, TimeStamp: at,
		State: models.AmfEventState{Active: true}, AreaList: []models.AmfEventArea{area},
	}
	report.SetAnyUe(true)
	report.SetNumberOfUes(n)
	return report
}

// uesInAreaImmediate is the immediate report of each UES_IN_AREA_REPORT event with immediateFlag.
func uesInAreaImmediate(subscription models.AmfEventSubscription, at time.Time) []models.AmfEventReport {
	var out []models.AmfEventReport
	for _, event := range subscription.EventList {
		if event.Type != models.AMFEVENTTYPE_UES_IN_AREA_REPORT || !event.GetImmediateFlag() {
			continue
		}
		a, ok := areaOf(event)
		if !ok {
			continue
		}
		report := uesInAreaReport(a.area, a.count(), at)
		if mode := subscription.Options; mode == nil || mode.Trigger == models.AMFEVENTTRIGGER_ONE_TIME {
			report.State.SetActive(false)
		}
		out = append(out, report)
	}
	return out
}

// raiseUesInArea queues a report for each UES_IN_AREA_REPORT event of the subscription whose
// number changed since it was last sent, and says whether the subscription has expired. n.mu is
// held.
func (n *eventNotifier) raiseUesInArea(id string, subscription *context.AMFContextEventSubscription, now time.Time) (expired bool) {
	eventSubscription := subscription.EventSubscription
	if !subscription.IsAnyUe {
		return false
	}
	var events []models.AmfEvent
	for _, event := range eventSubscription.EventList {
		if event.Type == models.AMFEVENTTYPE_UES_IN_AREA_REPORT {
			events = append(events, event)
		}
	}
	if len(events) == 0 {
		return false
	}
	if subscription.Expiry != nil && !now.Before(*subscription.Expiry) {
		return true
	}
	state := n.subscriptions[id]
	if state == nil || state.subscription != subscription {
		var maxReports *int32
		if eventSubscription.Options != nil {
			maxReports = eventSubscription.Options.MaxReports
		}
		state = n.newSubscriptionNotifier(id, subscription, maxReports)
	}
	if state.periodic {
		return false
	}
	for _, event := range events {
		a, ok := areaOf(event)
		if !ok {
			continue
		}
		key, area := a.key, a.area
		number := a.count()
		reported := strconv.Itoa(int(number))
		if state.sent[key] == reported || (state.limit > 0 && state.count[key] >= state.limit) {
			continue
		}
		report := uesInAreaReport(area, number, now)
		if subscription.Expiry != nil {
			report.State.SetRemainDuration(int32(subscription.Expiry.Sub(now).Seconds()))
		}
		if state.limit > 0 {
			report.State.SetRemainReports(state.limit - state.count[key] - 1)
		}
		notification := models.AmfEventNotification{ReportList: []models.AmfEventReport{report}}
		notification.SetNotifyCorrelationId(eventSubscription.GetNotifyCorrelationId())
		select {
		case state.queue <- notification:
			state.sent[key] = reported
			state.count[key]++
		default:
			logger.EeLog.Warnw("Event notification queue of subscription full, UES_IN_AREA_REPORT dropped", "id", id)
		}
	}
	return false
}

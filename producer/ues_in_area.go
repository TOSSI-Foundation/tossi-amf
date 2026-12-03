// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

// UES_IN_AREA_REPORT for an S-NSSAI area: the number of UEs served by the AMF on a network slice
// (TS 23.288 Table 6.3.2-1, "Number of UEs served by the AMF ... per S-NSSAI"; TS 29.518 Table
// 6.2.6.2.16-1 sNssai). The area is an AmfEventArea with only sNssai; the number is that of the UEs
// registered on an access whose Allowed NSSAI for that access holds the S-NSSAI. Reports carry
// numberOfUes and the area, and never a UE identity (Table 6.2.6.2.5-1 NOTE 1).
//
// Served for any UE only. The immediate report gives the number at creation; then a report is
// sent whenever the number changes (a UE registers or deregisters), under the subscription's
// maxReports and expiry like the other events. PERIODIC reporting is not implemented, as for the
// other events. Areas of other kinds (TAIs, presence reporting areas, LADN) are not served.

// uesInAreaKeyPrefix marks, in a subscription's sent and count maps, the entries of
// UES_IN_AREA_REPORT, which belong to the subscription rather than to a UE.
const uesInAreaKeyPrefix = "ues-in-area|"

// sliceArea returns the S-NSSAI of a UES_IN_AREA_REPORT event's area, if the event has exactly one
// area and it is an S-NSSAI only.
func sliceArea(event models.AmfEvent) (models.AmfEventArea, models.Snssai, bool) {
	if len(event.AreaList) != 1 {
		return models.AmfEventArea{}, models.Snssai{}, false
	}
	area := event.AreaList[0]
	if area.SNssai == nil || area.PresenceInfo != nil || area.LadnInfo != nil || area.NsiId != nil {
		return models.AmfEventArea{}, models.Snssai{}, false
	}
	return area, *area.SNssai, true
}

// uesInAreaProblem checks the UES_IN_AREA_REPORT events of a subscription: 400
// MANDATORY_IE_INCORRECT unless it is for any UE and each such event has one S-NSSAI area.
func uesInAreaProblem(subscription models.AmfEventSubscription) *models.ProblemDetails {
	for i, event := range subscription.EventList {
		if event.Type != models.AMFEVENTTYPE_UES_IN_AREA_REPORT {
			continue
		}
		if !subscription.GetAnyUE() {
			return utils.ProblemDetailsWithCause("Mandatory IE incorrect", http.StatusBadRequest,
				"UES_IN_AREA_REPORT is served for any UE only", utils.CauseMandatoryIeIncorrect)
		}
		if _, _, ok := sliceArea(event); !ok {
			return utils.ProblemDetailsWithCause("Mandatory IE incorrect", http.StatusBadRequest,
				fmt.Sprintf("eventList[%d]: UES_IN_AREA_REPORT is served for one area that is an S-NSSAI only", i),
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
		area, slice, ok := sliceArea(event)
		if !ok {
			continue
		}
		report := uesInAreaReport(area, sliceUes(slice), at)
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
		area, slice, ok := sliceArea(event)
		if !ok {
			continue
		}
		key := uesInAreaKey(slice)
		number := sliceUes(slice)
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

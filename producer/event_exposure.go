// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package producer

import (
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/google/uuid"
)

func HandleCreateAMFEventSubscription(request *httpwrapper.Request) *httpwrapper.Response {
	createEventSubscription := request.Body.(models.AmfCreateEventSubscription)

	createdEventSubscription, problemDetails := CreateAMFEventSubscriptionProcedure(createEventSubscription)
	if createdEventSubscription != nil {
		return httpwrapper.NewResponse(http.StatusCreated, nil, createdEventSubscription)
	} else if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		problemDetails := utils.ProblemDetailsWithCause("Unspecified NF failure", http.StatusInternalServerError, "Unspecified NF failure", utils.CauseUnspecifiedNfFailure)
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
}

// TODO: handle event filter
func CreateAMFEventSubscriptionProcedure(createEventSubscription models.AmfCreateEventSubscription) (
	*models.AmfCreatedEventSubscription, *models.ProblemDetails,
) {
	amfSelf := context.AMF_Self()

	subscription := createEventSubscription.GetSubscription()

	if reflect.DeepEqual(subscription, models.AmfEventSubscription{}) {
		problemDetails := utils.ProblemDetailsWithCause("Subscription empty", http.StatusBadRequest, "Event subscription is empty", utils.CauseSubscriptionEmpty)
		return nil, problemDetails
	}

	contextEventSubscription := context.AMFContextEventSubscription{}
	contextEventSubscription.EventSubscription = subscription
	// maxReports as requested: the immediate reports below decrement the subscription's counter.
	var maxReports *int32
	if subscription.Options != nil && subscription.Options.MaxReports != nil {
		value := *subscription.Options.MaxReports
		maxReports = &value
	}
	var isImmediate bool
	var immediateFlags []bool
	var reportlist []models.AmfEventReport

	// Never reused, also across restarts: a consumer's late request for a subscription that ended
	// (a recovery DELETE, a PATCH) must not reach a newer one. TS 29.518 gives subscriptionId no
	// format beyond a string.
	newSubscriptionID := uuid.NewString()

	// store subscription in context
	ueEventSubscription := context.AmfUeEventSubscription{}
	// The UE's copy gets a list of its own. NewExtAmfEventSubscription stores the slice it is
	// handed, so passing the subscription's own list would leave the two sharing one array -- and
	// a patch of that subscription writes into it: "replace" assigns an element in place, "remove"
	// shifts the elements down. A UE's list would change underneath whoever is reading it, with
	// nothing ordering the two, and be persisted half-patched.
	//
	// It is the list that is copied, not what each event points at. That is the depth the patching
	// works at: it replaces and moves whole events, and never reaches inside one.
	subscribedEvents := contextEventSubscription.EventSubscription.GetEventList()
	ueEvents := make([]models.AmfEvent, len(subscribedEvents))
	copy(ueEvents, subscribedEvents)

	// TODO: GA: Review the constructor of NewExtAmfEventSubscription. Is there anything else missing?
	extAmfEventSubscription := models.NewExtAmfEventSubscription(ueEvents, contextEventSubscription.EventSubscription.GetEventNotifyUri(), contextEventSubscription.EventSubscription.GetNotifyCorrelationId(), contextEventSubscription.EventSubscription.GetNfId())
	// The UE's copy carries the options too: the state of its immediate reports (active,
	// remaining duration, ONE_TIME) is read from them (NewAmfEventReport). A copy of the
	// struct, as ModifyAMFEventSubscriptionProcedure replaces rather than edits the options.
	if subscription.Options != nil {
		options := *subscription.Options
		extAmfEventSubscription.Options = &options
	}
	ueEventSubscription.EventSubscription = extAmfEventSubscription
	ueEventSubscription.Timestamp = time.Now().UTC()

	if subscription.Options != nil && subscription.Options.Trigger == models.AMFEVENTTRIGGER_CONTINUOUS {
		ueEventSubscription.RemainReports = subscription.Options.MaxReports
	}

	if subscription.EventList == nil {
		problemDetails := utils.ProblemDetailsWithCause("Event list empty", http.StatusBadRequest, "Event list is empty", utils.CauseSubscriptionEventlistEmpty)
		return nil, problemDetails
	}
	if problemDetails := uesInAreaProblem(subscription); problemDetails != nil {
		return nil, problemDetails
	}
	if problemDetails := locationFilterProblem(subscription); problemDetails != nil {
		return nil, problemDetails
	}

	for _, events := range subscription.EventList {
		// UES_IN_AREA_REPORT is reported for the subscription, not per UE (ues_in_area.go).
		perUe := events.GetImmediateFlag() && events.Type != models.AMFEVENTTYPE_UES_IN_AREA_REPORT
		immediateFlags = append(immediateFlags, perUe)
		if perUe {
			isImmediate = true
		}
	}

	if subscription.GetAnyUE() {
		contextEventSubscription.IsAnyUe = true
		ueEventSubscription.AnyUe = true
		amfSelf.UePool.Range(func(key, value interface{}) bool {
			ue := value.(*context.AmfUe)
			ueSubscription := ueEventSubscription
			ue.SetEventSubscription(newSubscriptionID, &ueSubscription)
			contextEventSubscription.UeSupiList = append(contextEventSubscription.UeSupiList, ue.GetSupi())
			return true
		})
	} else if subscription.GetGroupId() != "" {
		contextEventSubscription.IsGroupUe = true
		ueEventSubscription.AnyUe = true
		amfSelf.UePool.Range(func(key, value interface{}) bool {
			ue := value.(*context.AmfUe)
			if ue.GroupID == subscription.GetGroupId() {
				ueSubscription := ueEventSubscription
				ue.SetEventSubscription(newSubscriptionID, &ueSubscription)
				contextEventSubscription.UeSupiList = append(contextEventSubscription.UeSupiList, ue.GetSupi())
			}
			return true
		})
	} else {
		if ue, ok := amfSelf.AmfUeFindBySupi(subscription.GetSupi()); !ok {
			problemDetails := utils.ProblemDetailsWithCause("UE not served by AMF", http.StatusForbidden, "UE is not served by this AMF", utils.CauseUeNotServedByAmf)
			return nil, problemDetails
		} else {
			ueSubscription := ueEventSubscription
			ue.SetEventSubscription(newSubscriptionID, &ueSubscription)
			contextEventSubscription.UeSupiList = append(contextEventSubscription.UeSupiList, ue.GetSupi())
		}
	}

	// delete subscription
	if subscription.Options != nil {
		contextEventSubscription.Expiry = subscription.Options.Expiry
	}
	amfSelf.NewEventSubscription(newSubscriptionID, &contextEventSubscription)

	// build response
	createdEventSubscription := models.NewAmfCreatedEventSubscription(subscription, newSubscriptionID)

	// for immediate use
	if subscription.GetAnyUE() {
		amfSelf.UePool.Range(func(key, value interface{}) bool {
			ue := value.(*context.AmfUe)
			if isImmediate {
				subReports(ue, newSubscriptionID)
			}
			for i, flag := range immediateFlags {
				if flag {
					report, ok := NewAmfEventReport(ue, subscription.EventList[i].Type, newSubscriptionID)
					if ok {
						reportlist = append(reportlist, report)
					}
				}
			}
			// delete subscription
			if reportlistLen := len(reportlist); reportlistLen > 0 && (!reportlist[reportlistLen-1].State.Active) {
				ue.DeleteEventSubscription(newSubscriptionID)
			}
			return true
		})
	} else if subscription.GetGroupId() != "" {
		amfSelf.UePool.Range(func(key, value interface{}) bool {
			ue := value.(*context.AmfUe)
			if isImmediate {
				subReports(ue, newSubscriptionID)
			}
			if ue.GroupID == subscription.GetGroupId() {
				for i, flag := range immediateFlags {
					if flag {
						report, ok := NewAmfEventReport(ue, subscription.EventList[i].Type, newSubscriptionID)
						if ok {
							reportlist = append(reportlist, report)
						}
					}
				}
				// delete subscription
				if reportlistLen := len(reportlist); reportlistLen > 0 && (!reportlist[reportlistLen-1].State.Active) {
					ue.DeleteEventSubscription(newSubscriptionID)
				}
			}
			return true
		})
	} else {
		ue, _ := amfSelf.AmfUeFindBySupi(subscription.GetSupi())
		if isImmediate {
			subReports(ue, newSubscriptionID)
		}
		for i, flag := range immediateFlags {
			if flag {
				report, ok := NewAmfEventReport(ue, subscription.EventList[i].Type, newSubscriptionID)
				if ok {
					reportlist = append(reportlist, report)
				}
			}
		}
		// delete subscription
		if reportlistLen := len(reportlist); reportlistLen > 0 && (!reportlist[reportlistLen-1].State.Active) {
			ue.DeleteEventSubscription(newSubscriptionID)
		}
	}
	reportlist = append(reportlist, uesInAreaImmediate(subscription, time.Now().UTC())...)
	if len(reportlist) > 0 {
		createdEventSubscription.ReportList = reportlist
		// delete subscription
		if !reportlist[0].State.Active {
			amfSelf.DeleteEventSubscription(newSubscriptionID)
		}
	}
	if beforeNotifierCreated != nil {
		beforeNotifierCreated()
	}
	if stored, ok := amfSelf.FindEventSubscription(newSubscriptionID); ok {
		notifier.created(newSubscriptionID, stored, maxReports, reportlist)
	}

	return createdEventSubscription, nil
}

func HandleDeleteAMFEventSubscription(request *httpwrapper.Request) *httpwrapper.Response {
	logger.EeLog.Infow("Delete AMF Event Subscription received")

	subscriptionID := request.Params["subscriptionId"]

	problemDetails := DeleteAMFEventSubscriptionProcedure(subscriptionID)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		return httpwrapper.NewResponse(http.StatusOK, nil, nil)
	}
}

func DeleteAMFEventSubscriptionProcedure(subscriptionID string) *models.ProblemDetails {
	amfSelf := context.AMF_Self()

	subscription, ok := amfSelf.FindEventSubscription(subscriptionID)
	if !ok {
		problemDetails := utils.ProblemDetailsWithCause("Subscription not found", http.StatusNotFound, "Event subscription not found", utils.CauseSubscriptionNotFound)
		return problemDetails
	}

	for _, supi := range subscription.UeSupiList {
		if ue, ok := amfSelf.AmfUeFindBySupi(supi); ok {
			ue.DeleteEventSubscription(subscriptionID)
		}
	}
	notifier.mu.Lock()
	amfSelf.DeleteEventSubscription(subscriptionID)
	notifier.forget(subscriptionID)
	notifier.mu.Unlock()
	return nil
}

func HandleModifyAMFEventSubscription(request *httpwrapper.Request) *httpwrapper.Response {
	logger.EeLog.Infow("Modify AMF Event Subscription received")

	subscriptionID := request.Params["subscriptionId"]
	modifySubscriptionRequest := request.Body.(models.ModifySubscriptionRequest)

	updatedEventSubscription, problemDetails := ModifyAMFEventSubscriptionProcedure(subscriptionID,
		modifySubscriptionRequest)
	if updatedEventSubscription != nil {
		return httpwrapper.NewResponse(http.StatusOK, nil, updatedEventSubscription)
	} else if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		problemDetails = utils.ProblemDetailsWithCause("Unspecified NF failure", http.StatusInternalServerError, "Unspecified NF failure", utils.CauseUnspecifiedNfFailure)
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
}

func ModifyAMFEventSubscriptionProcedure(
	subscriptionID string,
	modifySubscriptionRequest models.ModifySubscriptionRequest) (
	*models.AmfUpdatedEventSubscription, *models.ProblemDetails,
) {
	amfSelf := context.AMF_Self()

	contextSubscription, ok := amfSelf.FindEventSubscription(subscriptionID)
	if !ok {
		problemDetails := utils.ProblemDetailsWithCause("Subscription not found", http.StatusNotFound, "Event subscription not found", utils.CauseSubscriptionNotFound)
		return nil, problemDetails
	}

	// The notifier reads the subscription's expiry and event list when it raises a report
	// (event_notify.go); both are changed under its lock.
	if modifySubscriptionRequest.ArrayOfAmfUpdateEventOptionItem != nil {
		expiry0 := (*modifySubscriptionRequest.ArrayOfAmfUpdateEventOptionItem)[0].GetValue()
		notifier.mu.Lock()
		defer notifier.mu.Unlock()
		contextSubscription.Expiry = &expiry0
		// The representation answered below, and by later updates, carries the new expiry too
		// (TS 29.518 §6.2.3.3.3.2): answering the old one made consumers renew again and again.
		// A copy of the options, whose maxReports counter stays shared.
		options := models.AmfEventMode{Trigger: models.AMFEVENTTRIGGER_ONE_TIME}
		if current := contextSubscription.EventSubscription.Options; current != nil {
			options = *current
		}
		options.Expiry = &expiry0
		contextSubscription.EventSubscription.Options = &options
	} else if modifySubscriptionRequest.ArrayOfAmfUpdateEventSubscriptionItem != nil {
		subscription := &contextSubscription.EventSubscription
		if !contextSubscription.IsAnyUe && !contextSubscription.IsGroupUe {
			if _, ok := amfSelf.AmfUeFindBySupi(subscription.GetSupi()); !ok {
				problemDetails := utils.ProblemDetailsWithCause("UE not served by AMF", http.StatusForbidden, "UE is not served by this AMF", utils.CauseUeNotServedByAmf)
				return nil, problemDetails
			}
		}
		arrayOfAmfUpdateEventSubscriptionItem := (*modifySubscriptionRequest.ArrayOfAmfUpdateEventSubscriptionItem)[0]
		op := arrayOfAmfUpdateEventSubscriptionItem.GetOp()
		const pathPrefix = "/eventList/"
		path := arrayOfAmfUpdateEventSubscriptionItem.GetPath()
		if !strings.HasPrefix(path, pathPrefix) || len(path) <= len(pathPrefix) {
			problemDetails := utils.ProblemDetailsMandatoryIeIncorrect("Invalid subscription patch path")
			return nil, problemDetails
		}
		notifier.mu.Lock()
		defer notifier.mu.Unlock()
		lists := subscription.GetEventList()
		eventlistLen := len(lists)

		indexStr := path[len(pathPrefix):]
		var index int
		if indexStr == "-" {
			// RFC 6902: "-" refers to the (nonexistent) member after the last array element and is only valid for "add"
			if op != "add" {
				problemDetails := utils.ProblemDetailsMandatoryIeIncorrect("Invalid subscription patch path index")
				return nil, problemDetails
			}
			index = eventlistLen
		} else {
			var err error
			index, err = strconv.Atoi(indexStr)
			if err != nil || index < 0 {
				problemDetails := utils.ProblemDetailsMandatoryIeIncorrect("Invalid subscription patch path index")
				return nil, problemDetails
			}
		}
		switch op {
		case "replace":
			if index >= eventlistLen {
				problemDetails := utils.ProblemDetailsMandatoryIeIncorrect("Invalid subscription patch path index")
				return nil, problemDetails
			}
			lists[index] = arrayOfAmfUpdateEventSubscriptionItem.GetValue()
			subscription.SetEventList(lists)
		case "remove":
			if index >= eventlistLen {
				problemDetails := utils.ProblemDetailsMandatoryIeIncorrect("Invalid subscription patch path index")
				return nil, problemDetails
			}
			subscription.SetEventList(append(lists[:index], lists[index+1:]...))
		case "add":
			// index == eventlistLen appends to the end of the array; RFC 6902 also allows the "-" path segment for this
			if index > eventlistLen {
				problemDetails := utils.ProblemDetailsMandatoryIeIncorrect("Invalid subscription patch path index")
				return nil, problemDetails
			}
			updatedList := make([]models.AmfEvent, 0, eventlistLen+1)
			updatedList = append(updatedList, lists[:index]...)
			updatedList = append(updatedList, arrayOfAmfUpdateEventSubscriptionItem.GetValue())
			updatedList = append(updatedList, lists[index:]...)
			subscription.SetEventList(updatedList)
		default:
			problemDetails := utils.ProblemDetailsMandatoryIeIncorrect("Unsupported subscription patch operation")
			return nil, problemDetails
		}
	}

	updatedEventSubscription := models.NewAmfUpdatedEventSubscription(contextSubscription.EventSubscription)
	return updatedEventSubscription, nil
}

func subReports(ue *context.AmfUe, subscriptionId string) {
	// Through the context rather than through the subscription this function used to fetch:
	// the counter is shared with the encoder that persists the UE, and a decrement applied
	// outside ue.Mutex raced it. It is also a read-modify-write, so two reports raised at
	// once could lose one.
	ue.DecrementRemainReports(subscriptionId)
}

// DO NOT handle AMFEVENTTYPE_PRESENCE_IN_AOI_REPORT and AMFEVENTTYPE_UES_IN_AREA_REPORT(about area)
func NewAmfEventReport(ue *context.AmfUe, Type models.AmfEventType, subscriptionId string) (
	report models.AmfEventReport, ok bool,
) {
	ueSubscription, ok := ue.GetEventSubscription(subscriptionId)
	if !ok {
		return report, ok
	}

	report.SetAnyUe(ueSubscription.AnyUe)
	report.SetSupi(ue.GetSupi())
	report.SetType(Type)
	report.SetTimeStamp(ueSubscription.Timestamp)
	report.SetState(models.AmfEventState{})
	mode := ueSubscription.EventSubscription.Options
	if mode == nil {
		report.State.SetActive(true)
	} else if mode.GetTrigger() == models.AMFEVENTTRIGGER_ONE_TIME {
		report.State.SetActive(false)
	} else if ueSubscription.RemainReports != nil && *ueSubscription.RemainReports <= 0 {
		report.State.SetActive(false)
	} else {
		expiry, remainDuration := getDuration(mode.Expiry)
		report.State.SetActive(expiry)
		if remainDuration != nil {
			report.State.SetRemainDuration(*remainDuration)
		}
		if expiry && ueSubscription.RemainReports != nil {
			report.State.SetRemainReports(*ueSubscription.RemainReports)
		}
	}

	switch Type {
	case models.AMFEVENTTYPE_LOCATION_REPORT:
		report.SetLocation(ue.GetLocation())
	// case models.AMFEVENTTYPE_PRESENCE_IN_AOI_REPORT:
	// report.AreaList = (*subscription.EventList)[eventIndex].AreaList
	case models.AMFEVENTTYPE_TIMEZONE_REPORT:
		report.SetTimezone(ue.TimeZone)
	case models.AMFEVENTTYPE_ACCESS_TYPE_REPORT:
		for accessType, state := range ue.State {
			if state.Is(context.Registered) {
				report.AccessTypeList = append(report.AccessTypeList, accessType)
			}
		}
	case models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT:
		var rmInfos []models.RmInfo
		for accessType, state := range ue.State {
			rmInfo := models.RmInfo{
				RmState:    models.RMSTATE_DEREGISTERED,
				AccessType: accessType,
			}
			if state.Is(context.Registered) {
				rmInfo.RmState = models.RMSTATE_REGISTERED
			}
			rmInfos = append(rmInfos, rmInfo)
		}
		report.SetRmInfoList(rmInfos)
	case models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT:
		report.SetCmInfoList(ue.GetCmInfo())
	case models.AMFEVENTTYPE_REACHABILITY_REPORT:
		report.SetReachability(ue.GetReachability())
	// TODO: GA: Need to check the content of SubscribedData
	// case models.AMFEVENTTYPE_SUBSCRIBED_DATA_REPORT:
	// 	report.SubscribedData = &ue.SubscribedData
	case models.AMFEVENTTYPE_COMMUNICATION_FAILURE_REPORT:
		// TODO : report.CommFailure
	case models.AMFEVENTTYPE_SUBSCRIPTION_ID_CHANGE:
		report.SetSubscriptionId(subscriptionId)
	case models.AMFEVENTTYPE_SUBSCRIPTION_ID_ADDITION:
		report.SetSubscriptionId(subscriptionId)
	}
	return report, ok
}

func getDuration(expiry *time.Time) (active bool, remainDuration *int32) {
	if expiry == nil {
		return true, nil
	}
	if time.Now().After(*expiry) {
		return false, nil
	}
	seconds := int32(time.Until(*expiry).Seconds())
	return true, &seconds
}

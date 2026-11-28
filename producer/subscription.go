// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package producer

import (
	"net/http"
	"reflect"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

const headerLocation = "Location"

// TS 29.518 5.2.2.5.1
func HandleAMFStatusChangeSubscribeRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.CommLog.Infow("AMF Status Change Subscribe Request received")

	subscriptionDataReq := request.Body.(models.SubscriptionDataAmf)

	subscriptionDataRsp, locationHeader, problemDetails := AMFStatusChangeSubscribeProcedure(subscriptionDataReq)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}

	headers := http.Header{
		headerLocation: {locationHeader},
	}
	return httpwrapper.NewResponse(http.StatusCreated, headers, subscriptionDataRsp)
}

func AMFStatusChangeSubscribeProcedure(subscriptionDataReq models.SubscriptionDataAmf) (
	subscriptionDataRsp models.SubscriptionDataAmf, locationHeader string, problemDetails *models.ProblemDetails,
) {
	amfSelf := context.AMF_Self()

	for _, guami := range subscriptionDataReq.GuamiList {
		for _, servedGumi := range amfSelf.ServedGuamiList {
			if reflect.DeepEqual(guami, servedGumi) {
				// AMF status is available
				subscriptionDataRsp.GuamiList = append(subscriptionDataRsp.GuamiList, guami)
			}
		}
	}

	if subscriptionDataRsp.GuamiList != nil {
		newSubscriptionID := amfSelf.NewAMFStatusSubscription(subscriptionDataReq)
		locationHeader = subscriptionDataReq.AmfStatusUri + "/" + newSubscriptionID
		logger.CommLog.Infow("New AMF Status Subscription", "new_subscription_id", newSubscriptionID)
		return
	} else {
		problemDetails = utils.ProblemDetailsUnspecified()
		return
	}
}

// TS 29.518 5.2.2.5.2
func HandleAMFStatusChangeUnSubscribeRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.CommLog.Infow("AMF Status Change UnSubscribe Request received")

	subscriptionID := request.Params["subscriptionId"]

	problemDetails := AMFStatusChangeUnSubscribeProcedure(subscriptionID)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	}
}

func AMFStatusChangeUnSubscribeProcedure(subscriptionID string) (problemDetails *models.ProblemDetails) {
	amfSelf := context.AMF_Self()

	if _, ok := amfSelf.FindAMFStatusSubscription(subscriptionID); !ok {
		problemDetails = utils.ProblemDetailsWithCause("Subscription not found", http.StatusNotFound, "AMF status subscription not found", utils.CauseSubscriptionNotFound)
	} else {
		logger.CommLog.Debugw("Delete AMF status subscription", "subscription", subscriptionID)
		amfSelf.DeleteAMFStatusSubscription(subscriptionID)
	}
	return
}

// TS 29.518 5.2.2.5.1.3
func HandleAMFStatusChangeSubscribeModify(request *httpwrapper.Request) *httpwrapper.Response {
	logger.CommLog.Infow("AMF Status Change Subscribe Modify Request received")

	updateSubscriptionData := request.Body.(models.SubscriptionDataAmf)
	subscriptionID := request.Params["subscriptionId"]

	updatedSubscriptionData, problemDetails := AMFStatusChangeSubscribeModifyProcedure(subscriptionID,
		updateSubscriptionData)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		return httpwrapper.NewResponse(http.StatusAccepted, nil, updatedSubscriptionData)
	}
}

func AMFStatusChangeSubscribeModifyProcedure(subscriptionID string, subscriptionData models.SubscriptionDataAmf) (
	*models.SubscriptionDataAmf, *models.ProblemDetails,
) {
	amfSelf := context.AMF_Self()

	if currentSubscriptionData, ok := amfSelf.FindAMFStatusSubscription(subscriptionID); !ok {
		return nil, utils.ProblemDetailsWithCause("Subscription not found", http.StatusNotFound, "AMF status subscription not found", utils.CauseSubscriptionNotFound)
	} else {
		logger.CommLog.Debugw("Modify AMF status subscription", "subscription", subscriptionID)

		currentSubscriptionData.GuamiList = currentSubscriptionData.GuamiList[:0]

		currentSubscriptionData.GuamiList = append(currentSubscriptionData.GuamiList, subscriptionData.GuamiList...)
		currentSubscriptionData.AmfStatusUri = subscriptionData.AmfStatusUri

		amfSelf.AMFStatusSubscriptions.Store(subscriptionID, currentSubscriptionData)
		return currentSubscriptionData, nil
	}
}

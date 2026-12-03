// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net/http"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	ngap_message "github.com/TOSSI-Foundation/tossi-amf/ngap/message"
	"github.com/TOSSI-Foundation/tossi-amf/util"
)

// sendDownlinkNonUEAssociatedNRPPaTransport is a variable so tests can
// observe the delivery.
var sendDownlinkNonUEAssociatedNRPPaTransport = ngap_message.SendDownlinkNonUEAssociatedNRPPaTransport

func n2TransferError(status int, detail, cause string) *httpwrapper.Response {
	problem := utils.ProblemDetailsWithCause(http.StatusText(status), status, detail, cause)
	return httpwrapper.NewResponse(status, nil, models.NewN2InformationTransferError(*problem))
}

// HandleNonUeN2MessageTransferRequest serves Namf_Communication_NonUeN2MessageTransfer
// for NRPPa (TS 29.518 clauses 5.2.2.4.1.2 and 5.2.2.4.1.6). Other N2
// information classes are not supported by this AMF.
func HandleNonUeN2MessageTransferRequest(request *httpwrapper.Request) *httpwrapper.Response {
	transfer := request.Body.(models.NonUeN2MessageTransferRequest)
	if transfer.JsonData == nil {
		return n2TransferError(http.StatusBadRequest, "n2Information is missing", utils.CauseMandatoryIeMissing)
	}
	reqData := transfer.JsonData
	n2 := reqData.N2Information

	if n2.N2InformationClass != models.N2INFORMATIONCLASS_NRPPA {
		problem := utils.ProblemDetailsWithCause("Not implemented", http.StatusNotImplemented,
			"N2 information class "+string(n2.N2InformationClass)+" is not supported", utils.CauseNotImplemented)
		return httpwrapper.NewResponse(http.StatusNotImplemented, nil, problem)
	}
	if n2.NrppaInfo == nil || n2.NrppaInfo.NfId == "" {
		return n2TransferError(http.StatusBadRequest, "nrppaInfo with nfId is mandatory for NRPPa",
			utils.CauseMandatoryIeMissing)
	}
	routingID, err := context.RoutingIDFromNfInstanceID(n2.NrppaInfo.NfId)
	if err != nil {
		return n2TransferError(http.StatusBadRequest, err.Error(), utils.CauseMandatoryIeIncorrect)
	}

	var nrppaPdu []byte
	if transfer.BinaryDataN2Information != nil {
		if nrppaPdu, err = util.ReadAndCleanupBinaryTempFile(transfer.GetBinaryDataN2Information()); err != nil {
			return n2TransferError(http.StatusBadRequest, "NRPPa PDU unreadable: "+err.Error(), utils.CauseMandatoryIeIncorrect)
		}
	}
	if len(nrppaPdu) == 0 {
		return n2TransferError(http.StatusBadRequest, "NRPPa PDU binary part missing", utils.CauseMandatoryIeMissing)
	}

	// The request names the target NG-RAN nodes; with no list the PDU goes to
	// every connected NG-RAN node, which is what an LMF gathering TRP
	// information from the whole area needs.
	rans := context.AMF_Self().NgRanNodes(reqData.GlobalRanNodeList)
	if len(rans) == 0 {
		return n2TransferError(http.StatusNotFound, "no requested NG-RAN node is connected", utils.CauseContextNotFound)
	}
	sent := 0
	for _, ran := range rans {
		if err := sendDownlinkNonUEAssociatedNRPPaTransport(ran, routingID, nrppaPdu); err != nil {
			logger.ProducerLog.Errorw("Non UE NRPPa not sent to a gNB", "gnb_id", ran.GnbId, "error", err)
			continue
		}
		sent++
	}
	if sent == 0 {
		return n2TransferError(http.StatusInternalServerError, "NRPPa PDU could not be sent", utils.CauseSystemFailure)
	}
	logger.ProducerLog.Infow("Non UE NRPPa from the LMF sent", "lmf", n2.NrppaInfo.NfId, "gnbs", sent)
	return httpwrapper.NewResponse(http.StatusOK, nil,
		models.NewN2InformationTransferRspData(models.N2INFORMATIONTRANSFERRESULT_N2_INFO_TRANSFER_INITIATED))
}

// HandleNonUeN2InfoSubscribeRequest serves Namf_Communication_NonUeN2InfoSubscribe
// (TS 29.518 clause 5.2.2.4.2).
func HandleNonUeN2InfoSubscribeRequest(request *httpwrapper.Request) *httpwrapper.Response {
	data := request.Body.(models.NonUeN2InfoSubscriptionCreateData)
	if data.N2NotifyCallbackUri == "" {
		problem := utils.ProblemDetailsWithCause("Bad Request", http.StatusBadRequest, "n2NotifyCallbackUri is missing",
			utils.CauseMandatoryIeMissing)
		return httpwrapper.NewResponse(http.StatusBadRequest, nil, problem)
	}
	if data.N2InformationClass != models.N2INFORMATIONCLASS_NRPPA {
		problem := utils.ProblemDetailsWithCause("Not implemented", http.StatusNotImplemented,
			"N2 information class "+string(data.N2InformationClass)+" is not supported", utils.CauseNotImplemented)
		return httpwrapper.NewResponse(http.StatusNotImplemented, nil, problem)
	}
	// TS 29.518 table 6.1.6.2.4-1: nfId shall be present for NRPPa; it is the
	// value of the NGAP Routing ID.
	if _, err := context.RoutingIDFromNfInstanceID(data.GetNfId()); err != nil {
		problem := utils.ProblemDetailsWithCause("Bad Request", http.StatusBadRequest,
			"nfId must be the UUID of the subscribing LMF", utils.CauseMandatoryIeIncorrect)
		return httpwrapper.NewResponse(http.StatusBadRequest, nil, problem)
	}

	amfSelf := context.AMF_Self()
	id := amfSelf.AddNonUeN2Subscription(data)
	created := models.NonUeN2InfoSubscriptionCreatedData{N2NotifySubscriptionId: id}
	created.SetN2InformationClass(data.N2InformationClass)
	headers := http.Header{
		headerLocation: {amfSelf.GetIPv4Uri() + "/namf-comm/v1/non-ue-n2-messages/subscriptions/" + id},
	}
	logger.ProducerLog.Infow("Non UE N2 subscription created", "subscription", id, "n2_information_class", data.N2InformationClass, "nf", data.GetNfId())
	return httpwrapper.NewResponse(http.StatusCreated, headers, created)
}

// HandleNonUeN2InfoUnSubscribeRequest serves Namf_Communication_NonUeN2InfoUnSubscribe
// (TS 29.518 clause 5.2.2.4.3).
func HandleNonUeN2InfoUnSubscribeRequest(request *httpwrapper.Request) *httpwrapper.Response {
	id := request.Params["n2NotifySubscriptionId"]
	if !context.AMF_Self().RemoveNonUeN2Subscription(id) {
		problem := utils.ProblemDetailsWithCause("Not Found", http.StatusNotFound, "subscription not found",
			utils.CauseSubscriptionNotFound)
		return httpwrapper.NewResponse(http.StatusNotFound, nil, problem)
	}
	return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
}

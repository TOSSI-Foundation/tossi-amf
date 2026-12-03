// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net/http"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	gmm_message "github.com/TOSSI-Foundation/tossi-amf/gmm/message"
	ngap_message "github.com/TOSSI-Foundation/tossi-amf/ngap/message"
)

// Application error of TS 29.518 table 6.1.3.5.3.1-3.
const causeUeWithoutN1LppSupport = "UE_WITHOUT_N1_LPP_SUPPORT"

// lcsTransfer is the positioning part of an N1N2MessageTransfer from an LMF:
// an LPP message for the UE and/or a UE associated NRPPa PDU for its serving
// NG-RAN node (TS 23.273 clauses 6.11.1 and 6.11.2).
type lcsTransfer struct {
	lpp       bool
	nrppa     bool
	routingID []byte
	session   *context.LcsSession
}

// checkLcsTransfer validates the LCS part of a request and binds it to an LCS
// session. It returns nil, nil when the request carries no LPP or NRPPa.
func checkLcsTransfer(ue *context.AmfUe, ueContextID string, requestData *models.N1N2MessageTransferReqData) (
	*lcsTransfer, *models.ProblemDetails,
) {
	var (
		t                        lcsTransfer
		lmfID, serviceInstanceID string
		n1Container, n2Container = requestData.N1MessageContainer, requestData.N2InfoContainer
	)

	if n1Container != nil && n1Container.N1MessageClass == models.N1MESSAGECLASS_LPP {
		t.lpp = true
		// TS 29.518 table 6.1.6.2.17-1: nfId shall be present for LPP.
		if n1Container.GetNfId() == "" {
			return nil, utils.ProblemDetailsWithCause("Bad Request", http.StatusBadRequest,
				"nfId is mandatory in n1MessageContainer for LPP", utils.CauseMandatoryIeMissing)
		}
		// TS 29.518 clause 5.2.2.3.1.2: 403 if the UE did not indicate LPP in
		// N1 mode in its 5GMM capability (TS 24.501 clause 9.11.3.1).
		if ue.Capability5GMM.GetLen() == 0 || ue.Capability5GMM.GetLPP() == 0 {
			return nil, utils.ProblemDetailsWithCause("Forbidden", http.StatusForbidden,
				"UE does not support LPP in N1 mode", causeUeWithoutN1LppSupport)
		}
		lmfID, serviceInstanceID = n1Container.GetNfId(), n1Container.GetServiceInstanceId()
	}

	if n2Container != nil && n2Container.N2InformationClass == models.N2INFORMATIONCLASS_NRPPA {
		t.nrppa = true
		info := n2Container.NrppaInfo
		if info == nil || info.NfId == "" {
			return nil, utils.ProblemDetailsWithCause("Bad Request", http.StatusBadRequest,
				"nrppaInfo with nfId is mandatory for NRPPa", utils.CauseMandatoryIeMissing)
		}
		if lmfID != "" && lmfID != info.NfId {
			return nil, utils.ProblemDetailsWithCause("Bad Request", http.StatusBadRequest,
				"n1MessageContainer and nrppaInfo name different NF instances", utils.CauseMandatoryIeIncorrect)
		}
		routingID, err := context.RoutingIDFromNfInstanceID(info.NfId)
		if err != nil {
			return nil, utils.ProblemDetailsWithCause("Bad Request", http.StatusBadRequest, err.Error(),
				utils.CauseMandatoryIeIncorrect)
		}
		t.routingID = routingID
		lmfID = info.NfId
		if serviceInstanceID == "" {
			serviceInstanceID = info.GetServiceInstanceId()
		}
	}

	if !t.lpp && !t.nrppa {
		return nil, nil
	}

	amfSelf := context.AMF_Self()
	correlationID := requestData.GetLcsCorrelationId()
	if correlationID == "" {
		if s, ok := amfSelf.LcsSessionByCorrelationID(ueContextID); ok && s.Supi == ue.Supi {
			correlationID = s.CorrelationID
		} else if s, ok := amfSelf.LcsSessionForUeAndLmf(ue.Supi, lmfID); ok {
			correlationID = s.CorrelationID
		} else {
			correlationID = amfSelf.AllocateLcsCorrelationID()
		}
		// Keep it with the request so a delivery after paging uses it too.
		requestData.SetLcsCorrelationId(correlationID)
	}
	t.session = amfSelf.StoreLcsSession(correlationID, lmfID, serviceInstanceID, ue.Supi)
	return &t, nil
}

// lcsAccessType is the access for an LCS transfer. NRPPa is 3GPP access only
// (TS 29.518 clause 5.2.2.3.1.1 NOTE); LPP may name a target access.
func lcsAccessType(t *lcsTransfer, requestData *models.N1N2MessageTransferReqData) models.AccessType {
	if !t.nrppa && requestData.TargetAccess != nil {
		return *requestData.TargetAccess
	}
	return models.ACCESSTYPE__3_GPP_ACCESS
}

// sendLcsTransfer delivers the LCS part to a UE in CM-CONNECTED.
func sendLcsTransfer(ranUe *context.RanUe, anType models.AccessType, t *lcsTransfer, n1Msg, n2Info []byte) *models.ProblemDetails {
	if t.lpp && len(n1Msg) == 0 || t.nrppa && len(n2Info) == 0 {
		return utils.ProblemDetailsWithCause("Bad Request", http.StatusBadRequest,
			"LPP or NRPPa binary part missing", utils.CauseMandatoryIeMissing)
	}
	if t.lpp {
		if err := gmm_message.SendDLNASTransportLPP(ranUe, anType, n1Msg, t.session.CorrelationID); err != nil {
			return utils.ProblemDetailsSystemFailure(err.Error())
		}
	}
	if t.nrppa {
		if err := ngap_message.SendDownlinkUEAssociatedNRPPaTransport(ranUe, t.routingID, n2Info); err != nil {
			return utils.ProblemDetailsSystemFailure(err.Error())
		}
	}
	return nil
}

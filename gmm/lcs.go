// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package gmm

import (
	"fmt"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	gmm_message "github.com/TOSSI-Foundation/tossi-amf/gmm/message"
	ngap_message "github.com/TOSSI-Foundation/tossi-amf/ngap/message"
	"github.com/TOSSI-Foundation/tossi-amf/producer/callback"
)

// Function variables so tests can observe the delivery.
var (
	sendDLNASTransportLPP                  = gmm_message.SendDLNASTransportLPP
	sendDownlinkUEAssociatedNRPPaTransport = ngap_message.SendDownlinkUEAssociatedNRPPaTransport
)

// isLcsTransfer reports whether a pending N1N2 message came from an LMF.
func isLcsTransfer(requestData *models.N1N2MessageTransferReqData) bool {
	if requestData == nil {
		return false
	}
	if c := requestData.N1MessageContainer; c != nil && c.N1MessageClass == models.N1MESSAGECLASS_LPP {
		return true
	}
	if c := requestData.N2InfoContainer; c != nil && c.N2InformationClass == models.N2INFORMATIONCLASS_NRPPA {
		return true
	}
	return false
}

// sendPendingLcsTransfer delivers an LPP and/or NRPPa transfer that was kept
// while the UE was paged (TS 23.273 clauses 6.11.1 and 6.11.2 step 2). The
// request was validated, and given an LCS correlation ID, when it arrived.
func sendPendingLcsTransfer(ue *context.AmfUe, ranUe *context.RanUe, anType models.AccessType,
	requestData *models.N1N2MessageTransferReqData, n1Msg, n2Info []byte,
) {
	if c := requestData.N1MessageContainer; c != nil && c.N1MessageClass == models.N1MESSAGECLASS_LPP && len(n1Msg) > 0 {
		if err := sendDLNASTransportLPP(ranUe, anType, n1Msg, requestData.GetLcsCorrelationId()); err != nil {
			ue.GmmLog.Errorw("Pending LPP not sent", "error", err)
		}
	}
	if c := requestData.N2InfoContainer; c != nil && c.N2InformationClass == models.N2INFORMATIONCLASS_NRPPA &&
		c.NrppaInfo != nil && len(n2Info) > 0 {
		routingID, err := context.RoutingIDFromNfInstanceID(c.NrppaInfo.NfId)
		if err == nil {
			err = sendDownlinkUEAssociatedNRPPaTransport(ranUe, routingID, n2Info)
		}
		if err != nil {
			ue.GmmLog.Errorw("Pending NRPPa not sent", "error", err)
		}
	}
}

// sendLppN1MessageNotify is a variable so tests can observe the delivery.
var sendLppN1MessageNotify = callback.SendLppN1MessageNotify

// transportLPPMessage forwards an uplink LPP message to the LMF associated
// with the routing information in the Additional information IE (TS 24.501
// clause 5.4.5.2.3 case c). Without routing information, or with routing
// information the AMF cannot resolve, the procedure is aborted (clause
// 5.4.5.2.5 case c).
func transportLPPMessage(ue *context.AmfUe, ulNasTransport *nasMessage.ULNASTransport) error {
	if ulNasTransport.AdditionalInformation == nil || ulNasTransport.AdditionalInformation.GetLen() == 0 {
		return fmt.Errorf("UL NAS TRANSPORT with LPP has no routing information, aborted")
	}
	correlationID := string(ulNasTransport.GetAdditionalInformationValue())
	session, ok := context.AMF_Self().LcsSessionByCorrelationID(correlationID)
	if !ok || session.Supi != ue.Supi {
		return fmt.Errorf("no LMF for LPP routing information %q, aborted", correlationID)
	}
	ue.GmmLog.Infow("LPP forwarded to the LMF", "lmf", session.LmfInstanceID, "correlation_id", correlationID)
	sendLppN1MessageNotify(ue, session, ulNasTransport.GetPayloadContainerContents())
	return nil
}

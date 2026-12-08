// Copyright (c) 2026 Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
// SPDX-License-Identifier: Apache-2.0

package gmm

import (
	"bytes"
	ctxt "context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/nas"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasConvert"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasType"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/security"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapConvert"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/Nnrf_NFDiscovery"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/util/fsm"
	"github.com/TOSSI-Foundation/tossi-amf/consumer"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	gmm_message "github.com/TOSSI-Foundation/tossi-amf/gmm/message"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/metrics"
	"github.com/TOSSI-Foundation/tossi-amf/nas/nas_security"
	ngap_message "github.com/TOSSI-Foundation/tossi-amf/ngap/message"
	"github.com/TOSSI-Foundation/tossi-amf/producer/callback"
	"github.com/TOSSI-Foundation/tossi-amf/util"
)

const (
	S_NSSAI_CONGESTION        = "S-NSSAI_CONGESTION"
	DNN_CONGESTION            = "DNN_CONGESTION"
	PRIORITIZED_SERVICES_ONLY = "PRIORITIZED_SERVICES_ONLY"
	OUT_OF_LADN_SERVICE_AREA  = "OUT_OF_LADN_SERVICE_AREA"
	defaultDnn                = "internet"
)

var (
	sendDLNASTransport                    = gmm_message.SendDLNASTransport
	sendReleaseSmContextRequest           = consumer.SendReleaseSmContextRequest
	selectSmf                             = consumer.SelectSmf
	sendCreateSmContextRequest            = consumer.SendCreateSmContextRequest
	sendUpdateSmContextRequest            = consumer.SendUpdateSmContextRequest
	activateUpCnxState                    = consumer.SendUpdateSmContextActivateUpCnxState
	getSubscribedNssaiForRegistration     = getSubscribedNssai
	communicateWithUDMForRegistration     = communicateWithUDM
	handleRequestedNssaiForRegistration   = handleRequestedNssai
	assignLadnInfoForRegistration         = assignLadnInfo
	sendSearchNFInstancesForRegistration  = consumer.SendSearchNFInstances
	amPolicyControlCreateForRegistration  = consumer.AMPolicyControlCreate
	sendRegistrationAcceptForRegistration = gmm_message.SendRegistrationAccept
	selectSmsfForRegistration             = consumer.SelectSmsf
	activateSmsAtSmsf                     = consumer.ActivateSms
	deactivateSmsAtSmsf                   = consumer.DeactivateSms
	sendUplinkSmsToSmsf                   = consumer.SendUplinkSms
)

// removePendingPayloadFiles deletes the temp files openapi.Decode created for a pending
// message's binary parts.
//
// Payloads prefers the bytes captured when the message was stored and may never touch the
// files, but nothing else removes them: the producer already drains and removes them for
// the common case, so finding them gone here is expected, not a leak to warn about. One
// file per paged UE that predates payload capture, and a UE paged repeatedly leaves one per
// attempt.
func removePendingPayloadFiles(m *context.N1N2Message) {
	if m == nil {
		return
	}

	for _, f := range []*os.File{
		m.Request.GetBinaryDataN1Message(),
		m.Request.GetBinaryDataN2Information(),
	} {
		if err := util.CleanupBinaryTempFile(f); err != nil {
			logger.GmmLog.Warnw("Could not remove a pending N1N2 message temp file", "error", err)
		}
	}
}

func HandleULNASTransport(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType,
	ulNasTransport *nasMessage.ULNASTransport,
) error {
	ue.GmmLog.Infow("Uplink NAS transport received", ue.LogFacts("access", anType)...)

	if ue.MacFailed {
		return fmt.Errorf("NAS message integrity check failed")
	}

	switch ulNasTransport.GetPayloadContainerType() {
	// TS 24.501 5.4.5.2.3 case a)
	case nasMessage.PayloadContainerTypeN1SMInfo:
		return transport5GSMMessage(ctx, ue, anType, ulNasTransport)
	case nasMessage.PayloadContainerTypeSMS:
		return transportSMSMessage(ctx, ue, anType, ulNasTransport.GetPayloadContainerContents())
	case nasMessage.PayloadContainerTypeLPP:
		return transportLPPMessage(ue, ulNasTransport)
	case nasMessage.PayloadContainerTypeSOR:
		return fmt.Errorf("PayloadContainerTypeSOR has not been implemented yet in UL NAS TRANSPORT")
	case nasMessage.PayloadContainerTypeUEPolicy:
		ue.GmmLog.Infow("UE policy container passed to the PCF", ue.LogFacts()...)
		callback.SendN1MessageNotify(ue, models.N1MESSAGECLASS_UPDP,
			ulNasTransport.GetPayloadContainerContents(), nil)
	case nasMessage.PayloadContainerTypeUEParameterUpdate:
		ue.GmmLog.Infow("UE parameters update passed to the UDM", ue.LogFacts()...)
		upuMac, err := nasConvert.UpuAckToModels(ulNasTransport.GetPayloadContainerContents())
		if err != nil {
			return err
		}
		err = consumer.PutUpuAck(ctx, ue, upuMac)
		if err != nil {
			return err
		}
		ue.GmmLog.Debugw("UpuMac in UPU ACK NAS Msg", "upu_mac", upuMac)
	case nasMessage.PayloadContainerTypeMultiplePayload:
		return fmt.Errorf("PayloadContainerTypeMultiplePayload has not been implemented yet in UL NAS TRANSPORT")
	}
	return nil
}

func transport5GSMMessage(
	ctx ctxt.Context,
	ue *context.AmfUe,
	anType models.AccessType,
	ulNasTransport *nasMessage.ULNASTransport,
) error {
	ue.GmmLog.Infow("5GSM message from the UE passed to the SMF", ue.LogFacts("access", anType)...)

	smMsg := ulNasTransport.GetPayloadContainerContents()

	pduID, err := pduSessionIDFromUL(ulNasTransport)
	if err != nil {
		return err
	}

	if ulNasTransport.OldPDUSessionID != nil {
		ue.GmmLog.Warnw("SSC mode 3 is not supported: the request is not forwarded", ue.LogFacts()...)
		if err := sendNotForwarded(ue, anType, smMsg, pduID); err != nil {
			return fmt.Errorf("ssc mode3 operation has not been implemented yet: %w", err)
		}
		return fmt.Errorf("ssc mode3 operation has not been implemented yet")
	}

	smCtx, has := ue.SmContextFindByPDUSessionID(pduID)
	requestType := ulNasTransport.RequestType

	if isEmergencyRequest(requestType) {
		ue.GmmLog.Warnw("Emergency PDU sessions are not supported", ue.LogFacts()...)
		if err := sendNotForwarded(ue, anType, smMsg, pduID); err != nil {
			ue.GmmLog.Warnw("Could not tell the UE that its message was not forwarded", ue.LogFacts("access", anType, "pdu_session_id", pduID, "error", err)...)
		}
		return nil
	}

	// A Request type of "initial request" only means "establish a new session" when the
	// payload actually is one. Per TS 24.501 subclause 5.4.5.2.2 the Request type IE is carried
	// on a PDU SESSION MODIFICATION REQUEST as well, so a UE that sets "initial request" there
	// would otherwise have its established session discarded here and released below.
	//
	// Guarded on `has` as well as on the Request type, and in that order: only a request against
	// a session that already exists can be misclassified, and both readers below are reached only
	// when one does. A genuine first establishment is the common case on this hot path and must
	// not pay for a decode whose answer it never consults.
	establishmentOnExistingSession := has && isInitialRequest(requestType) &&
		isEstablishmentRequestFromUE(smMsg, ue)

	if establishmentOnExistingSession {
		ue.SmContextList.Delete(pduID)
		has, smCtx = false, nil
	}

	if !has && is5GSMStatusFromUE(smMsg, ue) {
		return nil
	}

	if has {
		if requestType == nil {
			return forward5GSMMessageToSMF(ctx, ue, anType, pduID, smCtx, smMsg)
		}

		switch requestType.GetRequestTypeValue() {
		case nasMessage.ULNASTransportRequestTypeInitialRequest:
			if !establishmentOnExistingSession {
				// Request type says "initial request" but the payload is not an establishment
				// request. Forward it and let the SMF answer; releasing the session here would
				// punish the subscriber for the UE's malformed signalling.
				//
				// This condition is always true as the code stands: an establishment request on an
				// existing session is consumed by the delete above, which clears `has` and so skips
				// this switch entirely. It is written as a condition rather than dropped because
				// what follows it tears down a working session, and that call should depend on the
				// payload check explicitly rather than on the reachability of a block above it.
				ue.GmmLog.Warnw("Initial request without a PDU session establishment request: forwarded to the SMF anyway", ue.LogFacts("pdu_session_id", pduID)...)
				return forward5GSMMessageToSMF(ctx, ue, anType, pduID, smCtx, smMsg)
			}
			return releaseDuplicatePDUSession(ctx, ue, anType, pduID, smCtx, smMsg, ulNasTransport)

		case nasMessage.ULNASTransportRequestTypeExistingPduSession:
			if ue.InAllowedNssai(smCtx.Snssai(), anType) {
				return forward5GSMMessageToSMF(ctx, ue, anType, pduID, smCtx, smMsg)
			}
			ue.GmmLog.Errorw("S-nssai is not allowed for access type (pdu session id)", "sm_ctx", tossilog.Text(smCtx.Snssai()), "an_type", anType, "pdu_id", pduID)
			if err := sendNotForwarded(ue, anType, smMsg, pduID); err != nil {
				ue.GmmLog.Warnw("Could not tell the UE that its message was not forwarded", ue.LogFacts("access", anType, "pdu_session_id", pduID, "error", err)...)
			}
			return nil

		default:
			return forward5GSMMessageToSMF(ctx, ue, anType, pduID, smCtx, smMsg)
		}
	}

	if requestType == nil {
		return nil
	}

	switch requestType.GetRequestTypeValue() {
	case nasMessage.ULNASTransportRequestTypeInitialRequest:
		snssai, err := pickSnssai(ulNasTransport, ue, anType)
		if err != nil {
			return err
		}
		dnn := pickDNN(ulNasTransport, ue, snssai)

		newSmCtx, cause, err := selectSmf(ctx, ue, anType, pduID, snssai, dnn)
		if err != nil {
			ue.GmmLog.Errorw("Select SMF failed", "error", err)
			m := new(nas.Message)
			if err = m.PlainNasDecode(&smMsg); err != nil {
				ue.GmmLog.Errorw("Could not decode NAS message", "error", err)
				return fmt.Errorf("failed SMF selection process: could not decode NAS message: %w", err)
			}
			if m.GsmHeader.GetMessageType() != nas.MsgTypePDUSessionEstablishmentRequest {
				ue.GmmLog.Errorw("Expected PDU Session Establishment Request, got", "msg_type_pdu_session_establishment_request", tossilog.Text(nas.MsgTypePDUSessionEstablishmentRequest), "message_type", tossilog.Text(m.GsmHeader.GetMessageType()))
				return fmt.Errorf("failed SMF selection process: expected PDU Session Establishment Request, got %d", m.GsmHeader.GetMessageType())
			}
			pti := m.PDUSessionEstablishmentRequest.GetPTI()
			m.GsmHeader.SetMessageType(nas.MsgTypePDUSessionEstablishmentReject)
			m.PDUSessionEstablishmentRequest = nil
			m.PDUSessionEstablishmentReject = nasMessage.NewPDUSessionEstablishmentReject(0x0)
			m.PDUSessionEstablishmentReject.SetMessageType(nas.MsgTypePDUSessionEstablishmentReject)
			m.PDUSessionEstablishmentReject.SetExtendedProtocolDiscriminator(nasMessage.Epd5GSSessionManagementMessage)
			m.PDUSessionEstablishmentReject.SetPDUSessionID(uint8(pduID))
			m.PDUSessionEstablishmentReject.SetPTI(pti)
			m.PDUSessionEstablishmentReject.SetCauseValue(cause)
			var nasPdu []byte
			nasPdu, err = m.PlainNasEncode()
			if err != nil {
				ue.GmmLog.Errorw("Error encoding NAS message", "error", err)
				return fmt.Errorf("failed SMF selection process: error encoding NAS message: %w", err)
			}
			sendDLNASTransport(ue.GetRanUe(anType), anType, nasMessage.PayloadContainerTypeN1SMInfo,
				nasPdu, pduID, cause, nil, 0)
			return nil
		}

		_, smCtxRef, errResp, prob, err := sendCreateSmContextRequest(ctx, ue, newSmCtx, nil, smMsg)
		if err != nil {
			ue.GmmLog.Errorw("CreateSmContextRequest failed", "error", err)
			return nil
		}
		if prob != nil {
			return fmt.Errorf("failed to create smContext[pduSessionID: %d], Error[%v]", pduID, prob)
		}
		if errResp != nil {
			ue.GmmLog.Warnw("The SMF rejected the PDU session establishment", ue.LogFacts("pdu_session_id", pduID)...)
			binaryDataN1SmMessage, err := util.ReadAndCleanupBinaryTempFile(errResp.GetBinaryDataN1SmMessage())
			if err != nil {
				ue.GmmLog.Errorw("Could not read N1 SM message", "error", err)
				return fmt.Errorf("could not read N1 SM message: %w", err)
			}
			// The SMF can refuse without attaching a reject, in which case its response
			// carries jsonData alone. There is nothing to relay then, and an empty
			// payload container is not a message the UE can act on.
			if len(binaryDataN1SmMessage) == 0 {
				ue.GmmLog.Warnw("The SMF's rejection carries no message for the UE", ue.LogFacts("pdu_session_id", pduID)...)
				return nil
			}
			sendDLNASTransport(ue.GetRanUe(anType), anType, nasMessage.PayloadContainerTypeN1SMInfo,
				binaryDataN1SmMessage, pduID, 0, nil, 0)
			return nil
		}

		newSmCtx.SetSmContextRef(smCtxRef)
		newSmCtx.SetUserLocation(ue.GetLocation())
		ue.StoreSmContext(pduID, newSmCtx)
		ue.GmmLog.Infow("PDU session context created at the SMF", ue.LogFacts("pdu_session_id", pduID, "dnn", newSmCtx.Dnn(),
			"slice", context.SnssaiText(newSmCtx.Snssai()), "smf", newSmCtx.SmfID())...)
		ue.PublishUeCtxtInfo(anType)
		return nil

	case nasMessage.ULNASTransportRequestTypeModificationRequest,
		nasMessage.ULNASTransportRequestTypeExistingPduSession:
		if ue.UeContextInSmfData == nil {
			if err := sendNotForwarded(ue, anType, smMsg, pduID); err != nil {
				ue.GmmLog.Warnw("Could not tell the UE that its message was not forwarded", ue.LogFacts("access", anType, "pdu_session_id", pduID, "error", err)...)
			}
			return nil
		}
		pid := fmt.Sprintf("%d", pduID)
		ueInSmf, ok := ue.UeContextInSmfData.GetPduSessions()[pid]
		if !ok {
			if err := sendNotForwarded(ue, anType, smMsg, pduID); err != nil {
				ue.GmmLog.Warnw("Could not tell the UE that its message was not forwarded", ue.LogFacts("access", anType, "pdu_session_id", pduID, "error", err)...)
			}
			return nil
		}

		smCtx = context.NewSmContext(pduID)
		smCtx.SetAccessType(anType)
		smCtx.SetSmfID(ueInSmf.SmfInstanceId)
		smCtx.SetDnn(ueInSmf.Dnn)
		smCtx.SetPlmnID(ueInSmf.PlmnId)
		ue.StoreSmContext(pduID, smCtx)

		return forward5GSMMessageToSMF(ctx, ue, anType, pduID, smCtx, smMsg)

	default:
		return nil
	}
}

func pduSessionIDFromUL(ul *nasMessage.ULNASTransport) (int32, error) {
	if ul.PduSessionID2Value == nil {
		return 0, errors.New("pdu session id is nil")
	}
	return int32(ul.GetPduSessionID2Value()), nil
}

func isEmergencyRequest(rt *nasType.RequestType) bool {
	if rt == nil {
		return false
	}
	switch rt.GetRequestTypeValue() {
	case nasMessage.ULNASTransportRequestTypeInitialEmergencyRequest,
		nasMessage.ULNASTransportRequestTypeExistingEmergencyPduSession:
		return true
	default:
		return false
	}
}

func isInitialRequest(requestType *nasType.RequestType) bool {
	return requestType != nil && requestType.GetRequestTypeValue() == nasMessage.ULNASTransportRequestTypeInitialRequest
}

func is5GSMStatusFromUE(smMsg []byte, ue *context.AmfUe) bool {
	if len(smMsg) == 0 {
		return false
	}
	msg := new(nas.Message)
	if err := msg.PlainNasDecode(&smMsg); err != nil {
		ue.GmmLog.Errorw("Could not decode Nas message", "error", err)
		return false
	}
	if msg.GsmMessage != nil && msg.Status5GSM != nil {
		ue.GmmLog.Warnw("Received 5GSM Status message from UE", "cause_value", msg.Status5GSM.GetCauseValue())
		return true
	}
	return false
}

// isEstablishmentRequestFromUE reports whether the N1 SM payload is a PDU SESSION
// ESTABLISHMENT REQUEST. The Request type IE alone cannot answer that: it is carried on a
// PDU SESSION MODIFICATION REQUEST too, and only the payload says which procedure the UE
// is running.
func isEstablishmentRequestFromUE(smMsg []byte, ue *context.AmfUe) bool {
	if len(smMsg) == 0 {
		return false
	}
	msg := new(nas.Message)
	if err := msg.PlainNasDecode(&smMsg); err != nil {
		ue.GmmLog.Errorw("Could not decode Nas message", "error", err)
		return false
	}
	// The order of these two operands is load-bearing. nas.Message embeds *GsmMessage, which
	// embeds GsmHeader by value, so msg.GsmHeader dereferences the pointer — reading it when
	// GsmMessage is nil panics. The short circuit is the nil check.
	return msg.GsmMessage != nil &&
		msg.GsmHeader.GetMessageType() == nas.MsgTypePDUSessionEstablishmentRequest
}

func sendNotForwarded(ue *context.AmfUe, anType models.AccessType, smMsg []byte, pduID int32) error {
	ranUe := ue.GetRanUe(anType)
	if ranUe == nil {
		err := fmt.Errorf("no RAN UE for access %s, cannot send DL NAS Transport (pdu=%d)", anType, pduID)
		ue.GmmLog.Warnw("Send not forwarded failed", "error", err)
		return err
	}
	sendDLNASTransport(ranUe, anType, nasMessage.PayloadContainerTypeN1SMInfo,
		smMsg, pduID, nasMessage.Cause5GMMPayloadWasNotForwarded, nil, 0)
	return nil
}

func releaseDuplicatePDUSession(
	ctx ctxt.Context,
	ue *context.AmfUe,
	anType models.AccessType,
	pduID int32,
	smCtx *context.SmContext,
	smMsg []byte,
	ulNasTransport *nasMessage.ULNASTransport,
) error {
	smCtx.StoreULNASTransport(ulNasTransport)

	update := models.NewSmContextUpdateData()
	update.SetRelease(true)
	update.SetCause(models.CAUSE_REL_DUE_TO_DUPLICATE_SESSION_ID)
	update.SetSmContextStatusUri(fmt.Sprintf("%s/namf-callback/v1/smContextStatus/%s/%d",
		ue.ServingAMF.GetIPv4Uri(), ue.GetGuti(), pduID))
	ue.GmmLog.Warnw("The UE reused a PDU session ID: its old session is released first", ue.LogFacts("pdu_session_id", pduID)...)
	smCtx.SetDuplicatedPduSessionID(true)

	resp, _, _, err := consumer.SendUpdateSmContextRequest(ctx, smCtx, *update, nil, nil)
	if err != nil {
		return err
	}
	if resp == nil {
		err = fmt.Errorf("pdu session ID[%d] can't be released in DUPLICATE_SESSION_ID case", pduID)
		ue.GmmLog.Errorw("Release duplicate PDU session failed", "error", err)
		if err = sendNotForwarded(ue, anType, smMsg, pduID); err != nil {
			ue.GmmLog.Warnw("Could not tell the UE that its message was not forwarded", ue.LogFacts("access", anType, "pdu_session_id", pduID, "error", err)...)
		}
		return nil
	}

	smCtx.SetUserLocation(ue.GetLocation())
	n2, err := util.ReadAndCleanupBinaryTempFile(resp.GetBinaryDataN2SmInformation())
	if err != nil {
		ue.GmmLog.Errorw("Could not read N2 SM information", "error", err)
		return fmt.Errorf("could not read N2 SM information: %w", err)
	}
	if n2 != nil {
		switch resp.JsonData.GetN2SmInfoType() {
		case models.N2SMINFOTYPE_PDU_RES_REL_CMD:
			ue.GmmLog.Debugw("AMF transfer NGAP PDU session resource release command from SMF")
			var list ngapType.PDUSessionResourceToReleaseListRelCmd
			ngap_message.AppendPDUSessionResourceToReleaseListRelCmd(&list, pduID, n2)
			ngap_message.SendPDUSessionResourceReleaseCommand(ue.GetRanUe(anType), nil, list)
		}
	}
	return nil
}

func pickSnssai(ulNasTransport *nasMessage.ULNASTransport, ue *context.AmfUe, anType models.AccessType) (models.Snssai, error) {
	if ulNasTransport.SNSSAI != nil {
		return nasConvert.SnssaiToModels(ulNasTransport.SNSSAI), nil
	}
	if allowed := ue.GetAllowedNssai(anType); len(allowed) > 0 {
		return allowed[0].AllowedSnssai, nil
	}
	return models.Snssai{}, errors.New("ue doesn't have allowedNssai")
}

func pickDNN(ulNasTransport *nasMessage.ULNASTransport, ue *context.AmfUe, snssai models.Snssai) string {
	if ulNasTransport.DNN != nil {
		return string(ulNasTransport.GetDNN())
	}

	if ue.SmfSelectionData != nil {
		key := util.SnssaiModelsToHex(snssai)
		if info, ok := ue.SmfSelectionData.GetSubscribedSnssaiInfos()[key]; ok {
			for _, d := range info.DnnInfos {
				if d.GetDefaultDnnIndicator() {
					return *d.GetDnn().String
				}
			}
		}
	}

	if len(ue.ServingAMF.SupportDnnLists) > 0 {
		ue.GmmLog.Warnw("The UE's subscription names no DNN: using the default", ue.LogFacts("dnn", ue.ServingAMF.SupportDnnLists[0])...)
		return ue.ServingAMF.SupportDnnLists[0]
	}
	ue.GmmLog.Warnw("The UE's subscription names no DNN: using the default", ue.LogFacts("dnn", defaultDnn)...)
	return defaultDnn
}

func forward5GSMMessageToSMF(
	ctx ctxt.Context,
	ue *context.AmfUe,
	accessType models.AccessType,
	pduSessionID int32,
	smContext *context.SmContext,
	smMessage []byte,
) error {
	n1SmMsg := models.NewRefToBinaryData("N1SmMsg")
	smContextUpdateData := models.SmContextUpdateData{
		N1SmMsg: n1SmMsg,
	}
	smContextUpdateData.SetPei(ue.GetPei())
	// A copy, not &ue.Location: that field is guarded by identityMu and read from other goroutines.
	if location := ue.GetLocation(); !context.CompareUserLocation(location, smContext.UserLocation()) {
		smContextUpdateData.SetUeLocation(location)
	}

	if accessType != smContext.AccessType() {
		smContextUpdateData.SetAnType(accessType)
	}

	response, errResponse, problemDetail, err := sendUpdateSmContextRequest(ctx, smContext,
		smContextUpdateData, smMessage, nil)

	if err != nil {
		// TODO: error handling
		ue.GmmLog.Errorw("Update SMContext error [pduSessionID] failed", "pdu_session_id", pduSessionID, "error", err)
		return nil
	} else if problemDetail != nil {
		ue.GmmLog.Errorw("Update SMContext failed [pduSessionID]", "pdu_session_id", pduSessionID, "problem_detail", tossilog.Text(problemDetail))
		return nil
	} else if errResponse != nil {
		errJSON := errResponse.GetJsonData()
		n1Msg, err := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN1SmMessage())
		if err != nil {
			ue.GmmLog.Errorw("Could not read N1 SM message", "error", err)
			return fmt.Errorf("could not read N1 SM message: %w", err)
		}
		ue.GmmLog.Warnw("The SMF rejected the PDU session modification", ue.LogFacts("pdu_session_id", pduSessionID,
			"cause", errJSON.Error.GetCause())...)
		if len(n1Msg) > 0 {
			sendDLNASTransport(ue.GetRanUe(accessType), accessType, nasMessage.PayloadContainerTypeN1SMInfo,
				n1Msg, pduSessionID, 0, nil, 0)
		}
		// TODO: handle n2 info transfer
	} else if response != nil {
		// update SmContext in AMF
		smContext.SetAccessType(accessType)
		smContext.SetUserLocation(ue.GetLocation())

		responseData := response.GetJsonData()
		var n1Msg []byte
		n2SmInfo, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
		if err != nil {
			ue.GmmLog.Errorw("Could not read N2 SM information", "error", err)
			return fmt.Errorf("could not read N2 SM information: %w", err)
		}
		if response.GetBinaryDataN1SmMessage() != nil {
			ue.GmmLog.Debugw("Receive N1 SM Message from SMF")
			binaryDataN1SmMessage, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN1SmMessage())
			if err != nil {
				ue.GmmLog.Errorw("Could not read N1 SM message", "error", err)
				return fmt.Errorf("could not read N1 SM message: %w", err)
			}
			n1Msg, err = gmm_message.BuildDLNASTransport(ue, accessType, nasMessage.PayloadContainerTypeN1SMInfo,
				binaryDataN1SmMessage, uint8(pduSessionID), nil, nil, 0)
			if err != nil {
				return err
			}
		}

		if response.BinaryDataN2SmInformation != nil {
			ue.GmmLog.Debugw("Receive N2 SM Information from SMF", "response_data", responseData)
			switch responseData.GetN2SmInfoType() {
			case models.N2SMINFOTYPE_PDU_RES_MOD_REQ:
				list := ngapType.PDUSessionResourceModifyListModReq{}
				ngap_message.AppendPDUSessionResourceModifyListModReq(&list, pduSessionID, n1Msg, n2SmInfo)
				ngap_message.SendPDUSessionResourceModifyRequest(ue.GetRanUe(accessType), list)
			case models.N2SMINFOTYPE_PDU_RES_REL_CMD:
				list := ngapType.PDUSessionResourceToReleaseListRelCmd{}
				ngap_message.AppendPDUSessionResourceToReleaseListRelCmd(&list, pduSessionID, n2SmInfo)
				ngap_message.SendPDUSessionResourceReleaseCommand(ue.GetRanUe(accessType), n1Msg, list)
			default:
				return fmt.Errorf("error N2 SM information type[%s]", responseData.GetN2SmInfoType())
			}
		} else if n1Msg != nil {
			ue.GmmLog.Debugw("AMF forward Only N1 SM Message to UE")
			ngap_message.SendDownlinkNasTransport(ue.GetRanUe(accessType), n1Msg, nil)
		}
	}
	ue.PublishUeCtxtInfo(accessType)
	return nil
}

// Handle cleartext IEs of Registration Request, which cleattext IEs defined in TS 24.501 4.4.6
func HandleRegistrationRequest(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType, procedureCode int64,
	registrationRequest *nasMessage.RegistrationRequest,
) error {
	var guamiFromUeGuti models.Guami
	amfSelf := context.AMF_Self()

	if ue == nil {
		return fmt.Errorf("AmfUe is nil")
	}

	regType, followOn := "-", false
	if registrationRequest != nil {
		regType = context.RegistrationTypeText(registrationRequest.NgksiAndRegistrationType5GS.GetRegistrationType5GS())
		followOn = registrationRequest.NgksiAndRegistrationType5GS.GetFOR() == 1
	}
	ue.RegistrationStart = time.Now()
	ue.GmmLog.Infow("Registration request received", ue.LogFacts("type", regType, "follow_on", followOn, "access", anType,
		"gnb", ue.GnbName(anType))...)

	ranUe := ue.GetRanUe(anType)
	if ranUe == nil {
		return fmt.Errorf("RanUe[%v] is nil", anType)
	}

	// MacFailed is set if plain Registration Request message received with GUTI/SUCI or
	// integrity protected Registration Reguest message received but mac verification Failed
	if ue.MacFailed {
		amfSelf.ReAllocateGutiToUe(ue)
		ue.SecurityContextAvailable = false
	}

	ue.SetOnGoing(anType, &context.OnGoingProcedureWithPrio{
		Procedure: context.OnGoingProcedureRegistration,
	})

	if ue.T3513 != nil {
		ue.T3513.Stop()
		ue.T3513 = nil // clear the timer
	}
	if ue.T3565 != nil {
		ue.T3565.Stop()
		ue.T3565 = nil // clear the timer
	}

	// TS 24.501 8.2.6.21: if the UE is sending a REGISTRATION REQUEST message as an initial NAS message,
	// the UE has a valid 5G NAS security context and the UE needs to send non-cleartext IEs
	// TS 24.501 4.4.6: When the UE sends a REGISTRATION REQUEST or SERVICE REQUEST message that includes a NAS message
	// container IE, the UE shall set the security header type of the initial NAS message to "integrity protected"
	if registrationRequest.NASMessageContainer != nil {
		contents := registrationRequest.GetNASMessageContainerContents()

		// TS 24.501 4.4.6: When the UE sends a REGISTRATION REQUEST or SERVICE REQUEST message that includes a NAS
		// message container IE, the UE shall set the security header type of the initial NAS message to
		// "integrity protected"; then the AMF shall decipher the value part of the NAS message container IE
		err := security.NASEncrypt(ue.CipheringAlg, ue.KnasEnc, ue.ULCount.Get(), nas_security.GetBearerType(anType),
			security.DirectionUplink, contents)
		if err != nil {
			ue.SecurityContextAvailable = false
		} else {
			m := nas.NewMessage()
			if err := m.GmmMessageDecode(&contents); err != nil {
				return err
			}

			messageType := m.GmmHeader.GetMessageType()
			if messageType != nas.MsgTypeRegistrationRequest {
				return errors.New("the payload of NAS Message Container is not Registration Request")
			}
			// TS 24.501 4.4.6: The AMF shall consider the NAS message that is obtained from the NAS message container
			// IE as the initial NAS message that triggered the procedure
			registrationRequest = m.RegistrationRequest
		}
		// TS 33.501 6.4.6 step 3: if the initial NAS message was protected but did not pass the integrity check
		ue.RetransmissionOfInitialNASMsg = ue.MacFailed
	}

	ue.RegistrationRequest = registrationRequest
	ue.SetRegistrationType5GS(registrationRequest.GetRegistrationType5GS())
	metrics.IncrementRegistrationAttempts(registrationRequest.GetRegistrationType5GS(),
		gmm_message.RequestedSnssaiLabels(registrationRequest))
	switch ue.GetRegistrationType5GS() {
	case nasMessage.RegistrationType5GSInitialRegistration:
		ue.GmmLog.Debugw("RegistrationType: Initial Registration")
	case nasMessage.RegistrationType5GSMobilityRegistrationUpdating:
		ue.GmmLog.Debugw("RegistrationType: Mobility Registration Updating")
	case nasMessage.RegistrationType5GSPeriodicRegistrationUpdating:
		ue.GmmLog.Debugw("RegistrationType: Periodic Registration Updating")
	case nasMessage.RegistrationType5GSEmergencyRegistration:
		return fmt.Errorf("not Supportted RegistrationType: Emergency Registration")
	case nasMessage.RegistrationType5GSReserved:
		ue.SetRegistrationType5GS(nasMessage.RegistrationType5GSInitialRegistration)
		ue.GmmLog.Debugw("RegistrationType: Reserved")
	default:
		ue.GmmLog.Debugw("RegistrationType, chage state to InitialRegistration", "registration_type", tossilog.Lazy(ue.GetRegistrationType5GS()))
		ue.SetRegistrationType5GS(nasMessage.RegistrationType5GSInitialRegistration)
	}

	mobileIdentity5GSContents := registrationRequest.GetMobileIdentity5GSContents()
	if len(mobileIdentity5GSContents) == 0 {
		return fmt.Errorf("empty MobileIdentity5GS contents in Registration Request")
	}
	ue.IdentityTypeUsedForRegistration = nasConvert.GetTypeOfIdentity(mobileIdentity5GSContents[0])
	switch ue.IdentityTypeUsedForRegistration { // get type of identity
	case nasMessage.MobileIdentity5GSTypeNoIdentity:
		ue.GmmLog.Debugw("No Identity")
	case nasMessage.MobileIdentity5GSTypeSuci:
		var plmnId string
		var err error
		ue.Suci, plmnId, err = nasConvert.SuciToString(mobileIdentity5GSContents)
		if err != nil {
			return fmt.Errorf("decode SUCI failed: %w", err)
		}
		plmnID, err := util.PlmnIdStringToModels(plmnId)
		if err != nil {
			err = fmt.Errorf("invalid SUCI: %w", err)
			ue.GmmLog.Errorw("Registration request failed", "error", err)
			return err
		}
		ue.PlmnId = plmnID
		ue.GmmLog.Debugw("SUCI", "suci", ue.Suci)
	case nasMessage.MobileIdentity5GSType5gGuti:
		guamiFromUeGutiTmp, guti := nasConvert.GutiToString(mobileIdentity5GSContents)
		guamiFromUeGuti = guamiFromUeGutiTmp
		ue.GmmLog.Debugw("GUTI", "guti", guti)
		guamiMatched := false
		for _, servedGuami := range amfSelf.ServedGuamiList {
			if reflect.DeepEqual(guamiFromUeGuti, servedGuami) {
				guamiMatched = true
				break
			}
		}
		if guamiMatched {
			ue.SetGuti(guti)
			ue.ServingAmfChanged = false
		} else {
			ue.GmmLog.Warnw("GUAMI mismatch/not-served GUAMI from UE")
			ue.GmmLog.Debugw("Serving AMF has changed but 5G-Core is not supporting for now")
			ue.ServingAmfChanged = false
		}
	case nasMessage.MobileIdentity5GSTypeImei:
		imei := nasConvert.PeiToString(mobileIdentity5GSContents)
		ue.SetPei(imei)
		ue.GmmLog.Debugw("PEI", "pei", imei)
	case nasMessage.MobileIdentity5GSTypeImeisv:
		imeisv := nasConvert.PeiToString(mobileIdentity5GSContents)
		ue.SetPei(imeisv)
		ue.GmmLog.Debugw("PEI", "pei", imeisv)
	}

	// NgKsi: TS 24.501 9.11.3.32
	switch registrationRequest.GetTSC() {
	case nasMessage.TypeOfSecurityContextFlagNative:
		ue.NgKsi.Tsc = models.SCTYPE_NATIVE
	case nasMessage.TypeOfSecurityContextFlagMapped:
		ue.NgKsi.Tsc = models.SCTYPE_MAPPED
	}
	ue.NgKsi.Ksi = int32(registrationRequest.NgksiAndRegistrationType5GS.GetNasKeySetIdentifiler())
	if ue.NgKsi.Tsc == models.SCTYPE_NATIVE && ue.NgKsi.Ksi != 7 {
	} else {
		ue.NgKsi.Tsc = models.SCTYPE_NATIVE
		ue.NgKsi.Ksi = 0
	}

	// Copy UserLocation from ranUe. The setters take identityMu, because the
	// Namf_EventExposure, Namf_Location, Namf_MT and OAM handlers read these fields
	// on their own HTTP goroutines while this procedure runs.
	ue.SetLocation(ranUe.Location)
	ue.SetTai(ranUe.Tai)

	// Set ue.RatType from the access type. Without this, ue.RatType stays
	// empty during normal registration and downstream SBI consumers
	// (Nsmf_PDUSession CreateSMContext, Namf_Communication, location and
	// MT services) send an empty ratType.
	//
	// Decided from ranUe rather than from ue, whose copies were just taken from it,
	// so that the derivation does not read fields this goroutine has published to
	// the handlers. Seeded with the current value because neither switch has a
	// default: an access type that matches no arm must leave RatType as it was.
	ratType := ue.GetRatType()
	switch anType {
	case models.ACCESSTYPE__3_GPP_ACCESS:
		switch {
		case ranUe.Location.NrLocation != nil:
			ratType = models.RATTYPE_NR
		case ranUe.Location.EutraLocation != nil:
			ratType = models.RATTYPE_EUTRA
		}
	case models.ACCESSTYPE_NON_3_GPP_ACCESS:
		ratType = models.RATTYPE_WLAN
	}

	// Rel-18 NR-NTN: if the serving RAN advertised RATInformation for this
	// TAC at NGSetup, upgrade the generic NR RatType to the orbit-specific
	// value (NR_LEO/NR_MEO/NR_GEO/NR_OTHER_SAT) per 3GPP TS 29.571.
	if ratType == models.RATTYPE_NR && ranUe.Ran != nil {
		if ratInfo := ranUe.Ran.RatInformationForTAC(ranUe.Tai.Tac); ratInfo != nil {
			switch ratInfo.Value {
			case ngapType.RATInformationPresentNRLEO:
				ratType = models.RATTYPE_NR_LEO
			case ngapType.RATInformationPresentNRMEO:
				ratType = models.RATTYPE_NR_MEO
			case ngapType.RATInformationPresentNRGEO:
				ratType = models.RATTYPE_NR_GEO
			case ngapType.RATInformationPresentNROTHERSAT:
				ratType = models.RATTYPE_NR_OTHER_SAT
			}
		}
	}
	ue.SetRatType(ratType)

	// Check TAI
	taiList := make([]models.Tai, len(amfSelf.SupportTaiLists))
	copy(taiList, amfSelf.SupportTaiLists)
	for i := range taiList {
		taiList[i].Tac = util.TACConfigToModels(taiList[i].Tac)
	}
	if !context.InTaiList(ue.Tai, taiList) {
		gmm_message.SendRegistrationReject(ranUe, nasMessage.Cause5GMMTrackingAreaNotAllowed, "")
		return fmt.Errorf("registration reject[Tracking area not allowed]")
	}

	if registrationRequest.UESecurityCapability != nil {
		ue.UESecurityCapability = *registrationRequest.UESecurityCapability
	} else {
		gmm_message.SendRegistrationReject(ranUe, nasMessage.Cause5GMMProtocolErrorUnspecified, "")
		return fmt.Errorf("UESecurityCapability is nil")
	}
	// TODO (TS 23.502 4.2.2.2 step 4): if UE's 5g-GUTI is included & serving AMF has changed
	// since last registration procedure, new AMF may invoke Namf_Communication_UEContextTransfer
	// to old AMF, including the complete registration request nas msg, to request UE's SUPI & UE Context
	if ue.ServingAmfChanged {
		var transferReason models.TransferReason
		switch ue.GetRegistrationType5GS() {
		case nasMessage.RegistrationType5GSInitialRegistration:
			transferReason = models.TRANSFERREASON_INIT_REG
		case nasMessage.RegistrationType5GSMobilityRegistrationUpdating:
			fallthrough
		case nasMessage.RegistrationType5GSPeriodicRegistrationUpdating:
			transferReason = models.TRANSFERREASON_MOBI_REG
		}

		searchOpt := func(request Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) Nnrf_NFDiscovery.ApiSearchNFInstancesRequest {
			return request.Guami(guamiFromUeGuti)
		}
		err := consumer.SearchAmfCommunicationInstance(ctx, ue, amfSelf.NrfUri, models.NFTYPE_AMF, models.NFTYPE_AMF, searchOpt)
		if err != nil {
			ue.GmmLog.Errorw("[GMM]", "error", err)
			return err
		}

		ueContextTransferRspData, problemDetails, err := consumer.UEContextTransferRequest(ctx, ue, anType, transferReason)
		if problemDetails != nil {
			if problemDetails.GetCause() == "INTEGRITY_CHECK_FAIL" || problemDetails.GetCause() == "CONTEXT_NOT_FOUND" {
				ue.GmmLog.Warnw("Can not retrieve UE Context from old AMF[Cause]", "cause", problemDetails.Cause)
			} else {
				ue.GmmLog.Warnw("UE Context Transfer Request Failed Problem", "problem_details", tossilog.Text(problemDetails))
			}
			ue.SecurityContextAvailable = false // need to start authentication procedure later
		} else if err != nil {
			ue.GmmLog.Errorw("UE Context Transfer Request failed", "error", err)
		} else {
			ue.CopyDataFromUeContextModel(ueContextTransferRspData.GetUeContext())
		}
	}
	return nil
}

func IdentityVerification(ue *context.AmfUe) bool {
	return ue.GetSupi() != "" || len(ue.Suci) != 0
}

func HandleInitialRegistration(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType) error {
	ue.GmmLog.Infow("Initial registration started", ue.LogFacts("access", anType, "gnb", ue.GnbName(anType))...)

	ranUe := ue.GetRanUe(anType)
	if ranUe == nil {
		return fmt.Errorf("RanUe[%v] is nil", anType)
	}

	registrationRequest := ue.RegistrationRequest
	if registrationRequest == nil {
		ue.GmmLog.Errorw("Registration request is nil")
		gmm_message.SendRegistrationReject(ranUe, nasMessage.Cause5GMMProtocolErrorUnspecified, "")
		return fmt.Errorf("registration request is nil")
	}

	amfSelf := context.AMF_Self()

	ue.ClearRegistrationData()

	// update Kgnb/Kn3iwf
	ue.UpdateSecurityContext(anType)

	// Registration with AMF re-allocation (TS 23.502 4.2.2.2.3)
	if len(ue.SubscribedNssai) == 0 {
		getSubscribedNssaiForRegistration(ctx, ue)
	}

	if err := handleRequestedNssaiForRegistration(ctx, ue, registrationRequest, anType); err != nil {
		return err
	}

	if registrationRequest.Capability5GMM != nil {
		ue.Capability5GMM = *registrationRequest.Capability5GMM
	}

	if ue.AllowedNssaiLen(anType) == 0 {
		gmm_message.SendRegistrationReject(ranUe, nasMessage.Cause5GMM5GSServicesNotAllowed, "")
		ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextN2NormalRelease,
			ngapType.CausePresentNas, ngapType.CauseNasPresentNormalRelease)
		ue.PublishUeCtxtInfoOnRemoval(anType)
		ue.Remove()
		return fmt.Errorf("allowed nssai list is nil")
	}

	//TODO: this is commented because Radysis USIM is not sending this IE
	/*else {
		gmm_message.SendRegistrationReject(ue.GetRanUe(anType), nasMessage.Cause5GMMProtocolErrorUnspecified, "")
		return fmt.Errorf("Capability5GMM is nil")
	}*/

	storeLastVisitedRegisteredTAI(ue, registrationRequest.LastVisitedRegisteredTAI)

	if registrationRequest.MICOIndication != nil {
		ue.GmmLog.Warnw("Receive MICO Indication[RAAI], Not Supported", "raai", registrationRequest.GetRAAI())
	}

	// TODO: Negotiate DRX value if need (TS 23.501 5.4.5)
	negotiateDRXParameters(ue, registrationRequest.RequestedDRXParameters)

	// TODO (step 10 optional): send Namf_Communication_RegistrationCompleteNotify to old AMF if need
	if ue.ServingAmfChanged {
		// If the AMF has changed the new AMF notifies the old AMF that the registration of the UE in the new AMF is completed
		req := models.UeRegStatusUpdateReqData{
			TransferStatus: models.UECONTEXTTRANSFERSTATUS_TRANSFERRED,
		}
		// TODO: based on locol policy, decide if need to change serving PCF for UE
		regStatusTransferComplete, problemDetails, err := consumer.RegistrationStatusUpdate(ctx, ue, req)
		if problemDetails != nil {
			ue.GmmLog.Errorw("Registration Status Update Failed Problem", "problem_details", tossilog.Text(problemDetails))
		} else if err != nil {
			ue.GmmLog.Errorw("Registration Status Update failed", "error", err)
		} else {
			if regStatusTransferComplete {
				ue.GmmLog.Infow("Registration status sent to the old AMF", ue.LogFacts()...)
			}
		}
	}

	// TODO: Not supporting IMEI check with EIR. please uncomment when we support EIR check
	/*if len(ue.Pei) == 0 {
		gmm_message.SendIdentityRequest(ue.GetRanUe(anType), nasMessage.MobileIdentity5GSTypeImei)
		return nil
	}*/

	// TODO (step 12 optional): the new AMF initiates ME identity check by invoking the
	// N5g-eir_EquipmentIdentityCheck_Get service operation

	if ue.ServingAmfChanged || ue.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Is(context.Registered) ||
		!ue.SubscriptionDataValid {
		if err := communicateWithUDMForRegistration(ctx, ue, anType); err != nil {
			return err
		}
	}

	configureSearchPCFRequest := func(request Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) Nnrf_NFDiscovery.ApiSearchNFInstancesRequest {
		return request.Supi(ue.GetSupi())
	}
	for {
		resp, err := sendSearchNFInstancesForRegistration(ctx, amfSelf.NrfUri, models.NFTYPE_PCF, models.NFTYPE_AMF, configureSearchPCFRequest)
		if err != nil {
			ue.GmmLog.Errorw("AMF can not select an PCF by NRF")
		} else {
			// select the first PCF, TODO: select base on other info
			var pcfUri string
			for _, nfProfile := range resp.NfInstances {
				pcfUri = util.SearchNFServiceUri(nfProfile, models.SERVICENAME_NPCF_AM_POLICY_CONTROL,
					models.NFSERVICESTATUS_REGISTERED)
				if pcfUri != "" {
					ue.PcfId = nfProfile.NfInstanceId
					break
				}
			}
			if ue.PcfUri = pcfUri; ue.PcfUri == "" {
				ue.GmmLog.Errorw("AMF can not select an PCF by NRF")
			} else {
				break
			}
		}
		time.Sleep(500 * time.Millisecond) // sleep a while when search NF Instance fail
	}

	problemDetails, err := amPolicyControlCreateForRegistration(ctx, ue, anType)
	if problemDetails != nil {
		ue.GmmLog.Errorw("AM Policy Control Create Failed Problem", "problem_details", tossilog.Text(problemDetails))
		gmm_message.SendRegistrationReject(ranUe, nasMessage.Cause5GMM5GSServicesNotAllowed, "")
		return fmt.Errorf("AMPolicy Control Create failed at PCF")
	} else if err != nil {
		ue.GmmLog.Errorw("AM Policy Control Create failed", "error", err)
		gmm_message.SendRegistrationReject(ranUe, nasMessage.Cause5GMM5GSServicesNotAllowed, "")
		return err
	}

	// Service Area Restriction are applicable only to 3GPP access
	if anType == models.ACCESSTYPE__3_GPP_ACCESS {
		if ue.AmPolicyAssociation != nil && ue.AmPolicyAssociation.ServAreaRes != nil {
			servAreaRes := ue.AmPolicyAssociation.ServAreaRes
			if servAreaRes.GetRestrictionType() == models.RESTRICTIONTYPE_ALLOWED_AREAS {
				numOfallowedTAs := 0
				for _, area := range servAreaRes.Areas {
					numOfallowedTAs += len(area.Tacs)
				}
				// if numOfallowedTAs < int(servAreaRes.MaxNumOfTAs) {
				// 	TODO: based on AMF Policy, assign additional allowed area for UE,
				// 	and the upper limit is servAreaRes.MaxNumOfTAs (TS 29.507 4.2.2.3)
				// }
			}
		}
	}

	// TODO (step 18 optional):
	// If the AMF has changed and the old AMF has indicated an existing NGAP UE association towards a N3IWF, the new AMF
	// creates an NGAP UE association towards the N3IWF to which the UE is connectedsend N2 AMF mobility request to N3IWF
	// if anType == models.ACCESSTYPE_NON_3_GPP_ACCESS && ue.ServingAmfChanged {
	// 	TODO: send N2 AMF Mobility Request
	// }

	amfSelf.AllocateRegistrationArea(ue, anType)
	ue.GmmLog.Debugw("Use original GUTI", "guti", ue.GetGuti())

	assignLadnInfoForRegistration(ue, registrationRequest, anType)

	amfSelf.AddAmfUeToUePool(ue, ue.GetSupi())
	ue.T3502Value = amfSelf.T3502Value
	if anType == models.ACCESSTYPE__3_GPP_ACCESS {
		ue.T3512Value = amfSelf.T3512Value
	} else {
		ue.Non3gppDeregistrationTimerValue = amfSelf.Non3gppDeregistrationTimerValue
	}

	// TS 23.502 4.13.3.1: the SMSF is asked before the accept is built, since the accept says whether SMS is allowed.
	// The snapshot, not ue.RegistrationRequest, which handleRequestedNssai may have cleared.
	activateSmsOverNas(ctx, ue, anType, registrationRequest)

	if anType == models.ACCESSTYPE__3_GPP_ACCESS {
		sendRegistrationAcceptForRegistration(ue, anType, nil, nil, nil, nil, nil)
	} else {
		// TS 23.502 4.12.2.2 10a ~ 13: if non-3gpp, AMF should send initial context setup request to N3IWF first,
		// and send registration accept after receiving initial context setup response
		ngap_message.SendInitialContextSetupRequest(ue, anType, nil, nil, nil, nil, nil)

		registrationAccept, err := gmm_message.BuildRegistrationAccept(ue, anType, nil, nil, nil, nil)
		if err != nil {
			ue.GmmLog.Errorw("Build Registration Accept", "error", err)
			return nil
		}
		ue.RegistrationAcceptForNon3GPPAccess = registrationAccept
	}
	return nil
}

func HandleMobilityAndPeriodicRegistrationUpdating(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType) error {
	ue.GmmLog.Infow("Registration update started", ue.LogFacts("type", context.RegistrationTypeText(ue.RegistrationType5GS),
		"access", anType, "gnb", ue.GnbName(anType))...)

	ranUe := ue.GetRanUe(anType)
	if ranUe == nil {
		return fmt.Errorf("RanUe[%v] is nil", anType)
	}

	registrationRequest := ue.RegistrationRequest
	if registrationRequest == nil {
		gmm_message.SendRegistrationReject(ranUe, nasMessage.Cause5GMMProtocolErrorUnspecified, "")
		return fmt.Errorf("registration request is nil")
	}

	amfSelf := context.AMF_Self()

	if registrationRequest.UpdateType5GS != nil {
		if registrationRequest.GetNGRanRcu() == nasMessage.NGRanRadioCapabilityUpdateNeeded {
			ue.UeRadioCapability = ""
			ue.UeRadioCapabilityForPaging = nil
		}
	}

	// Registration with AMF re-allocation (TS 23.502 4.2.2.2.3)
	if len(ue.SubscribedNssai) == 0 {
		getSubscribedNssai(ctx, ue)
	}

	if err := handleRequestedNssai(ctx, ue, registrationRequest, anType); err != nil {
		return err
	}

	if registrationRequest.Capability5GMM != nil {
		ue.Capability5GMM = *registrationRequest.Capability5GMM
	} else {
		if ue.GetRegistrationType5GS() != nasMessage.RegistrationType5GSPeriodicRegistrationUpdating {
			gmm_message.SendRegistrationReject(ranUe, nasMessage.Cause5GMMProtocolErrorUnspecified, "")
			return fmt.Errorf("Capability5GMM is nil")
		}
	}

	storeLastVisitedRegisteredTAI(ue, registrationRequest.LastVisitedRegisteredTAI)

	if registrationRequest.MICOIndication != nil {
		ue.GmmLog.Warnw("Receive MICO Indication[RAAI], Not Supported", "raai", registrationRequest.GetRAAI())
	}

	// TODO: Negotiate DRX value if need (TS 23.501 5.4.5)
	negotiateDRXParameters(ue, registrationRequest.RequestedDRXParameters)

	// TODO (step 10 optional): send Namf_Communication_RegistrationCompleteNotify to old AMF if need
	// if ue.ServingAmfChanged {
	// 	If the AMF has changed the new AMF notifies the old AMF that the registration of the UE in the new AMF is completed
	// }

	if len(ue.GetPei()) == 0 {
		gmm_message.SendIdentityRequest(ranUe, nasMessage.MobileIdentity5GSTypeImei)
		return nil
	}

	// TODO (step 12 optional): the new AMF initiates ME identity check by invoking the
	// N5g-eir_EquipmentIdentityCheck_Get service operation

	if ue.ServingAmfChanged || ue.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Is(context.Registered) ||
		!ue.SubscriptionDataValid {
		if err := communicateWithUDM(ctx, ue, anType); err != nil {
			return err
		}
	}

	// Before any accept is built: the accept can already go out in the AllowedPDUSessionStatus block below.
	refreshSmsOverNas(ctx, ue, anType, registrationRequest)

	var reactivationResult *[16]bool
	var errPduSessionId, errCause []uint8
	ctxList := ngapType.PDUSessionResourceSetupListCxtReq{}
	suList := ngapType.PDUSessionResourceSetupListSUReq{}

	if registrationRequest.UplinkDataStatus != nil {
		uplinkDataPsi := nasConvert.PSIToBooleanArray(registrationRequest.UplinkDataStatus.Buffer)
		reactivationResult = new([16]bool)
		allowReEstablishPduSession := true

		// determines that the UE is in non-allowed area or is not in allowed area
		if ue.AmPolicyAssociation != nil && ue.AmPolicyAssociation.ServAreaRes != nil {
			switch ue.AmPolicyAssociation.ServAreaRes.GetRestrictionType() {
			case models.RESTRICTIONTYPE_ALLOWED_AREAS:
				allowReEstablishPduSession = context.TacInAreas(ue.Tai.Tac, ue.AmPolicyAssociation.ServAreaRes.Areas)
			case models.RESTRICTIONTYPE_NOT_ALLOWED_AREAS:
				allowReEstablishPduSession = !context.TacInAreas(ue.Tai.Tac, ue.AmPolicyAssociation.ServAreaRes.Areas)
			}
		}

		if !allowReEstablishPduSession {
			for pduSessionId, hasUplinkData := range uplinkDataPsi {
				if hasUplinkData {
					errPduSessionId = append(errPduSessionId, uint8(pduSessionId))
					errCause = append(errCause, nasMessage.Cause5GMMRestrictedServiceArea)
				}
			}
		} else {
			for idx, hasUplinkData := range uplinkDataPsi {
				pduSessionId := int32(idx)
				if smContext, ok := ue.SmContextFindByPDUSessionID(pduSessionId); ok {
					// uplink data are pending for the corresponding PDU session identity
					if hasUplinkData && smContext.AccessType() == models.ACCESSTYPE__3_GPP_ACCESS {
						response, errResponse, problemDetail, err := consumer.SendUpdateSmContextActivateUpCnxState(
							ctx, ue, smContext, anType)
						if response == nil {
							reactivationResult[pduSessionId] = true
							errPduSessionId = append(errPduSessionId, uint8(pduSessionId))
							cause := nasMessage.Cause5GMMProtocolErrorUnspecified
							if errResponse != nil && errResponse.JsonData != nil {
								switch errResponse.JsonData.Error.GetCause() {
								case OUT_OF_LADN_SERVICE_AREA:
									cause = nasMessage.Cause5GMMLADNNotAvailable
								case PRIORITIZED_SERVICES_ONLY:
									cause = nasMessage.Cause5GMMRestrictedServiceArea
								case DNN_CONGESTION, S_NSSAI_CONGESTION:
									cause = nasMessage.Cause5GMMInsufficientUserPlaneResourcesForThePDUSession
								}
							}
							errCause = append(errCause, cause)

							if problemDetail != nil {
								ue.GmmLog.Errorw("Update SmContext Failed Problem", "problem_detail", tossilog.Text(problemDetail))
							} else if err != nil {
								ue.GmmLog.Errorw("Update SmContext failed", "error", err)
							}
						} else {
							binaryDataN1SmMessage, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN1SmMessage())
							if err != nil {
								ue.GmmLog.Errorw("Could not read N1 SM message", "error", err)
							}
							binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
							if err != nil {
								ue.GmmLog.Errorw("Could not read N2 SM information", "error", err)
							}
							if ranUe.UeContextRequest {
								ngap_message.AppendPDUSessionResourceSetupListCxtReq(&ctxList, pduSessionId,
									smContext.Snssai(), binaryDataN1SmMessage, binaryDataN2SmInformation)
							} else {
								ngap_message.AppendPDUSessionResourceSetupListSUReq(&suList, pduSessionId,
									smContext.Snssai(), binaryDataN1SmMessage, binaryDataN2SmInformation)
							}
						}
					}
				}
			}
		}
	}

	var pduSessionStatus *[16]bool
	if registrationRequest.PDUSessionStatus != nil {
		pduSessionStatus = new([16]bool)
		psiArray := nasConvert.PSIToBooleanArray(registrationRequest.PDUSessionStatus.Buffer)
		for psi := 1; psi <= 15; psi++ {
			pduSessionId := int32(psi)
			if smContext, ok := ue.SmContextFindByPDUSessionID(pduSessionId); ok {
				if !psiArray[psi] && smContext.AccessType() == anType {
					cause := models.CAUSE_PDU_SESSION_STATUS_MISMATCH
					causeAll := &context.CauseAll{
						Cause: &cause,
					}
					problemDetail, err := sendReleaseSmContextRequest(ue, smContext, causeAll, "", nil)
					if problemDetail != nil {
						pduSessionStatus[psi] = true
						ue.GmmLog.Errorw("Release SmContext Failed Problem", "problem_detail", tossilog.Text(problemDetail))
					} else if err != nil {
						pduSessionStatus[psi] = true
						ue.GmmLog.Errorw("Release SmContext failed", "error", err)
					} else {
						pduSessionStatus[psi] = false
					}
				} else {
					pduSessionStatus[psi] = false
				}
			}
		}
	}

	if registrationRequest.AllowedPDUSessionStatus != nil {
		allowedPsis := nasConvert.PSIToBooleanArray(registrationRequest.AllowedPDUSessionStatus.Buffer)
		n1n2Message := ue.N1N2Message
		if n1n2Message != nil {
			requestData := n1n2Message.Request.JsonData

			// Take the payloads captured when the message was stored. Re-reading the
			// request's binary fields returns nothing and no error, so an empty
			// payload used to travel to the RAN as a PDU Session Resource Setup with
			// no transfer in it.
			n1Msg, n2Info, err := n1n2Message.Payloads()
			if err != nil {
				logger.GmmLog.Errorw("Pending N1N2 message unusable", "error", err)
				return err
			}

			removePendingPayloadFiles(n1n2Message)
			// an LCS transfer first: LPP goes with its LCS correlation ID (the UE's answer reaches the LMF), NRPPa to the gNB
			if isLcsTransfer(requestData) {
				gmm_message.SendRegistrationAccept(ue, anType, pduSessionStatus,
					reactivationResult, errPduSessionId, errCause, &ctxList)
				sendPendingLcsTransfer(ue, ranUe, anType, requestData, n1Msg, n2Info)
				ue.N1N2Message = nil
				return nil
			}
			// downlink signalling
			if n2Info == nil {
				if len(suList.List) != 0 {
					nasPdu, buildErr := gmm_message.BuildRegistrationAccept(ue, anType, pduSessionStatus,
						reactivationResult, errPduSessionId, errCause)
					if buildErr != nil {
						return buildErr
					}
					ngap_message.SendPDUSessionResourceSetupRequest(ranUe, nasPdu, suList)
				} else {
					gmm_message.SendRegistrationAccept(ue, anType, pduSessionStatus,
						reactivationResult, errPduSessionId, errCause, &ctxList)
				}
				sendPendingN1Message(ranUe, anType, requestData, n1Msg)
				ue.N1N2Message = nil
				return nil
			}

			smInfo := requestData.N2InfoContainer.SmInfo
			smContext, exist := ue.SmContextFindByPDUSessionID(requestData.GetPduSessionId())
			if !exist {
				ue.N1N2Message = nil
				return fmt.Errorf("pdu session id does not exist")
			}

			if smContext.AccessType() == models.ACCESSTYPE_NON_3_GPP_ACCESS {
				if reactivationResult == nil {
					reactivationResult = new([16]bool)
				}
				if allowedPsis[requestData.GetPduSessionId()] {
					// TODO: error handling
					response, errRes, _, updateErr := consumer.SendUpdateSmContextChangeAccessType(ctx, ue, smContext, true)
					if updateErr != nil {
						return updateErr
					} else if response == nil {
						reactivationResult[requestData.GetPduSessionId()] = true
						errPduSessionId = append(errPduSessionId, uint8(requestData.GetPduSessionId()))
						cause := nasMessage.Cause5GMMProtocolErrorUnspecified
						if errRes != nil && errRes.JsonData != nil {
							switch errRes.JsonData.Error.GetCause() {
							case OUT_OF_LADN_SERVICE_AREA:
								cause = nasMessage.Cause5GMMLADNNotAvailable
							case PRIORITIZED_SERVICES_ONLY:
								cause = nasMessage.Cause5GMMRestrictedServiceArea
							case DNN_CONGESTION, S_NSSAI_CONGESTION:
								cause = nasMessage.Cause5GMMInsufficientUserPlaneResourcesForThePDUSession
							}
						}
						errCause = append(errCause, cause)
					} else {
						smContext.SetUserLocation(ue.GetLocation())
						smContext.SetAccessType(models.ACCESSTYPE__3_GPP_ACCESS)
						if response.GetBinaryDataN2SmInformation() != nil &&
							response.JsonData.GetN2SmInfoType() == models.N2SMINFOTYPE_PDU_RES_SETUP_REQ {
							binaryDataN2SmInformation, readErr := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
							if readErr != nil {
								ue.GmmLog.Errorw("Could not read N2 SM information", "error", readErr)
							}
							ngap_message.AppendPDUSessionResourceSetupListSUReq(&suList, requestData.GetPduSessionId(),
								smContext.Snssai(), nil, binaryDataN2SmInformation)
						}
					}
				} else {
					ue.GmmLog.Warnw("UE was reachable but did not accept to re-activate the PDU Session", "pdu_session_id", requestData.GetPduSessionId())
					callback.SendN1N2TransferFailureNotification(ue, models.N1N2MESSAGETRANSFERCAUSE_UE_NOT_REACHABLE_FOR_SESSION)
				}
			} else if smInfo.N2InfoContent.GetNgapIeType() == models.NGAPIETYPE_PDU_RES_SETUP_REQ {
				var nasPdu []byte
				if n1Msg != nil {
					pduSessionId := uint8(smInfo.PduSessionId)
					nasPdu, err = gmm_message.BuildDLNASTransport(ue, anType, nasMessage.PayloadContainerTypeN1SMInfo,
						n1Msg, pduSessionId, nil, nil, 0)
					if err != nil {
						return err
					}
				}
				ngap_message.AppendPDUSessionResourceSetupListSUReq(&suList, smInfo.PduSessionId,
					*smInfo.SNssai, nasPdu, n2Info)
			}
		}
	}

	if ue.LocationChanged && ue.RequestTriggerLocationChange {
		updateReq := models.PolicyAssociationUpdateRequest{}
		updateReq.Triggers = append(updateReq.Triggers, models.REQUESTTRIGGER_LOC_CH)
		// A copy, not &ue.Location: that field is guarded by identityMu and read from other goroutines.
		location := ue.GetLocation()
		updateReq.UserLoc = &location
		problemDetails, err := consumer.AMPolicyControlUpdate(ctx, ue, updateReq)
		if problemDetails != nil {
			ue.GmmLog.Errorw("AM Policy Control Update Failed Problem", "problem_details", tossilog.Text(problemDetails))
		} else if err != nil {
			ue.GmmLog.Errorw("AM Policy Control Update failed", "error", err)
		}
		ue.LocationChanged = false
	}

	// TODO (step 18 optional):
	// If the AMF has changed and the old AMF has indicated an existing NGAP UE association towards a N3IWF, the new AMF
	// creates an NGAP UE association towards the N3IWF to which the UE is connectedsend N2 AMF mobility request to N3IWF
	// if anType == models.ACCESSTYPE_NON_3_GPP_ACCESS && ue.ServingAmfChanged {
	// 	TODO: send N2 AMF Mobility Request
	// }

	amfSelf.AllocateRegistrationArea(ue, anType)
	assignLadnInfo(ue, registrationRequest, anType)

	// TODO: GUTI reassignment if need (based on operator poilcy)
	// TODO: T3512/Non3GPP de-registration timer reassignment if need (based on operator policy)

	// A UE paged for an N1-only message (an MT SMS) may answer with this registration and no Allowed PDU session
	// status, so the block above never saw the message: it goes out right after the accept.
	if ranUe.UeContextRequest {
		if anType == models.ACCESSTYPE__3_GPP_ACCESS {
			gmm_message.SendRegistrationAccept(ue, anType, pduSessionStatus, reactivationResult,
				errPduSessionId, errCause, &ctxList)
			return deliverPendingN1Only(ue, anType, ranUe)
		} else {
			ngap_message.SendInitialContextSetupRequest(ue, anType, nil, &ctxList, nil, nil, nil)
			registrationAccept, err := gmm_message.BuildRegistrationAccept(ue, anType,
				pduSessionStatus, reactivationResult, errPduSessionId, errCause)
			if err != nil {
				ue.GmmLog.Errorw("Build Registration Accept", "error", err)
				return nil
			}
			ue.RegistrationAcceptForNon3GPPAccess = registrationAccept
		}
		return nil
	} else {
		nasPdu, err := gmm_message.BuildRegistrationAccept(ue, anType, pduSessionStatus, reactivationResult,
			errPduSessionId, errCause)
		if err != nil {
			ue.GmmLog.Errorw("Mobility and periodic registration updating failed", "error", err)
		}
		if len(suList.List) != 0 {
			ngap_message.SendPDUSessionResourceSetupRequest(ranUe, nasPdu, suList)
		} else {
			ngap_message.SendDownlinkNasTransport(ranUe, nasPdu, nil)
		}
		// TODO: when state machaine, remove it
		// ue.ClearRegistrationRequestData(anType)
		return deliverPendingN1Only(ue, anType, ranUe)
	}
}

// TS 23.502 4.2.2.2.2 step 1
// If available, the last visited TAI shall be included in order to help the AMF produce Registration Area for the UE
func storeLastVisitedRegisteredTAI(ue *context.AmfUe, lastVisitedRegisteredTAI *nasType.LastVisitedRegisteredTAI) {
	if lastVisitedRegisteredTAI != nil {
		plmnID := nasConvert.PlmnIDToString(lastVisitedRegisteredTAI.Octet[1:4])
		nasTac := lastVisitedRegisteredTAI.GetTAC()
		tac := hex.EncodeToString(nasTac[:])

		tai := models.Tai{
			PlmnId: models.PlmnId{
				Mcc: plmnID[:3],
				Mnc: plmnID[3:],
			},
			Tac: tac,
		}

		ue.LastVisitedRegisteredTai = tai
		ue.GmmLog.Debugw("Ue Last Visited Registered Tai", "last_visited_registered_tai", tossilog.Lazy(ue.LastVisitedRegisteredTai))
	}
}

func negotiateDRXParameters(ue *context.AmfUe, requestedDRXParameters *nasType.RequestedDRXParameters) {
	if requestedDRXParameters != nil {
		switch requestedDRXParameters.GetDRXValue() {
		case nasMessage.DRXcycleParameterT32:
			ue.GmmLog.Debugw("Requested DRX: T = 32")
			ue.UESpecificDRX = nasMessage.DRXcycleParameterT32
		case nasMessage.DRXcycleParameterT64:
			ue.GmmLog.Debugw("Requested DRX: T = 64")
			ue.UESpecificDRX = nasMessage.DRXcycleParameterT64
		case nasMessage.DRXcycleParameterT128:
			ue.GmmLog.Debugw("Requested DRX: T = 128")
			ue.UESpecificDRX = nasMessage.DRXcycleParameterT128
		case nasMessage.DRXcycleParameterT256:
			ue.GmmLog.Debugw("Requested DRX: T = 256")
			ue.UESpecificDRX = nasMessage.DRXcycleParameterT256
		case nasMessage.DRXValueNotSpecified:
			fallthrough
		default:
			ue.UESpecificDRX = nasMessage.DRXValueNotSpecified
			ue.GmmLog.Debugw("Requested DRX: Value not specified")
		}
	}
}

func communicateWithUDM(ctx ctxt.Context, ue *context.AmfUe, accessType models.AccessType) error {
	ue.GmmLog.Debugw("CommunicateWithUDM")
	amfSelf := context.AMF_Self()

	// UDM selection described in TS 23.501 6.3.8
	// TODO: consider udm group id, Routing ID part of SUCI, GPSI or External Group ID (e.g., by the NEF)
	configureSearchUDMRequest := func(request Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) Nnrf_NFDiscovery.ApiSearchNFInstancesRequest {
		return request.Supi(ue.GetSupi())
	}
	resp, err := consumer.SendSearchNFInstances(ctx, amfSelf.NrfUri, models.NFTYPE_UDM, models.NFTYPE_AMF, configureSearchUDMRequest)
	if err != nil {
		return fmt.Errorf("AMF can not select an UDM by NRF")
	}

	var uecmUri, sdmUri string
	for _, nfProfile := range resp.NfInstances {
		ue.UdmId = nfProfile.NfInstanceId
		uecmUri = util.SearchNFServiceUri(nfProfile, models.SERVICENAME_NUDM_UECM, models.NFSERVICESTATUS_REGISTERED)
		sdmUri = util.SearchNFServiceUri(nfProfile, models.SERVICENAME_NUDM_SDM, models.NFSERVICESTATUS_REGISTERED)
		if uecmUri != "" && sdmUri != "" {
			break
		}
	}
	ue.NudmUECMUri = uecmUri
	ue.NudmSDMUri = sdmUri
	if ue.NudmUECMUri == "" || ue.NudmSDMUri == "" {
		return fmt.Errorf("AMF can not select an UDM by NRF")
	}

	problemDetails, err := consumer.UeCmRegistration(ctx, ue, accessType, true)
	if problemDetails != nil {
		ue.GmmLog.Errorw("UECM_Registration Failed Problem", "problem_details", tossilog.Text(problemDetails))
	} else if err != nil {
		ue.GmmLog.Errorw("UECM_Registration failed", "error", err)
	}

	problemDetails, err = consumer.SDMGetAmData(ctx, ue)
	if problemDetails != nil {
		ue.GmmLog.Errorw("SDM_Get AmData Failed Problem", "problem_details", tossilog.Text(problemDetails))
	} else if err != nil {
		return fmt.Errorf("SDM_Get AmData Error[%+v]", err)
	}

	problemDetails, err = consumer.SDMGetSmfSelectData(ctx, ue)
	if problemDetails != nil {
		ue.GmmLog.Errorw("SDM_Get SmfSelectData Failed Problem", "problem_details", tossilog.Text(problemDetails))
	} else if err != nil {
		return fmt.Errorf("SDM_Get SmfSelectData Error[%+v]", err)
	}

	problemDetails, err = consumer.SDMGetUeContextInSmfData(ctx, ue)
	if problemDetails != nil {
		ue.GmmLog.Errorw("SDM_Get UeContextInSmfData Failed Problem", "problem_details", tossilog.Text(problemDetails))
	} else if err != nil {
		return fmt.Errorf("SDM_Get UeContextInSmfData Error[%+v]", err)
	}

	problemDetails, err = consumer.SDMSubscribe(ctx, ue)
	if problemDetails != nil {
		ue.GmmLog.Errorw("SDM Subscribe Failed Problem", "problem_details", tossilog.Text(problemDetails))
	} else if err != nil {
		ue.GmmLog.Errorw("SDM Subscribe failed", "error", err)
		return fmt.Errorf("SDM Subscribe Error[%+v]", err)
	}
	ue.SubscriptionDataValid = true
	return nil
}

func getSubscribedNssai(ctx ctxt.Context, ue *context.AmfUe) {
	amfSelf := context.AMF_Self()
	configureSearchUDMRequest := func(request Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) Nnrf_NFDiscovery.ApiSearchNFInstancesRequest {
		return request.Supi(ue.GetSupi())
	}
	for {
		err := consumer.SearchUdmSdmInstance(ctx, ue, amfSelf.NrfUri, models.NFTYPE_UDM, models.NFTYPE_AMF, configureSearchUDMRequest)
		if err != nil {
			ue.GmmLog.Errorw("AMF can not select an Nudm_SDM Instance by NRF[failed]", "error", err)
			time.Sleep(2 * time.Second)
		} else {
			break
		}
	}
	problemDetails, err := consumer.SDMGetSliceSelectionSubscriptionData(ctx, ue)
	if problemDetails != nil {
		ue.GmmLog.Errorw("SDM_Get Slice Selection Subscription Data Failed Problem", "problem_details", tossilog.Text(problemDetails))
	} else if err != nil {
		ue.GmmLog.Errorw("SDM_Get Slice Selection Subscription Data failed", "error", err)
	}
}

// TS 23.502 4.2.2.2.3 Registration with AMF Re-allocation
func handleRequestedNssai(ctx ctxt.Context, ue *context.AmfUe, registrationRequest *nasMessage.RegistrationRequest, anType models.AccessType) error {
	amfSelf := context.AMF_Self()
	ranUe := ue.GetRanUe(anType)
	if ranUe == nil {
		return fmt.Errorf("RanUe[%v] is nil", anType)
	}

	if registrationRequest != nil && registrationRequest.RequestedNSSAI != nil {
		requestedNssai, err := nasConvert.RequestedNssaiToModels(registrationRequest.RequestedNSSAI)
		if err != nil {
			return fmt.Errorf("decode failed at RequestedNSSAI[%s]", err)
		}

		ue.GmmLog.Infow("RequestedNssai", "requested_nssai", tossilog.Text(requestedNssai))

		needSliceSelection := rebuildAllowedNssaiFromRequested(ue, anType, requestedNssai)

		if needSliceSelection {
			if ue.NssfUri == "" {
				for {
					err := consumer.SearchNssfNSSelectionInstance(ctx, ue, amfSelf.NrfUri, models.NFTYPE_NSSF, models.NFTYPE_AMF, nil)
					if err != nil {
						ue.GmmLog.Errorw("AMF can not select an NSSF Instance by NRF[failed]", "error", err)
						time.Sleep(2 * time.Second)
					} else {
						break
					}
				}
			}

			// Step 4
			problemDetails, err := consumer.NSSelectionGetForRegistration(ctx, ue, requestedNssai)
			if problemDetails != nil {
				ue.GmmLog.Errorw("NSSelection Get Failed Problem", "problem_details", tossilog.Text(problemDetails))
				gmm_message.SendRegistrationReject(ranUe, nasMessage.Cause5GMMProtocolErrorUnspecified, "")
				return fmt.Errorf("handle Requested Nssai of UE failed")
			} else if err != nil {
				ue.GmmLog.Errorw("NSSelection Get failed", "error", err)
				gmm_message.SendRegistrationReject(ranUe, nasMessage.Cause5GMMProtocolErrorUnspecified, "")
				return fmt.Errorf("handle Requested Nssai of UE failed")
			}

			// Step 5: Initial AMF send Namf_Communication_RegistrationCompleteNotify to old AMF
			req := models.UeRegStatusUpdateReqData{
				TransferStatus: models.UECONTEXTTRANSFERSTATUS_NOT_TRANSFERRED,
			}
			_, problemDetails, err = consumer.RegistrationStatusUpdate(ctx, ue, req)
			if problemDetails != nil {
				ue.GmmLog.Errorw("Registration Status Update Failed Problem", "problem_details", tossilog.Text(problemDetails))
			} else if err != nil {
				ue.GmmLog.Errorw("Registration Status Update failed", "error", err)
			}

			// Step 6
			searchTargetAmfQueryParam := func(request Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) Nnrf_NFDiscovery.ApiSearchNFInstancesRequest {
				if ue.NetworkSliceInfo == nil {
					return request
				}

				netwotkSliceInfo := ue.NetworkSliceInfo
				if netwotkSliceInfo.GetTargetAmfSet() != "" {
					// TS 29.531
					// TargetAmfSet format: ^[0-9]{3}-[0-9]{2-3}-[A-Fa-f0-9]{2}-[0-3][A-Fa-f0-9]{2}$
					// mcc-mnc-amfRegionId(8 bit)-AmfSetId(10 bit)
					targetAmfSetToken := strings.Split(netwotkSliceInfo.GetTargetAmfSet(), "-")
					if len(targetAmfSetToken) != 4 {
						ue.GmmLog.Errorw("Invalid TargetAmfSet: want mcc-mnc-amfRegionId-amfSetId", "target_amf_set", netwotkSliceInfo.GetTargetAmfSet())
						return request
					}
					guami := amfSelf.ServedGuamiList[0]
					targetAmfPlmnId := models.PlmnId{
						Mcc: targetAmfSetToken[0],
						Mnc: targetAmfSetToken[1],
					}

					if !reflect.DeepEqual(guami.PlmnId, targetAmfPlmnId) {
						request = request.TargetPlmnList([]models.PlmnId{targetAmfPlmnId})
						plmnId := models.PlmnId{
							Mcc: guami.PlmnId.GetMcc(),
							Mnc: guami.PlmnId.GetMnc(),
						}
						request = request.RequesterPlmnList([]models.PlmnId{plmnId})
					}

					request = request.AmfRegionId(targetAmfSetToken[2])
					request = request.AmfSetId(targetAmfSetToken[3])
				} else if len(netwotkSliceInfo.CandidateAmfList) > 0 {
					// TODO: select candidate Amf based on local poilcy
					request = request.TargetNfInstanceId(netwotkSliceInfo.CandidateAmfList[0])
				}

				return request
			}

			err = consumer.SearchAmfCommunicationInstance(ctx, ue, amfSelf.NrfUri,
				models.NFTYPE_AMF, models.NFTYPE_AMF, searchTargetAmfQueryParam)
			if err == nil {
				// Condition (A) Step 7: initial AMF find Target AMF via NRF ->
				// Send Namf_Communication_N1MessageNotify to Target AMF
				if ranUe.Ran == nil {
					return fmt.Errorf("RanUe.Ran is nil")
				}
				ueContext := consumer.BuildUeContextModel(ue)
				ranId := ranUe.Ran.RanId
				ranNodeId := models.NewNullableGlobalRanNodeId(ranId)
				allowedNssai := models.NewAllowedNssai(ue.GetAllowedNssai(anType), anType)
				registerContext := models.NewRegistrationContextContainer(ueContext, anType, int32(ranUe.RanUeNgapId), *ranNodeId, amfSelf.Name, ue.GetLocation())
				registerContext.SetRrcEstCause(ranUe.RRCEstablishmentCause)
				registerContext.SetUeContextRequest(ranUe.UeContextRequest)
				registerContext.SetAnN2IPv4Addr(ranUe.Ran.GnbIp)
				registerContext.SetAllowedNssai(*allowedNssai)

				if len(ue.NetworkSliceInfo.RejectedNssaiInPlmn) > 0 {
					registerContext.SetRejectedNssaiInPlmn(ue.NetworkSliceInfo.RejectedNssaiInPlmn)
				}
				if len(ue.NetworkSliceInfo.RejectedNssaiInTa) > 0 {
					registerContext.SetRejectedNssaiInTa(ue.NetworkSliceInfo.RejectedNssaiInTa)
				}

				var n1Message bytes.Buffer
				registrationRequest.EncodeRegistrationRequest(&n1Message)
				callback.SendN1MessageNotifyAtAMFReAllocation(ue, n1Message.Bytes(), registerContext)
			} else {
				// Condition (B) Step 7: initial AMF can not find Target AMF via NRF -> Send Reroute NAS Request to RAN
				allowedNssaiNgap := ngapConvert.AllowedNssaiToNgap(ue.GetAllowedNssai(anType))
				ngap_message.SendRerouteNasRequest(ue, anType, nil, ranUe.InitialUEMessage, &allowedNssaiNgap)
			}
			return nil
		}
	}

	// if registration request has no requested nssai, or non of snssai in requested nssai is permitted by nssf
	// then use ue subscribed snssai which is marked as default as allowed nssai
	if ue.AllowedNssaiLen(anType) == 0 {
		for _, snssai := range ue.SubscribedNssai {
			if snssai.GetDefaultIndication() {
				if amfSelf.InPlmnSupportList(snssai.GetSubscribedSnssai()) {
					allowedSnssai := models.AllowedSnssai{
						AllowedSnssai: snssai.GetSubscribedSnssai(),
					}
					ue.AppendAllowedNssai(anType, allowedSnssai)
				}
			}
		}
	}
	return nil
}

func rebuildAllowedNssaiFromRequested(
	ue *context.AmfUe,
	anType models.AccessType,
	requestedNssai []models.MappingOfSnssai,
) bool {
	ue.SetAllowedNssai(anType, nil)

	for _, requestedSnssai := range requestedNssai {
		if !ue.InSubscribedNssai(&requestedSnssai.ServingSnssai) {
			return true
		}

		allowedSnssai := models.AllowedSnssai{
			AllowedSnssai: models.Snssai{
				Sst: requestedSnssai.ServingSnssai.Sst,
				Sd:  requestedSnssai.ServingSnssai.Sd,
			},
			MappedHomeSnssai: &requestedSnssai.HomeSnssai,
		}
		if !ue.InAllowedNssai(allowedSnssai.AllowedSnssai, anType) {
			ue.AppendAllowedNssai(anType, allowedSnssai)
		}
	}

	return false
}

func assignLadnInfo(ue *context.AmfUe, registrationRequest *nasMessage.RegistrationRequest, accessType models.AccessType) {
	amfSelf := context.AMF_Self()

	ue.LadnInfo = nil
	if registrationRequest != nil && registrationRequest.LADNIndication != nil {
		ue.LadnInfo = make([]context.LADN, 0)
		// request for LADN information
		if registrationRequest.LADNIndication.GetLen() == 0 {
			if ue.HasWildCardSubscribedDNN() {
				for _, ladn := range amfSelf.LadnPool {
					if ue.TaiListInRegistrationArea(ladn.TaiLists, accessType) {
						ue.LadnInfo = append(ue.LadnInfo, *ladn)
					}
				}
			} else {
				for _, snssaiInfos := range ue.SmfSelectionData.GetSubscribedSnssaiInfos() {
					for _, dnnInfo := range snssaiInfos.GetDnnInfos() {
						if ladn, ok := amfSelf.LadnPool[*dnnInfo.GetDnn().String]; ok { // check if this dnn is a ladn
							if ue.TaiListInRegistrationArea(ladn.TaiLists, accessType) {
								ue.LadnInfo = append(ue.LadnInfo, *ladn)
							}
						}
					}
				}
			}
		} else {
			requestedLadnList := nasConvert.LadnToModels(registrationRequest.GetLADNDNNValue())
			for _, requestedLadn := range requestedLadnList {
				if ladn, ok := amfSelf.LadnPool[requestedLadn]; ok {
					if ue.TaiListInRegistrationArea(ladn.TaiLists, accessType) {
						ue.LadnInfo = append(ue.LadnInfo, *ladn)
					}
				}
			}
		}
	} else if ue.SmfSelectionData != nil {
		for _, snssaiInfos := range ue.SmfSelectionData.GetSubscribedSnssaiInfos() {
			for _, dnnInfo := range snssaiInfos.GetDnnInfos() {
				if *dnnInfo.GetDnn().String != "*" {
					if ladn, ok := amfSelf.LadnPool[*dnnInfo.GetDnn().String]; ok {
						if ue.TaiListInRegistrationArea(ladn.TaiLists, accessType) {
							ue.LadnInfo = append(ue.LadnInfo, *ladn)
						}
					}
				}
			}
		}
	}
}

func HandleIdentityResponse(ue *context.AmfUe, identityResponse *nasMessage.IdentityResponse) error {
	if ue == nil {
		return fmt.Errorf("AmfUe is nil")
	}

	ue.GmmLog.Infow("Identity response received", ue.LogFacts()...)

	mobileIdentityContents := identityResponse.GetMobileIdentityContents()
	if len(mobileIdentityContents) == 0 {
		return fmt.Errorf("empty MobileIdentity contents in Identity Response")
	}
	switch nasConvert.GetTypeOfIdentity(mobileIdentityContents[0]) { // get type of identity
	case nasMessage.MobileIdentity5GSTypeSuci:
		var plmnId string
		var err error
		ue.Suci, plmnId, err = nasConvert.SuciToString(mobileIdentityContents)
		if err != nil {
			return fmt.Errorf("decode SUCI failed: %w", err)
		}
		plmnID, err := util.PlmnIdStringToModels(plmnId)
		if err != nil {
			err = fmt.Errorf("invalid SUCI: %w", err)
			ue.GmmLog.Errorw("Identity response failed", "error", err)
			return err
		}
		ue.PlmnId = plmnID
		ue.GmmLog.Debugw("Get SUCI", "suci", ue.Suci)
	case nasMessage.MobileIdentity5GSType5gGuti:
		if ue.MacFailed {
			return fmt.Errorf("NAS message integrity check failed")
		}
		_, guti := nasConvert.GutiToString(mobileIdentityContents)
		ue.SetGuti(guti)
		ue.GmmLog.Debugw("Get GUTI", "guti", guti)
	case nasMessage.MobileIdentity5GSType5gSTmsi:
		if ue.MacFailed {
			return fmt.Errorf("NAS message integrity check failed")
		}
		sTmsi := hex.EncodeToString(mobileIdentityContents[1:])
		if len(sTmsi) != 12 {
			return fmt.Errorf("5G-S-TMSI has unexpected length in Identity Response (%d hex chars, want 12): %q", len(sTmsi), sTmsi)
		}
		if tmp, err := strconv.ParseUint(sTmsi[4:], 16, 32); err != nil {
			return err
		} else {
			ue.SetTmsi(int32(tmp))
		}
		ue.GmmLog.Debugw("Get 5G-S-TMSI", "g_s_tmsi", sTmsi)
	case nasMessage.MobileIdentity5GSTypeImei:
		if ue.MacFailed {
			return fmt.Errorf("NAS message integrity check failed")
		}
		imei := nasConvert.PeiToString(mobileIdentityContents)
		ue.SetPei(imei)
		ue.GmmLog.Debugw("Get PEI", "pei", imei)
	case nasMessage.MobileIdentity5GSTypeImeisv:
		if ue.MacFailed {
			return fmt.Errorf("NAS message integrity check failed")
		}
		imeisv := nasConvert.PeiToString(mobileIdentityContents)
		ue.SetPei(imeisv)
		ue.GmmLog.Debugw("Get PEI", "pei", imeisv)
	}
	return nil
}

// TS 24501 5.6.3.2
func HandleNotificationResponse(ue *context.AmfUe, notificationResponse *nasMessage.NotificationResponse) error {
	ue.GmmLog.Infow("Notification response received", ue.LogFacts()...)

	if ue.MacFailed {
		return fmt.Errorf("NAS message integrity check failed")
	}

	if ue.T3565 != nil {
		ue.T3565.Stop()
		ue.T3565 = nil // clear the timer
	}

	if notificationResponse != nil && notificationResponse.PDUSessionStatus != nil {
		psiArray := nasConvert.PSIToBooleanArray(notificationResponse.Buffer)
		for psi := 1; psi <= 15; psi++ {
			pduSessionId := int32(psi)
			if smContext, ok := ue.SmContextFindByPDUSessionID(pduSessionId); ok {
				if !psiArray[psi] {
					cause := models.CAUSE_PDU_SESSION_STATUS_MISMATCH
					causeAll := &context.CauseAll{
						Cause: &cause,
					}
					problemDetail, err := consumer.SendReleaseSmContextRequest(ue, smContext, causeAll, "", nil)
					if problemDetail != nil {
						ue.GmmLog.Errorw("Release SmContext Failed Problem", "problem_detail", tossilog.Text(problemDetail))
					} else if err != nil {
						ue.GmmLog.Errorw("Release SmContext failed", "error", err)
					}
				}
			}
		}
	}
	return nil
}

func HandleConfigurationUpdateComplete(ue *context.AmfUe,
	configurationUpdateComplete *nasMessage.ConfigurationUpdateComplete,
) error {
	ue.GmmLog.Infow("Configuration update completed by the UE", ue.LogFacts()...)

	if ue.MacFailed {
		return fmt.Errorf("NAS message integrity check failed")
	}

	// TODO: Stop timer T3555 in TS 24.501 Figure 5.4.4.1.1 in handler
	// TODO: Send acknowledgment by Nudm_SMD_Info_Service to UDM in handler

	return nil
}

func AuthenticationProcedure(ctx ctxt.Context, ue *context.AmfUe, accessType models.AccessType) (bool, error) {
	ue.GmmLog.Infow("Authentication started", ue.LogFacts("access", accessType)...)

	// Check whether UE has SUCI and SUPI
	if IdentityVerification(ue) {
		ue.GmmLog.Debugw("UE has SUCI / SUPI")
		if ue.SecurityContextIsValid() {
			ue.GmmLog.Debugw("UE has a valid security context - skip the authentication procedure")
			return true, nil
		}
	} else {
		// Request UE's SUCI by sending identity request
		gmm_message.SendIdentityRequest(ue.GetRanUe(accessType), nasMessage.MobileIdentity5GSTypeSuci)
		return false, nil
	}

	amfSelf := context.AMF_Self()

	// TODO: consider ausf group id, Routing ID part of SUCI
	resp, err := consumer.SendSearchNFInstances(ctx, amfSelf.NrfUri, models.NFTYPE_AUSF, models.NFTYPE_AMF, nil)
	if err != nil {
		ue.GmmLog.Errorw("AMF can not select an AUSF by NRF")
		return false, err
	}

	// select the first AUSF, TODO: select base on other info
	var ausfUri string
	for _, nfProfile := range resp.NfInstances {
		ue.AusfId = nfProfile.NfInstanceId
		ausfUri = util.SearchNFServiceUri(nfProfile, models.SERVICENAME_NAUSF_AUTH, models.NFSERVICESTATUS_REGISTERED)
		if ausfUri != "" {
			break
		}
	}
	if ausfUri == "" {
		err = fmt.Errorf("AMF can not select an AUSF by NRF")
		ue.GmmLog.Errorw("Authentication procedure failed", "error", err)
		return false, err
	}
	ue.AusfUri = ausfUri

	response, problemDetails, err := consumer.SendUEAuthenticationAuthenticateRequest(ctx, ue, nil)
	if err != nil {
		ue.GmmLog.Errorw("Nausf_UEAU Authenticate Request failed", "error", err)
		return false, errors.New("Authentication procedure failed")
	} else if problemDetails != nil {
		ue.GmmLog.Errorw("Nausf_UEAU Authenticate Request Failed", "problem_details", tossilog.Text(problemDetails))
		return false, errors.New("error response from AUSF")
	}
	ue.AuthenticationCtx = response
	ue.ABBA = []uint8{0x00, 0x00} // set ABBA value as described at TS 33.501 Annex A.7.1

	// As per the Specification 33.501 - 6.2.3.2 Key identification
	if ue.NgKsi.Tsc == models.SCTYPE_NATIVE {
		ue.NgKsi.Ksi = (ue.NgKsi.Ksi + 1) % 7
	}
	ue.GmmLog.Infow("NgKSI after 5G-AKA", "ksi", tossilog.Text(ue.NgKsi.Ksi))

	gmm_message.SendAuthenticationRequest(ue.GetRanUe(accessType))
	return false, nil
}

func NetworkInitiatedDeregistrationProcedure(ctx ctxt.Context, ue *context.AmfUe, accessType models.AccessType) (err error) {
	anType := util.AnTypeToNas(accessType)
	if ue.CmConnect(accessType) && ue.State[accessType].Is(context.Registered) {
		// setting reregistration required flag to true
		gmm_message.SendDeregistrationRequest(ue.GetRanUe(accessType), anType, true, 0)
	} else {
		SetDeregisteredState(ue, anType)
	}
	// TODO: Need to implement Nudm_SDM_Unsubscribe

	var problemDetails *models.ProblemDetails
	ue.SmContextList.Range(func(key, value interface{}) bool {
		smContext := value.(*context.SmContext)

		if smContext.AccessType() == accessType {
			ue.GmmLog.Infow("Asking the SMF to release a PDU session", ue.LogFacts("pdu_session_id", smContext.PduSessionID(),
				"dnn", smContext.Dnn(), "slice", context.SnssaiText(smContext.Snssai()), "smf", smContext.SmfID())...)
			problemDetails, err = consumer.SendReleaseSmContextRequest(ue, smContext, nil, "", nil)
			if problemDetails != nil {
				ue.GmmLog.Errorw("Release SmContext Failed Problem", "problem_details", tossilog.Text(problemDetails))
			} else if err != nil {
				ue.GmmLog.Errorw("Release SmContext failed", "error", err)
			}
		}
		return true
	})
	deactivateSmsOverNas(ue)

	if ue.AmPolicyAssociation != nil {
		terminateAmPolicyAssocaition := true
		switch accessType {
		case models.ACCESSTYPE__3_GPP_ACCESS:
			terminateAmPolicyAssocaition = ue.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Is(context.Deregistered)
		case models.ACCESSTYPE_NON_3_GPP_ACCESS:
			terminateAmPolicyAssocaition = ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Is(context.Deregistered)
		}

		if terminateAmPolicyAssocaition {
			ue.GmmLog.Infow("Asking the PCF to delete the UE's access and mobility policy", ue.LogFacts()...)
			problemDetails, err = consumer.AMPolicyControlDelete(ctx, ue)
			if problemDetails != nil {
				err = fmt.Errorf("AM Policy Control Delete Failed Problem[%+v]", problemDetails)
				// Should error be logged here ?
				ue.GmmLog.Errorw("Network initiated deregistration procedure failed", "error", err)
			} else if err != nil {
				err = fmt.Errorf("AM Policy Control Delete Error[%v]", err.Error())
				ue.GmmLog.Errorw("Network initiated deregistration procedure failed", "error", err)
			}
		}
	}
	// if ue is not connected mode, removing UE Context
	if !ue.State[accessType].Is(context.Registered) {
		if ue.CmConnect(accessType) {
			ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(models.ACCESSTYPE__3_GPP_ACCESS),
				context.UeContextReleaseDueToNwInitiatedDeregistraion, ngapType.CausePresentNas, ngapType.CauseNasPresentDeregister)
		} else {
			ue.GmmLog.Infow("UE context removed", ue.LogFacts()...)
			ue.PublishUeCtxtInfoOnRemoval(accessType)
			ue.Remove()
		}
	}
	return err
}

// TS 24501 5.6.1
func HandleServiceRequest(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType,
	serviceRequest *nasMessage.ServiceRequest,
) error {
	if ue == nil {
		return fmt.Errorf("AmfUe is nil")
	}

	ranUe := ue.GetRanUe(anType)
	if ranUe == nil {
		return fmt.Errorf("RanUe[%v] is nil", anType)
	}

	ue.GmmLog.Infow("Service request received", ue.LogFacts("access", anType, "gnb", ue.GnbName(anType))...)

	if ue.T3513 != nil {
		ue.T3513.Stop()
		ue.T3513 = nil // clear the timer
	}
	if ue.T3565 != nil {
		ue.T3565.Stop()
		ue.T3565 = nil // clear the timer
	}

	// Set No ongoing
	if procedure := ue.GetOnGoing(anType).Procedure; procedure == context.OnGoingProcedurePaging {
		ue.SetOnGoing(anType, &context.OnGoingProcedureWithPrio{
			Procedure: context.OnGoingProcedureNothing,
		})
	} else if procedure != context.OnGoingProcedureNothing {
		ue.GmmLog.Warnw("UE should not be", "on_going", procedure)
	}

	// Send Authtication / Security Procedure not support
	// Rejecting ServiceRequest if it is received in Deregistered State
	if !ue.SecurityContextIsValid() || ue.State[anType].Current() == context.Deregistered {
		ue.GmmLog.Warnw("No security context", "supi", ue.GetSupi())
		gmm_message.SendServiceReject(ranUe, nil, nasMessage.Cause5GMMUEIdentityCannotBeDerivedByTheNetwork)
		ngap_message.SendUEContextReleaseCommand(ranUe,
			context.UeContextN2NormalRelease, ngapType.CausePresentNas, ngapType.CauseNasPresentNormalRelease)
		return nil
	}

	// TS 24.501 8.2.6.21: if the UE is sending a REGISTRATION REQUEST message as an initial NAS message,
	// the UE has a valid 5G NAS security context and the UE needs to send non-cleartext IEs
	// TS 24.501 4.4.6: When the UE sends a REGISTRATION REQUEST or SERVICE REQUEST message that includes a NAS message
	// container IE, the UE shall set the security header type of the initial NAS message to "integrity protected"
	if serviceRequest.NASMessageContainer != nil {
		contents := serviceRequest.GetNASMessageContainerContents()

		// TS 24.501 4.4.6: When the UE sends a REGISTRATION REQUEST or SERVICE REQUEST message that includes a NAS
		// message container IE, the UE shall set the security header type of the initial NAS message to
		// "integrity protected"; then the AMF shall decipher the value part of the NAS message container IE
		err := security.NASEncrypt(ue.CipheringAlg, ue.KnasEnc, ue.ULCount.Get(), nas_security.GetBearerType(anType),
			security.DirectionUplink, contents)

		if err != nil {
			ue.SecurityContextAvailable = false
		} else {
			m := nas.NewMessage()
			if err := m.GmmMessageDecode(&contents); err != nil {
				return err
			}

			messageType := m.GmmHeader.GetMessageType()
			if messageType != nas.MsgTypeServiceRequest {
				return errors.New("the payload of NAS message Container is not service request")
			}
			// TS 24.501 4.4.6: The AMF shall consider the NAS message that is obtained from the NAS message container
			// IE as the initial NAS message that triggered the procedure
			serviceRequest = m.ServiceRequest
		}
		// TS 33.501 6.4.6 step 3: if the initial NAS message was protected but did not pass the integrity check
		ue.RetransmissionOfInitialNASMsg = ue.MacFailed
	}

	serviceType := serviceRequest.GetServiceTypeValue()
	var reactivationResult, acceptPduSessionPsi *[16]bool
	var errPduSessionId, errCause []uint8
	var targetPduSessionId int32
	suList := ngapType.PDUSessionResourceSetupListSUReq{}
	ctxList := ngapType.PDUSessionResourceSetupListCxtReq{}

	if serviceType == nasMessage.ServiceTypeEmergencyServices ||
		serviceType == nasMessage.ServiceTypeEmergencyServicesFallback {
		ue.GmmLog.Warnw("Emergency service is not supported")
	}

	if ue.MacFailed {
		ue.SecurityContextAvailable = false
		ue.GmmLog.Warnw("Security context exists but integrity check failed with existing context", "supi", ue.GetSupi())
		gmm_message.SendServiceReject(ranUe, nil, nasMessage.Cause5GMMUEIdentityCannotBeDerivedByTheNetwork)
		ngap_message.SendUEContextReleaseCommand(ranUe,
			context.UeContextN2NormalRelease, ngapType.CausePresentNas, ngapType.CauseNasPresentNormalRelease)
		return nil
	}

	// TODO: workaround to send service accept in ICSR
	ranUe.UeContextRequest = true
	var uplinkBuf, statusBuf []uint8
	if serviceRequest.UplinkDataStatus != nil {
		uplinkBuf = serviceRequest.UplinkDataStatus.Buffer
	}
	if serviceRequest.PDUSessionStatus != nil {
		statusBuf = serviceRequest.PDUSessionStatus.Buffer
	}
	ue.GmmLog.Infow("Service request contents", ue.LogFacts("service_type", serviceTypeName(serviceType),
		"uplink_data", psis(uplinkBuf), "pdu_session_status", psis(statusBuf), "sessions_known", ue.SmContextIDs())...)
	// TS 24.501 5.6.1.4.1: the user plane of every PDU session the Uplink data status IE names is re-established,
	// whatever the service type. Answering a signalling request that names some at once, with no PDU session, left the
	// phone with no user plane: it could not send its IMS INVITE or MESSAGE, and the gNB released it 3 s later
	// (live 2026-11-11: calls and SMS from a phone woken from idle failed, "network is not ready").
	if serviceType == nasMessage.ServiceTypeSignalling && serviceRequest.UplinkDataStatus == nil {
		if err := sendServiceAccept(ue, anType, ctxList, suList, nil, nil, nil, nil); err != nil {
			return err
		}
		// Paging was stopped above, so an N1-only message waiting for this UE (an MT SMS) is sent now or never.
		return deliverPendingN1Only(ue, anType, ranUe)
	}
	n1n2Message := ue.N1N2Message
	if n1n2Message != nil {
		requestData := n1n2Message.Request.JsonData
		if n1n2Message.Request.BinaryDataN2Information != nil {
			if requestData.N2InfoContainer.N2InformationClass == models.N2INFORMATIONCLASS_SM {
				targetPduSessionId = requestData.N2InfoContainer.SmInfo.PduSessionId
			} else {
				ue.N1N2Message = nil
				return fmt.Errorf("service request triggered by Network has not implemented about non SM N2Info")
			}
		}
	}

	if serviceRequest.UplinkDataStatus != nil {
		uplinkDataPsi := nasConvert.PSIToBooleanArray(serviceRequest.UplinkDataStatus.Buffer)
		reactivationResult = new([16]bool)
		ue.SmContextList.Range(func(key, value interface{}) bool {
			pduSessionID := key.(int32)
			smContext := value.(*context.SmContext)

			if pduSessionID != targetPduSessionId {
				if uplinkDataPsi[pduSessionID] && smContext.AccessType() == models.ACCESSTYPE__3_GPP_ACCESS {
					response, errRes, _, err := activateUpCnxState(
						ctx, ue, smContext, models.ACCESSTYPE__3_GPP_ACCESS)
					if err != nil {
						ue.GmmLog.Errorw("SendUpdateSmContextActivateUpCnxState[pduSessionID] failed", "pdu_session_id", pduSessionID, "error", err)
					} else if response == nil {
						reactivationResult[pduSessionID] = true
						errPduSessionId = append(errPduSessionId, uint8(pduSessionID))
						cause := nasMessage.Cause5GMMProtocolErrorUnspecified
						if errRes != nil && errRes.JsonData != nil {
							switch errRes.JsonData.Error.GetCause() {
							case OUT_OF_LADN_SERVICE_AREA:
								cause = nasMessage.Cause5GMMLADNNotAvailable
							case PRIORITIZED_SERVICES_ONLY:
								cause = nasMessage.Cause5GMMRestrictedServiceArea
							case DNN_CONGESTION, S_NSSAI_CONGESTION:
								cause = nasMessage.Cause5GMMInsufficientUserPlaneResourcesForThePDUSession
							}
						}
						errCause = append(errCause, cause)
					} else if ranUe.UeContextRequest {
						binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
						if err != nil {
							ue.GmmLog.Errorw("Error reading BinaryDataN2SmInformation", "binary_data_n2_sm_information", err)
						}
						ngap_message.AppendPDUSessionResourceSetupListCxtReq(&ctxList,
							pduSessionID, smContext.Snssai(), nil, binaryDataN2SmInformation)
					} else {
						binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
						if err != nil {
							ue.GmmLog.Errorw("Error reading BinaryDataN2SmInformation", "binary_data_n2_sm_information", err)
						}
						ngap_message.AppendPDUSessionResourceSetupListSUReq(&suList,
							pduSessionID, smContext.Snssai(), nil, binaryDataN2SmInformation)
					}
				}
			}
			return true
		})
	}
	if serviceRequest.PDUSessionStatus != nil {
		acceptPduSessionPsi = new([16]bool)
		psiArray := nasConvert.PSIToBooleanArray(serviceRequest.PDUSessionStatus.Buffer)
		ue.SmContextList.Range(func(key, value interface{}) bool {
			pduSessionID := key.(int32)
			smContext := value.(*context.SmContext)
			if smContext.AccessType() == anType {
				if !psiArray[pduSessionID] {
					cause := models.CAUSE_PDU_SESSION_STATUS_MISMATCH
					causeAll := &context.CauseAll{
						Cause: &cause,
					}
					problemDetail, err := sendReleaseSmContextRequest(ue, smContext, causeAll, "", nil)
					if problemDetail != nil {
						ue.GmmLog.Errorw("Release SmContext Failed Problem", "problem_detail", tossilog.Text(problemDetail))
					} else if err != nil {
						ue.GmmLog.Errorw("Release SmContext failed", "error", err)
					}
				} else {
					acceptPduSessionPsi[pduSessionID] = true
				}
			}
			return true
		})
	}
	switch serviceType {
	case nasMessage.ServiceTypeSignalling: // with an Uplink data status (without one it was answered above)
		if err := sendServiceAccept(ue, anType, ctxList, suList, acceptPduSessionPsi,
			reactivationResult, errPduSessionId, errCause); err != nil {
			return err
		}
	case nasMessage.ServiceTypeMobileTerminatedServices: // Trigger by Network
		if n1n2Message != nil {
			requestData := n1n2Message.Request.JsonData

			// Take the payloads captured when the message was stored. Re-reading the
			// request's binary fields returns nothing and no error, so an empty
			// payload used to travel to the RAN as a PDU Session Resource Setup with
			// no transfer in it.
			n1Msg, n2Info, err := n1n2Message.Payloads()
			if err != nil {
				logger.GmmLog.Errorw("Pending N1N2 message unusable", "error", err)
				return err
			}

			removePendingPayloadFiles(n1n2Message)
			if isLcsTransfer(requestData) {
				err = sendServiceAccept(ue, anType, ctxList, suList, acceptPduSessionPsi,
					reactivationResult, errPduSessionId, errCause)
				if err != nil {
					return err
				}
				sendPendingLcsTransfer(ue, ranUe, anType, requestData, n1Msg, n2Info)
				ue.N1N2Message = nil
				return nil
			}
			// downlink signalling
			if n2Info == nil {
				err = sendServiceAccept(ue, anType, ctxList, suList, acceptPduSessionPsi,
					reactivationResult, errPduSessionId, errCause)
				if err != nil {
					return err
				}
				sendPendingN1Message(ranUe, anType, requestData, n1Msg)
				ue.N1N2Message = nil
				return nil
			}
			// TODO: Area of validity for the N2 SM information
			smInfo := requestData.N2InfoContainer.SmInfo
			smContext, exist := ue.SmContextFindByPDUSessionID(requestData.GetPduSessionId())
			if !exist {
				ue.N1N2Message = nil
				return fmt.Errorf("service request triggered by Network error for pduSessionId does not exist")
			}

			if smContext.AccessType() == models.ACCESSTYPE_NON_3_GPP_ACCESS {
				if serviceRequest.AllowedPDUSessionStatus != nil {
					allowPduSessionPsi := nasConvert.PSIToBooleanArray(serviceRequest.AllowedPDUSessionStatus.Buffer)
					if reactivationResult == nil {
						reactivationResult = new([16]bool)
					}
					if allowPduSessionPsi[requestData.GetPduSessionId()] {
						response, errRes, _, err1 := consumer.SendUpdateSmContextChangeAccessType(
							ctx, ue, smContext, true)
						if err1 != nil {
							return err1
						} else if response == nil {
							reactivationResult[requestData.GetPduSessionId()] = true
							errPduSessionId = append(errPduSessionId, uint8(requestData.GetPduSessionId()))
							cause := nasMessage.Cause5GMMProtocolErrorUnspecified
							if errRes != nil && errRes.JsonData != nil {
								switch errRes.JsonData.Error.GetCause() {
								case OUT_OF_LADN_SERVICE_AREA:
									cause = nasMessage.Cause5GMMLADNNotAvailable
								case PRIORITIZED_SERVICES_ONLY:
									cause = nasMessage.Cause5GMMRestrictedServiceArea
								case DNN_CONGESTION, S_NSSAI_CONGESTION:
									cause = nasMessage.Cause5GMMInsufficientUserPlaneResourcesForThePDUSession
								}
							}
							errCause = append(errCause, cause)
						} else {
							smContext.SetUserLocation(ue.GetLocation())
							smContext.SetAccessType(models.ACCESSTYPE__3_GPP_ACCESS)
							if response.GetBinaryDataN2SmInformation() != nil &&
								response.JsonData.GetN2SmInfoType() == models.N2SMINFOTYPE_PDU_RES_SETUP_REQ {
								if ranUe.UeContextRequest {
									binaryDataN2SmInformation, err1 := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
									if err1 != nil {
										ue.GmmLog.Errorw("Error reading BinaryDataN2SmInformation", "binary_data_n2_sm_information", err1)
									}
									ngap_message.AppendPDUSessionResourceSetupListCxtReq(&ctxList,
										requestData.GetPduSessionId(), smContext.Snssai(), nil, binaryDataN2SmInformation)
								} else {
									binaryDataN2SmInformation, err1 := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
									if err1 != nil {
										ue.GmmLog.Errorw("Error reading BinaryDataN2SmInformation", "binary_data_n2_sm_information", err1)
									}
									ngap_message.AppendPDUSessionResourceSetupListSUReq(&suList,
										requestData.GetPduSessionId(), smContext.Snssai(), nil, binaryDataN2SmInformation)
								}
							}
						}
					} else {
						ue.GmmLog.Warnw("UE was reachable but did not accept to re-activate the PDU Session", "pdu_session_id", requestData.GetPduSessionId())
						callback.SendN1N2TransferFailureNotification(ue, models.N1N2MESSAGETRANSFERCAUSE_UE_NOT_REACHABLE_FOR_SESSION)
					}
				}
			} else if smInfo.N2InfoContent.GetNgapIeType() == models.NGAPIETYPE_PDU_RES_SETUP_REQ {
				var nasPdu []byte
				if n1Msg != nil {
					pduSessionId := uint8(smInfo.PduSessionId)
					nasPdu, err = gmm_message.BuildDLNASTransport(ue, anType, nasMessage.PayloadContainerTypeN1SMInfo,
						n1Msg, pduSessionId, nil, nil, 0)
					if err != nil {
						return err
					}
				}
				if ranUe.UeContextRequest {
					ngap_message.AppendPDUSessionResourceSetupListCxtReq(&ctxList, smInfo.PduSessionId, *smInfo.SNssai, nasPdu, n2Info)
				} else {
					ngap_message.AppendPDUSessionResourceSetupListSUReq(&suList, smInfo.PduSessionId, *smInfo.SNssai,
						nasPdu, n2Info)
				}
			}
			err = sendServiceAccept(ue, anType, ctxList, suList, acceptPduSessionPsi,
				reactivationResult, errPduSessionId, errCause)
			if err != nil {
				return err
			}
		}
		// Paged with nothing pending to deliver, e.g. for a location request
		// (Namf_Location ProvidePositioningInfo, TS 23.273 clause 6.1.2): the
		// Service Request is still accepted (TS 24.501 clause 5.6.1.4.1), and the
		// Initial Context Setup that carries the SERVICE ACCEPT gives the NG-RAN
		// the AMF UE NGAP ID it needs to answer the LMF's NRPPa.
		if n1n2Message == nil && ue.ConfigurationUpdateMessage == nil {
			if err := sendServiceAccept(ue, anType, ctxList, suList, acceptPduSessionPsi,
				reactivationResult, errPduSessionId, errCause); err != nil {
				return err
			}
		}
		// downlink signaling
		if ue.ConfigurationUpdateMessage != nil {
			err := sendServiceAccept(ue, anType, ctxList, suList,
				acceptPduSessionPsi, reactivationResult, errPduSessionId, errCause)
			if err != nil {
				return err
			}
			mobilityRestrictionList := ngap_message.BuildIEMobilityRestrictionList(ue)
			ngap_message.SendDownlinkNasTransport(ue.GetRanUe(models.ACCESSTYPE__3_GPP_ACCESS),
				ue.ConfigurationUpdateMessage, &mobilityRestrictionList)
			ue.ConfigurationUpdateMessage = nil
		}
	case nasMessage.ServiceTypeHighPriorityAccess:
		// High priority access is a valid service type (TS 24.501 9.11.3.50).
		// The AMF implements no MPS/priority semantics, so handle it as data
		// rather than rejecting an otherwise-valid Service Request. Some
		// modems also send service type 5 for ordinary data sessions.
		ue.GmmLog.Infow("Handling Service Request with high priority access as data service")
		fallthrough
	case nasMessage.ServiceTypeData:
		plmnAccept := context.IsTaiEqual(ue.Tai, ranUe.Tai)
		if !plmnAccept {
			gmm_message.SendServiceReject(ranUe, nil, nasMessage.Cause5GMMTrackingAreaNotAllowed)
			return nil
		}
		if anType == models.ACCESSTYPE__3_GPP_ACCESS {
			if ue.AmPolicyAssociation != nil && ue.AmPolicyAssociation.ServAreaRes != nil {
				var accept bool
				switch ue.AmPolicyAssociation.ServAreaRes.GetRestrictionType() {
				case models.RESTRICTIONTYPE_ALLOWED_AREAS:
					accept = context.TacInAreas(ue.Tai.Tac, ue.AmPolicyAssociation.ServAreaRes.Areas)
				case models.RESTRICTIONTYPE_NOT_ALLOWED_AREAS:
					accept = !context.TacInAreas(ue.Tai.Tac, ue.AmPolicyAssociation.ServAreaRes.Areas)
				}

				if !accept {
					gmm_message.SendServiceReject(ranUe, nil, nasMessage.Cause5GMMRestrictedServiceArea)
					return nil
				}
			}
			err := sendServiceAccept(ue, anType, ctxList, suList, acceptPduSessionPsi,
				reactivationResult, errPduSessionId, errCause)
			if err != nil {
				return err
			}
		} else {
			err := sendServiceAccept(ue, anType, ctxList, suList, acceptPduSessionPsi,
				reactivationResult, errPduSessionId, errCause)
			if err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("service type[%d] is not supported", serviceType)
	}
	if len(errPduSessionId) != 0 {
		ue.GmmLog.Infow("Service request", "error", errPduSessionId, "err_cause", tossilog.Text(errCause))
	}
	// Paging was stopped above, so an N1-only message still waiting for this UE (an MT SMS) is sent now or never: a
	// paged UE may answer with service type data or high priority access, or with signalling and an Uplink data
	// status, and the message used to be dropped here. One with N2 information is left to its own procedure.
	if err := deliverPendingN1Only(ue, anType, ranUe); err != nil {
		return err
	}
	ue.N1N2Message = nil
	return nil
}

// sendServiceAccept is a variable so tests can observe it.
var sendServiceAccept = serviceAccept

func serviceAccept(ue *context.AmfUe, anType models.AccessType, ctxList ngapType.PDUSessionResourceSetupListCxtReq,
	suList ngapType.PDUSessionResourceSetupListSUReq, pDUSessionStatus *[16]bool,
	reactivationResult *[16]bool, errPduSessionId, errCause []uint8,
) error {
	ranUe := ue.GetRanUe(anType)
	if ranUe == nil {
		return fmt.Errorf("RanUe[%v] is nil", anType)
	}
	if ranUe.UeContextRequest {
		// update Kgnb/Kn3iwf
		ue.UpdateSecurityContext(anType)

		nasPdu, err := gmm_message.BuildServiceAccept(ue, anType, pDUSessionStatus, reactivationResult,
			errPduSessionId, errCause)
		if err != nil {
			return err
		}
		if len(ctxList.List) != 0 {
			ngap_message.SendInitialContextSetupRequest(ue, anType, nasPdu, &ctxList, nil, nil, nil)
		} else {
			ngap_message.SendInitialContextSetupRequest(ue, anType, nasPdu, nil, nil, nil, nil)
		}
	} else if len(suList.List) != 0 {
		nasPdu, err := gmm_message.BuildServiceAccept(ue, anType, pDUSessionStatus, reactivationResult,
			errPduSessionId, errCause)
		if err != nil {
			return err
		}
		ngap_message.SendPDUSessionResourceSetupRequest(ranUe, nasPdu, suList)
	} else {
		gmm_message.SendServiceAccept(ranUe, anType, pDUSessionStatus, reactivationResult, errPduSessionId, errCause)
	}
	return nil
}

// TS 24.501 5.4.1
func HandleAuthenticationResponse(ctx ctxt.Context, ue *context.AmfUe, accessType models.AccessType,
	authenticationResponse *nasMessage.AuthenticationResponse,
) error {
	ue.GmmLog.Infow("Authentication response received", ue.LogFacts()...)

	ranUe := ue.GetRanUe(accessType)

	if ue.T3560 != nil {
		ue.T3560.Stop()
		ue.T3560 = nil // clear the timer
	}

	if ue.AuthenticationCtx == nil {
		return fmt.Errorf("ue authentication context is nil")
	}

	switch ue.AuthenticationCtx.AuthType {
	case models.AUTHTYPE__5_G_AKA:
		av5gAka, err := gmm_message.ExtractAv5gAka(ue.AuthenticationCtx)
		if err != nil {
			return err
		}
		resStar := authenticationResponse.GetRES()

		// Calculate HRES* (TS 33.501 Annex A.5)
		p0, err := hex.DecodeString(av5gAka.Rand)
		if err != nil {
			return err
		}
		p1 := resStar[:]
		concat := append(p0, p1...)
		hResStarBytes := sha256.Sum256(concat)
		hResStar := hex.EncodeToString(hResStarBytes[16:])

		if hResStar != av5gAka.HxresStar {
			ue.GmmLog.Errorw("HRES* Validation Failure (received, expected)", "h_res_star", hResStar, "hxres_star", av5gAka.HxresStar)

			if ue.IdentityTypeUsedForRegistration == nasMessage.MobileIdentity5GSType5gGuti {
				gmm_message.SendIdentityRequest(ranUe, nasMessage.MobileIdentity5GSTypeSuci)
				return nil
			} else {
				gmm_message.SendAuthenticationReject(ranUe, "")
				return GmmFSM.SendEvent(ctx, ue.State[accessType], AuthFailEvent, fsm.ArgsType{
					ArgAmfUe:      ue,
					ArgAccessType: accessType,
				},
				)
			}
		}

		response, problemDetails, err := consumer.SendAuth5gAkaConfirmRequest(ctx, ue, hex.EncodeToString(resStar[:]))
		if err != nil {
			return err
		} else if problemDetails != nil {
			ue.GmmLog.Debugw("Auth5gAkaConfirm Error[Problem Detail]", "problem_details", tossilog.Lazy(problemDetails))
			return nil
		}
		switch response.AuthResult {
		case models.AUTHRESULT_AUTHENTICATION_SUCCESS:
			supiWasEmpty := ue.GetSupi() == ""
			ue.UnauthenticatedSupi = false
			ue.Kseaf = response.GetKseaf()
			ue.SetSupi(response.GetSupi())
			ue.DerivateKamf()
			ue.GmmLog.Debugw("K_AMF derived")
			// Publish the Add here, while state is still Authentication, so Kafka never sees a Mod
			// before the Add for this subscriber; only the first resolution publishes here --
			// Authentication's entry callback already published the Add for a re-authentication that
			// started with a known SUPI.
			if supiWasEmpty {
				ue.PublishUeCtxtInfo(accessType)
			}
			return GmmFSM.SendEvent(ctx, ue.State[accessType], AuthSuccessEvent, fsm.ArgsType{
				ArgAmfUe:      ue,
				ArgAccessType: accessType,
				ArgEAPSuccess: false,
				ArgEAPMessage: "",
			})
		case models.AUTHRESULT_AUTHENTICATION_FAILURE:
			if ue.IdentityTypeUsedForRegistration == nasMessage.MobileIdentity5GSType5gGuti {
				gmm_message.SendIdentityRequest(ranUe, nasMessage.MobileIdentity5GSTypeSuci)
				return nil
			} else {
				gmm_message.SendAuthenticationReject(ranUe, "")
				return GmmFSM.SendEvent(ctx, ue.State[accessType], AuthFailEvent, fsm.ArgsType{
					ArgAmfUe:      ue,
					ArgAccessType: accessType,
				})
			}
		}
	case models.AUTHTYPE_EAP_AKA_PRIME:
		response, problemDetails, err := consumer.SendEapAuthConfirmRequest(ctx, ue, *authenticationResponse.EAPMessage)
		if err != nil {
			return err
		} else if problemDetails != nil {
			ue.GmmLog.Debugw("EapAuthConfirm Error[Problem Detail]", "problem_details", tossilog.Lazy(problemDetails))
			return nil
		}

		switch response.GetAuthResult() {
		case models.AUTHRESULT_AUTHENTICATION_SUCCESS:
			supiWasEmpty := ue.GetSupi() == ""
			ue.UnauthenticatedSupi = false
			ue.Kseaf = response.GetKSeaf()
			ue.SetSupi(response.GetSupi())
			ue.DerivateKamf()
			// Publish the Add here, while state is still Authentication, so Kafka never sees a Mod
			// before the Add for this subscriber; only the first resolution publishes here --
			// Authentication's entry callback already published the Add for a re-authentication that
			// started with a known SUPI.
			if supiWasEmpty {
				ue.PublishUeCtxtInfo(accessType)
			}
			// TODO: select enc/int algorithm based on ue security capability & amf's policy,
			// then generate KnasEnc, KnasInt
			// AuthSuccessEvent (not SecurityModeSuccessEvent, only valid from SecurityMode) drives
			// Authentication->SecurityMode; SecurityMode's entry uses ArgEAPSuccess/ArgEAPMessage to
			// embed the EAP result in the Security Mode Command.
			return GmmFSM.SendEvent(ctx, ue.State[accessType], AuthSuccessEvent, fsm.ArgsType{
				ArgAmfUe:      ue,
				ArgAccessType: accessType,
				ArgEAPSuccess: true,
				ArgEAPMessage: response.EapPayload,
			})
		case models.AUTHRESULT_AUTHENTICATION_FAILURE:
			if ue.IdentityTypeUsedForRegistration == nasMessage.MobileIdentity5GSType5gGuti {
				gmm_message.SendAuthenticationResult(ranUe, false, response.GetEapPayload())
				gmm_message.SendIdentityRequest(ranUe, nasMessage.MobileIdentity5GSTypeSuci)
				return nil
			} else {
				gmm_message.SendAuthenticationReject(ranUe, response.GetEapPayload())
				return GmmFSM.SendEvent(ctx, ue.State[accessType], AuthFailEvent, fsm.ArgsType{
					ArgAmfUe:      ue,
					ArgAccessType: accessType,
				})
			}
		case models.AUTHRESULT_AUTHENTICATION_ONGOING:
			eapPayload := response.GetEapPayload()
			ue.AuthenticationCtx.SetVar5gAuthData(models.StringAsUEAuthenticationCtx5gAuthData(&eapPayload))
			if _, exists := response.Links["link"]; exists {
				ue.AuthenticationCtx.Links = response.Links
			}
			gmm_message.SendAuthenticationRequest(ranUe)
		}
	}

	return nil
}

func HandleAuthenticationFailure(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType,
	authenticationFailure *nasMessage.AuthenticationFailure,
) error {
	ue.GmmLog.Infow("Authentication failure reported by the UE", ue.LogFacts("access", anType)...)

	ranUe := ue.GetRanUe(anType)

	if ue.T3560 != nil {
		ue.T3560.Stop()
		ue.T3560 = nil // clear the timer
	}

	cause5GMM := authenticationFailure.GetCauseValue()

	switch ue.AuthenticationCtx.AuthType {
	case models.AUTHTYPE__5_G_AKA:
		switch cause5GMM {
		case nasMessage.Cause5GMMMACFailure:
			ue.GmmLog.Warnw("Authentication failure: the UE could not verify the network (MAC check failed)", ue.LogFacts("cause", "MAC_FAILURE")...)
			gmm_message.SendAuthenticationReject(ranUe, "")
			return GmmFSM.SendEvent(ctx, ue.State[anType], AuthFailEvent, fsm.ArgsType{ArgAmfUe: ue, ArgAccessType: anType})
		case nasMessage.Cause5GMMNon5GAuthenticationUnacceptable:
			ue.GmmLog.Warnw("Authentication failure: the UE does not accept a non-5G authentication", ue.LogFacts("cause", "NON_5G_AUTHENTICATION_UNACCEPTABLE")...)
			gmm_message.SendAuthenticationReject(ranUe, "")
			return GmmFSM.SendEvent(ctx, ue.State[anType], AuthFailEvent, fsm.ArgsType{ArgAmfUe: ue, ArgAccessType: anType})
		case nasMessage.Cause5GMMngKSIAlreadyInUse:
			ue.GmmLog.Warnw("Authentication failure: the key set identifier is already in use in the UE", ue.LogFacts("cause", "NGKSI_ALREADY_IN_USE")...)
			ue.AuthFailureCauseSynchFailureTimes = 0
			ue.GmmLog.Warnw("Choosing a new key set identifier for the next authentication", ue.LogFacts()...)
			// select new ngksi
			if ue.NgKsi.Ksi < 6 { // ksi is range from 0 to 6
				ue.NgKsi.Ksi += 1
			} else {
				ue.NgKsi.Ksi = 0
			}
			gmm_message.SendAuthenticationRequest(ranUe)
		case nasMessage.Cause5GMMSynchFailure: // TS 24.501 5.4.1.3.7 case f
			ue.GmmLog.Warnw("Authentication failure: sequence numbers out of sync, resynchronising with the UE", ue.LogFacts("cause", "SYNCH_FAILURE")...)

			ue.AuthFailureCauseSynchFailureTimes++
			if ue.AuthFailureCauseSynchFailureTimes >= 2 {
				ue.GmmLog.Warnw("2 consecutive Synch Failure, terminate authentication procedure")
				gmm_message.SendAuthenticationReject(ranUe, "")
				return GmmFSM.SendEvent(ctx, ue.State[anType], AuthFailEvent, fsm.ArgsType{ArgAmfUe: ue, ArgAccessType: anType})
			}

			auts := authenticationFailure.GetAuthenticationFailureParameter()
			resynchronizationInfo := models.NewResynchronizationInfoWithDefaults()
			resynchronizationInfo.SetAuts(hex.EncodeToString(auts[:]))

			response, problemDetails, err := consumer.SendUEAuthenticationAuthenticateRequest(ctx, ue, resynchronizationInfo)
			if err != nil {
				return err
			} else if problemDetails != nil {
				ue.GmmLog.Errorw("Nausf_UEAU Authenticate Request Error[Problem Detail]", "problem_details", tossilog.Text(problemDetails))
				return nil
			}
			ue.AuthenticationCtx = response
			ue.ABBA = []uint8{0x00, 0x00}

			gmm_message.SendAuthenticationRequest(ranUe)
		}
	case models.AUTHTYPE_EAP_AKA_PRIME:
		switch cause5GMM {
		case nasMessage.Cause5GMMngKSIAlreadyInUse:
			ue.GmmLog.Warnw("Authentication failure: the key set identifier is already in use in the UE", ue.LogFacts("cause", "NGKSI_ALREADY_IN_USE")...)
			if ue.NgKsi.Ksi < 6 { // ksi is range from 0 to 6
				ue.NgKsi.Ksi += 1
			} else {
				ue.NgKsi.Ksi = 0
			}
			gmm_message.SendAuthenticationRequest(ranUe)
		}
	}

	return nil
}

func HandleRegistrationComplete(ctx ctxt.Context, ue *context.AmfUe, accessType models.AccessType,
	registrationComplete *nasMessage.RegistrationComplete,
) error {
	took := "-"
	if !ue.RegistrationStart.IsZero() {
		took = time.Since(ue.RegistrationStart).Round(time.Millisecond).String()
	}
	ue.GmmLog.Infow("UE registered", ue.LogFacts("access", accessType, "gnb", ue.GnbName(accessType),
		"allowed_slices", ue.AllowedSlicesText(accessType), "took", took)...)

	if ue.T3550 != nil {
		ue.T3550.Stop()
		ue.T3550 = nil // clear the timer
	}

	// if registrationComplete.SORTransparentContainer != nil {
	// 	TODO: if at regsitration procedure 14b, udm provide amf Steering of Roaming info & request an ack,
	// 	AMF provides the UE's ack with Nudm_SDM_Info (SOR not supportted in this stage)
	// }

	// TODO: if
	//	1. AMF has evaluated the support of IMS Voice over PS Sessions (TS 23.501 5.16.3.2)
	//	2. AMF determines that it needs to update the Homogeneous Support of IMS Voice over PS Sessions (TS 23.501 5.16.3.3)
	// Then invoke Nudm_UECM_Update to send "Homogeneous Support of IMS Voice over PS Sessions" indication to udm

	if ue.RegistrationRequest.UplinkDataStatus == nil &&
		ue.RegistrationRequest.GetFOR() == nasMessage.FollowOnRequestNoPending {
		ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(accessType), context.UeContextN2NormalRelease,
			ngapType.CausePresentNas, ngapType.CauseNasPresentNormalRelease)
	}

	return GmmFSM.SendEvent(ctx, ue.State[accessType], ContextSetupSuccessEvent, fsm.ArgsType{
		ArgAmfUe:      ue,
		ArgAccessType: accessType,
	})
}

// TS 33.501 6.7.2
func HandleSecurityModeComplete(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType, procedureCode int64,
	securityModeComplete *nasMessage.SecurityModeComplete,
) error {
	ue.GmmLog.Infow("Security mode complete: NAS security active", ue.LogFacts("ciphering", ue.CipheringText(),
		"integrity", ue.IntegrityText())...)

	if ue.MacFailed {
		return fmt.Errorf("NAS message integrity check failed")
	}

	if ue.T3560 != nil {
		ue.T3560.Stop()
		ue.T3560 = nil // clear the timer
	}

	if ue.SecurityContextIsValid() {
		// update Kgnb/Kn3iwf
		ue.UpdateSecurityContext(anType)
	}

	if securityModeComplete.IMEISV != nil {
		ue.GmmLog.Debugw("Receieve IMEISV")
		ue.SetPei(nasConvert.PeiToString(securityModeComplete.IMEISV.Octet[:]))
	}

	// TODO: AMF shall set the NAS COUNTs to zero if horizontal derivation of KAMF is performed
	if securityModeComplete.NASMessageContainer != nil {
		contents := securityModeComplete.GetNASMessageContainerContents()
		m := nas.NewMessage()
		if err := m.GmmMessageDecode(&contents); err != nil {
			return err
		}

		messageType := m.GmmHeader.GetMessageType()
		if messageType != nas.MsgTypeRegistrationRequest && messageType != nas.MsgTypeServiceRequest {
			ue.GmmLog.Errorw("Nas message container Iei type error")
			return errors.New("nas message container Iei type error")
		} else {
			return GmmFSM.SendEvent(ctx, ue.State[anType], SecurityModeSuccessEvent, fsm.ArgsType{
				ArgAmfUe:         ue,
				ArgAccessType:    anType,
				ArgProcedureCode: procedureCode,
				ArgNASMessage:    m.RegistrationRequest,
			})
		}
	}
	return GmmFSM.SendEvent(ctx, ue.State[anType], SecurityModeSuccessEvent, fsm.ArgsType{
		ArgAmfUe:         ue,
		ArgAccessType:    anType,
		ArgProcedureCode: procedureCode,
		ArgNASMessage:    ue.RegistrationRequest,
	})
}

func HandleSecurityModeReject(ue *context.AmfUe, anType models.AccessType,
	securityModeReject *nasMessage.SecurityModeReject,
) error {
	ue.GmmLog.Infow("Security mode rejected by the UE", ue.LogFacts()...)

	if ue.T3560 != nil {
		ue.T3560.Stop()
		ue.T3560 = nil // clear the timer
	}

	cause := securityModeReject.GetCauseValue()
	ue.GmmLog.Warnw("Security mode reject cause", ue.LogFacts("cause", nasMessage.Cause5GMMToString(cause))...)
	ue.GmmLog.Errorw("The UE refused the security mode command: the ongoing procedure is aborted", ue.LogFacts()...)

	ue.SecurityContextAvailable = false

	ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(anType), context.UeContextReleaseUeContext,
		ngapType.CausePresentNas, ngapType.CauseNasPresentNormalRelease)

	return nil
}

// TS 23.502 4.2.2.3
func HandleDeregistrationRequest(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType,
	deregistrationRequest *nasMessage.DeregistrationRequestUEOriginatingDeregistration,
) error {
	ue.GmmLog.Infow("Deregistration requested by the UE", ue.LogFacts("access", anType, "gnb", ue.GnbName(anType))...)

	targetDeregistrationAccessType := deregistrationRequest.GetAccessType()
	ue.SmContextList.Range(func(key, value interface{}) bool {
		smContext := value.(*context.SmContext)

		if smContext.AccessType() == anType ||
			targetDeregistrationAccessType == nasMessage.AccessTypeBoth {
			problemDetail, err := consumer.SendReleaseSmContextRequest(ue, smContext, nil, "", nil)
			if problemDetail != nil {
				ue.GmmLog.Errorw("Release SmContext Failed Problem", "problem_detail", tossilog.Text(problemDetail))
			} else if err != nil {
				ue.GmmLog.Errorw("Release SmContext failed", "error", err)
			}
		}
		return true
	})
	deactivateSmsOverNas(ue)

	if ue.AmPolicyAssociation != nil {
		terminateAmPolicyAssocaition := true
		switch anType {
		case models.ACCESSTYPE__3_GPP_ACCESS:
			terminateAmPolicyAssocaition = ue.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Is(context.Deregistered)
		case models.ACCESSTYPE_NON_3_GPP_ACCESS:
			terminateAmPolicyAssocaition = ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Is(context.Deregistered)
		}

		if terminateAmPolicyAssocaition {
			problemDetails, err := consumer.AMPolicyControlDelete(ctx, ue)
			if problemDetails != nil {
				ue.GmmLog.Errorw("AM Policy Control Delete Failed Problem", "problem_details", tossilog.Text(problemDetails))
			} else if err != nil {
				ue.GmmLog.Errorw("AM Policy Control Delete failed", "error", err)
			}
		}
	}

	// if Deregistration type is not switch-off, send Deregistration Accept
	if deregistrationRequest.GetSwitchOff() == 0 {
		if ranUe := ue.GetRanUe(anType); ranUe != nil {
			gmm_message.SendDeregistrationAccept(ranUe)
		}
	}

	// TS 23.502 4.2.6, 4.12.3
	switch targetDeregistrationAccessType {
	case nasMessage.AccessType3GPP:
		if ranUe := ue.GetRanUe(models.ACCESSTYPE__3_GPP_ACCESS); ranUe != nil {
			ngap_message.SendUEContextReleaseCommand(ranUe,
				context.UeContextReleaseUeContext, ngapType.CausePresentNas, ngapType.CauseNasPresentDeregister)
		}
		return GmmFSM.SendEvent(ctx, ue.State[models.ACCESSTYPE__3_GPP_ACCESS], DeregistrationAcceptEvent, fsm.ArgsType{
			ArgAmfUe:      ue,
			ArgAccessType: anType,
		})
	case nasMessage.AccessTypeNon3GPP:
		if ranUe := ue.GetRanUe(models.ACCESSTYPE_NON_3_GPP_ACCESS); ranUe != nil {
			ngap_message.SendUEContextReleaseCommand(ranUe,
				context.UeContextReleaseUeContext, ngapType.CausePresentNas, ngapType.CauseNasPresentDeregister)
		}
		return GmmFSM.SendEvent(ctx, ue.State[models.ACCESSTYPE_NON_3_GPP_ACCESS], DeregistrationAcceptEvent, fsm.ArgsType{
			ArgAmfUe:      ue,
			ArgAccessType: anType,
		})
	case nasMessage.AccessTypeBoth:
		if ranUe := ue.GetRanUe(models.ACCESSTYPE__3_GPP_ACCESS); ranUe != nil {
			ngap_message.SendUEContextReleaseCommand(ranUe,
				context.UeContextReleaseUeContext, ngapType.CausePresentNas, ngapType.CauseNasPresentDeregister)
		}
		if ranUe := ue.GetRanUe(models.ACCESSTYPE_NON_3_GPP_ACCESS); ranUe != nil {
			ngap_message.SendUEContextReleaseCommand(ranUe,
				context.UeContextReleaseUeContext, ngapType.CausePresentNas, ngapType.CauseNasPresentDeregister)
		}

		err := GmmFSM.SendEvent(ctx, ue.State[models.ACCESSTYPE__3_GPP_ACCESS], DeregistrationAcceptEvent, fsm.ArgsType{
			ArgAmfUe:      ue,
			ArgAccessType: anType,
		})
		if err != nil {
			ue.GmmLog.Errorw("Deregistration request failed", "error", err)
		}
		return GmmFSM.SendEvent(ctx, ue.State[models.ACCESSTYPE_NON_3_GPP_ACCESS], DeregistrationAcceptEvent, fsm.ArgsType{
			ArgAmfUe:      ue,
			ArgAccessType: anType,
		})
	}

	return nil
}

// TS 23.502 4.2.2.3
func HandleDeregistrationAccept(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType,
	deregistrationAccept *nasMessage.DeregistrationAcceptUETerminatedDeregistration,
) error {
	ue.GmmLog.Infow("Deregistration accepted by the UE", ue.LogFacts("access", anType)...)

	if ue.T3522 != nil {
		ue.T3522.Stop()
		ue.T3522 = nil // clear the timer
	}

	switch ue.DeregistrationTargetAccessType {
	case nasMessage.AccessType3GPP:
		if ranUe := ue.GetRanUe(models.ACCESSTYPE__3_GPP_ACCESS); ranUe != nil {
			ngap_message.SendUEContextReleaseCommand(ranUe,
				context.UeContextReleaseDueToNwInitiatedDeregistraion, ngapType.CausePresentNas, ngapType.CauseNasPresentDeregister)
		}
	case nasMessage.AccessTypeNon3GPP:
		if ranUe := ue.GetRanUe(models.ACCESSTYPE_NON_3_GPP_ACCESS); ranUe != nil {
			ngap_message.SendUEContextReleaseCommand(ranUe,
				context.UeContextReleaseDueToNwInitiatedDeregistraion, ngapType.CausePresentNas, ngapType.CauseNasPresentDeregister)
		}
	case nasMessage.AccessTypeBoth:
		if ranUe := ue.GetRanUe(models.ACCESSTYPE__3_GPP_ACCESS); ranUe != nil {
			ngap_message.SendUEContextReleaseCommand(ranUe,
				context.UeContextReleaseDueToNwInitiatedDeregistraion, ngapType.CausePresentNas, ngapType.CauseNasPresentDeregister)
		}
		if ranUe := ue.GetRanUe(models.ACCESSTYPE_NON_3_GPP_ACCESS); ranUe != nil {
			ngap_message.SendUEContextReleaseCommand(ranUe,
				context.UeContextReleaseDueToNwInitiatedDeregistraion, ngapType.CausePresentNas, ngapType.CauseNasPresentDeregister)
		}
	}

	ue.DeregistrationTargetAccessType = 0

	return GmmFSM.SendEvent(ctx, ue.State[models.ACCESSTYPE__3_GPP_ACCESS], DeregistrationAcceptEvent, fsm.ArgsType{
		ArgAmfUe:      ue,
		ArgAccessType: anType,
	})
}

func HandleStatus5GMM(ue *context.AmfUe, anType models.AccessType, status5GMM *nasMessage.Status5GMM) error {
	ue.GmmLog.Infow("5GMM status received from the UE", ue.LogFacts("access", anType)...)
	if ue.MacFailed {
		return fmt.Errorf("NAS message integrity check failed")
	}

	cause := status5GMM.GetCauseValue()
	ue.GmmLog.Errorw("Error condition [Cause Value]", "nas_message", nasMessage.Cause5GMMToString(cause))
	return nil
}

func HandleAuthenticationError(ue *context.AmfUe, anType models.AccessType) error {
	ue.GmmLog.Errorw("Handle Authentication Error")
	if ue.RegistrationRequest != nil {
		gmm_message.SendRegistrationReject(ue.GetRanUe(anType), nasMessage.Cause5GMMUEIdentityCannotBeDerivedByTheNetwork, "")
	}
	return nil
}

// serviceTypeName is a service type in words, for the log (TS 24.501 9.11.3.50).
func serviceTypeName(t uint8) string {
	switch t {
	case nasMessage.ServiceTypeSignalling:
		return "signalling"
	case nasMessage.ServiceTypeData:
		return "data"
	case nasMessage.ServiceTypeMobileTerminatedServices:
		return "mobile-terminated"
	case nasMessage.ServiceTypeEmergencyServices:
		return "emergency"
	case nasMessage.ServiceTypeEmergencyServicesFallback:
		return "emergency-fallback"
	case nasMessage.ServiceTypeHighPriorityAccess:
		return "high-priority"
	}
	return "type-" + strconv.Itoa(int(t))
}

// psis is the PDU session IDs a PDU session status / uplink data status IE's value marks, in order; none for a
// missing IE.
func psis(buf []uint8) []int {
	if len(buf) == 0 {
		return nil
	}
	marked := nasConvert.PSIToBooleanArray(buf)
	var out []int
	for id := 1; id < len(marked); id++ {
		if marked[id] {
			out = append(out, id)
		}
	}
	return out
}

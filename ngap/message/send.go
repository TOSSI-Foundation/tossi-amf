// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0
//

package message

import (
	"fmt"
	"os"

	"github.com/TOSSI-Foundation/Tossi-libs/ngap/aper"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/producer/callback"
	"github.com/TOSSI-Foundation/tossi-amf/protos/tossiAmfServer"
)

func SendToRan(ran *context.AmfRan, packet []byte) {
	defer func() {
		if err := recover(); err != nil {
			// Do not attribute this to the gNB. A lost association is reported by the
			// guards below; reaching here means the AMF itself was in a state it did
			// not expect -- a RanUe restored from the database with no transport, for
			// one -- and the message was not sent.
			logger.NgapLog.Errorw("Internal fault while sending to gNB, message not sent", "error", err)
		}
	}()

	if ran == nil {
		logger.NgapLog.Errorw("Ran is nil")
		return
	}

	// A restored AmfRan has no logger: its own guards must not be what panics.
	ranLog := ran.Log
	if ranLog == nil {
		ranLog = logger.NgapLog
	}

	if len(packet) == 0 {
		ranLog.Errorw("Packet len is 0")
		return
	}

	if context.AMF_Self().EnableSctpLb {
		// A send on a nil channel blocks for ever. A restored AmfRan has no channel --
		// it does not survive storage -- so without this the caller does not fail, it
		// stops, holding whatever it holds. The guard mirrors the nil-Conn one below.
		if ran.Amf2RanMsgChan == nil {
			ranLog.Errorw("Ran msg chan is nil")
			return
		}

		msg := &tossiAmfServer.AmfMessage{VerboseMsg: "Message from AMF"}
		msg.Msg = packet
		msg.Msgtype = tossiAmfServer.MsgType_AMF_MSG
		msg.AmfId = os.Getenv("HOSTNAME")
		msg.GnbIpAddr = ran.GnbIp
		msg.GnbId = ran.GnbId
		ran.Amf2RanMsgChan <- msg
	} else {
		if ran.Conn == nil {
			ranLog.Errorw("Ran conn is nil")
			return
		}

		if ran.Conn.RemoteAddr() == nil {
			ranLog.Errorw("Ran addr is nil")
			return
		}

		ranLog.Debugw("Send NGAP message To Ran")

		if n, err := ran.Conn.Write(packet); err != nil {
			ranLog.Errorw("Send failed", "error", err)
			return
		} else {
			ranLog.Debugw("Write bytes", "n", n)
		}
	}
}

func SendToRanUe(ue *context.RanUe, packet []byte) {
	var ran *context.AmfRan

	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	if ran = ue.Ran; ran == nil {
		logger.NgapLog.Errorw("Ran is nil")
		return
	}

	if ue.AmfUe == nil {
		ue.Log.Warnw("No UE context behind this radio connection")
	}

	SendToRan(ran, packet)
}

func NasSendToRan(ue *context.AmfUe, accessType models.AccessType, packet []byte) {
	if ue == nil {
		logger.NgapLog.Errorw("AmfUe is nil")
		return
	}

	ranUe := ue.GetRanUe(accessType)
	if ranUe == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	SendToRanUe(ranUe, packet)
}

func SendNGSetupResponse(ran *context.AmfRan) {
	amf := context.AMF_Self()
	ran.Log.Infow("NG Setup accepted", "gnb_id", ran.GnbId, "gnb_name", ran.Name,
		"plmn", context.SupportedPlmnsText(ran.SupportedTAList), "tac", context.SupportedTacsText(ran.SupportedTAList),
		"slices", context.SupportedSlicesText(ran.SupportedTAList), "amf_name", amf.Name, "relative_capacity", amf.RelativeCapacity)

	pkt, err := BuildNGSetupResponse()
	if err != nil {
		ran.Log.Errorw("Build NGSetupResponse failed", "error", err)
		return
	}
	ran.SetRanStats(context.RanConnected)
	SendToRan(ran, pkt)
}

func SendNGSetupFailure(ran *context.AmfRan, cause ngapType.Cause) {
	ran.Log.Warnw("NG Setup failure sent to the gNB", "gnb_id", ran.GnbId, "gnb_name", ran.Name, "cause", causeText(cause))

	if cause.Present == ngapType.CausePresentNothing {
		ran.Log.Errorw("Cause present is nil")
		return
	}

	pkt, err := BuildNGSetupFailure(cause)
	if err != nil {
		ran.Log.Errorw("Build NGSetupFailure failed", "error", err)
		return
	}
	SendToRan(ran, pkt)
}

func SendNGResetAcknowledge(ran *context.AmfRan, partOfNGInterface *ngapType.UEAssociatedLogicalNGConnectionList,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	ran.Log.Infow("NG reset acknowledged to the gNB", "gnb_name", ran.Name)

	if partOfNGInterface != nil && len(partOfNGInterface.List) == 0 {
		ran.Log.Errorw("Length of partOfNGInterface is 0")
		return
	}

	pkt, err := BuildNGResetAcknowledge(partOfNGInterface, criticalityDiagnostics)
	if err != nil {
		ran.Log.Errorw("Build NGResetAcknowledge failed", "error", err)
		return
	}
	SendToRan(ran, pkt)
}

func SendDownlinkNasTransport(ue *context.RanUe, nasPdu []byte,
	mobilityRestrictionList *ngapType.MobilityRestrictionList,
) {
	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	ue.Log.Infow("Downlink NAS transport sent to the gNB")

	if len(nasPdu) == 0 {
		ue.Log.Errorw("Send DownlinkNasTransport Error: nasPdu is nil")
	}

	pkt, err := BuildDownlinkNasTransport(ue, nasPdu, mobilityRestrictionList)
	if err != nil {
		ue.Log.Errorw("Build DownlinkNasTransport failed", "error", err)
		return
	}
	SendToRanUe(ue, pkt)
}

func SendPDUSessionResourceReleaseCommand(ue *context.RanUe, nasPdu []byte,
	pduSessionResourceReleasedList ngapType.PDUSessionResourceToReleaseListRelCmd,
) {
	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	ue.Log.Infow("PDU session resource release command sent")

	pkt, err := BuildPDUSessionResourceReleaseCommand(ue, nasPdu, pduSessionResourceReleasedList)
	if err != nil {
		ue.Log.Errorw("Build PDUSessionResourceReleaseCommand failed", "error", err)
		return
	}
	SendToRanUe(ue, pkt)
}

func SendUEContextReleaseCommand(ue *context.RanUe, action context.RelAction, causePresent int, cause aper.Enumerated) {
	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	ue.Log.Infow("UE context release command sent", "action", fmt.Sprint(action), "cause", fmt.Sprintf("%d/%d", causePresent, cause))

	pkt, err := BuildUEContextReleaseCommand(ue, causePresent, cause)
	if err != nil {
		ue.Log.Errorw("Build UEContextReleaseCommand failed", "error", err)
		return
	}
	ue.ReleaseAction = action
	// One read: checking ue.AmfUe and then calling through it are two separate reads of
	// a field another goroutine clears, so the call can land on the nil the check just
	// ruled out.
	if amfUe := ue.GetAmfUe(); amfUe != nil && ue.Ran != nil {
		amfUe.SetReleaseCause(ue.Ran.AnType, &context.CauseAll{
			NgapCause: models.NewNgApCause(int32(causePresent), int32(cause)),
		})
	}
	SendToRanUe(ue, pkt)
}

func SendErrorIndication(ran *context.AmfRan, amfUeNgapId, ranUeNgapId *int64, cause *ngapType.Cause,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ran == nil {
		logger.NgapLog.Errorw("Ran is nil")
		return
	}

	ran.Log.Infow("Error indication sent to the gNB", "gnb_name", ran.Name)

	pkt, err := BuildErrorIndication(amfUeNgapId, ranUeNgapId, cause, criticalityDiagnostics)
	if err != nil {
		ran.Log.Errorw("Build ErrorIndication failed", "error", err)
		return
	}
	SendToRan(ran, pkt)
}

func SendHandoverCancelAcknowledge(ue *context.RanUe, criticalityDiagnostics *ngapType.CriticalityDiagnostics) {
	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	ue.Log.Infow("Handover cancel acknowledged")

	pkt, err := BuildHandoverCancelAcknowledge(ue, criticalityDiagnostics)
	if err != nil {
		ue.Log.Errorw("Build HandoverCancelAcknowledge failed", "error", err)
		return
	}
	SendToRanUe(ue, pkt)
}

// nasPDU: from nas layer
// pduSessionResourceSetupRequestList: provided by AMF, and transfer data is from SMF
func SendPDUSessionResourceSetupRequest(ue *context.RanUe, nasPdu []byte,
	pduSessionResourceSetupRequestList ngapType.PDUSessionResourceSetupListSUReq,
) {
	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	ue.Log.Infow("PDU session resource setup request sent")

	if len(pduSessionResourceSetupRequestList.List) > context.MaxNumOfPDUSessions {
		ue.Log.Errorw("Pdu List out of range")
		return
	}

	pkt, err := BuildPDUSessionResourceSetupRequest(ue, nasPdu, pduSessionResourceSetupRequestList)
	if err != nil {
		ue.Log.Errorw("Build PDUSessionResourceSetupRequest failed", "error", err)
		return
	}
	SendToRanUe(ue, pkt)
}

// pduSessionResourceModifyConfirmList: provided by AMF, and transfer data is return from SMF
// pduSessionResourceFailedToModifyList: provided by AMF, and transfer data is return from SMF
func SendPDUSessionResourceModifyConfirm(
	ue *context.RanUe,
	pduSessionResourceModifyConfirmList ngapType.PDUSessionResourceModifyListModCfm,
	pduSessionResourceFailedToModifyList ngapType.PDUSessionResourceFailedToModifyListModCfm,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	ue.Log.Infow("PDU session resource modification confirmed")

	if len(pduSessionResourceModifyConfirmList.List) > context.MaxNumOfPDUSessions {
		ue.Log.Errorw("Pdu List out of range")
		return
	}

	if len(pduSessionResourceFailedToModifyList.List) > context.MaxNumOfPDUSessions {
		ue.Log.Errorw("Pdu List out of range")
		return
	}

	pkt, err := BuildPDUSessionResourceModifyConfirm(ue, pduSessionResourceModifyConfirmList,
		pduSessionResourceFailedToModifyList, criticalityDiagnostics)
	if err != nil {
		ue.Log.Errorw("Build PDUSessionResourceModifyConfirm failed", "error", err)
		return
	}
	SendToRanUe(ue, pkt)
}

// pduSessionResourceModifyRequestList: from SMF
func SendPDUSessionResourceModifyRequest(ue *context.RanUe,
	pduSessionResourceModifyRequestList ngapType.PDUSessionResourceModifyListModReq,
) {
	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	ue.Log.Infow("PDU session resource modify request sent")

	if len(pduSessionResourceModifyRequestList.List) > context.MaxNumOfPDUSessions {
		ue.Log.Errorw("Pdu List out of range")
		return
	}

	pkt, err := BuildPDUSessionResourceModifyRequest(ue, pduSessionResourceModifyRequestList)
	if err != nil {
		ue.Log.Errorw("Build PDUSessionResourceModifyRequest failed", "error", err)
		return
	}
	SendToRanUe(ue, pkt)
}

func SendInitialContextSetupRequest(
	amfUe *context.AmfUe,
	anType models.AccessType,
	nasPdu []byte,
	pduSessionResourceSetupRequestList *ngapType.PDUSessionResourceSetupListCxtReq,
	rrcInactiveTransitionReportRequest *ngapType.RRCInactiveTransitionReportRequest,
	coreNetworkAssistanceInfo *ngapType.CoreNetworkAssistanceInformationForInactive,
	emergencyFallbackIndicator *ngapType.EmergencyFallbackIndicator,
) {
	if amfUe == nil {
		logger.NgapLog.Errorw("AmfUe is nil")
		return
	}

	ranUe := amfUe.GetRanUe(anType)
	if ranUe == nil {
		logger.NgapLog.Errorw("Send Initial Context Setup Request: RanUe is nil")
		return
	}

	ranUe.Log.Infow("Initial context setup request sent")

	if pduSessionResourceSetupRequestList != nil {
		if len(pduSessionResourceSetupRequestList.List) > context.MaxNumOfPDUSessions {
			ranUe.Log.Errorw("Pdu List out of range")
			return
		}
	}

	pkt, err := BuildInitialContextSetupRequest(amfUe, anType, nasPdu, pduSessionResourceSetupRequestList,
		rrcInactiveTransitionReportRequest, coreNetworkAssistanceInfo, emergencyFallbackIndicator)
	if err != nil {
		ranUe.Log.Errorw("Build InitialContextSetupRequest failed", "error", err)
		return
	}
	ranUe.SentInitialContextSetupRequest = true
	NasSendToRan(amfUe, anType, pkt)
}

// pduSessionResourceHandoverList: provided by amf and transfer is return from smf
// pduSessionResourceToReleaseList: provided by amf and transfer is return from smf
// criticalityDiagnostics = criticalityDiagonstics IE in receiver node's error indication
// when received node can't comprehend the IE or missing IE
func SendHandoverCommand(
	sourceUe *context.RanUe,
	pduSessionResourceHandoverList ngapType.PDUSessionResourceHandoverList,
	pduSessionResourceToReleaseList ngapType.PDUSessionResourceToReleaseListHOCmd,
	container ngapType.TargetToSourceTransparentContainer,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if sourceUe == nil {
		logger.NgapLog.Errorw("SourceUe is nil")
		return
	}

	sourceUe.Log.Infow("Handover command sent to the source gNB")

	if len(pduSessionResourceHandoverList.List) > context.MaxNumOfPDUSessions {
		sourceUe.Log.Errorw("Pdu List out of range")
		return
	}

	if len(pduSessionResourceToReleaseList.List) > context.MaxNumOfPDUSessions {
		sourceUe.Log.Errorw("Pdu List out of range")
		return
	}

	pkt, err := BuildHandoverCommand(sourceUe, pduSessionResourceHandoverList, pduSessionResourceToReleaseList,
		container, criticalityDiagnostics)
	if err != nil {
		sourceUe.Log.Errorw("Build HandoverCommand failed", "error", err)
		return
	}
	SendToRanUe(sourceUe, pkt)
}

// cause = initiate the Handover Cancel procedure with the appropriate value for the Cause IE.
// criticalityDiagnostics = criticalityDiagonstics IE in receiver node's error indication
// when received node can't comprehend the IE or missing IE
func SendHandoverPreparationFailure(sourceUe *context.RanUe, cause ngapType.Cause,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if sourceUe == nil {
		logger.NgapLog.Errorw("SourceUe is nil")
		return
	}

	sourceUe.Log.Infow("Handover preparation failure sent to the source gNB")

	amfUe := sourceUe.AmfUe
	if amfUe == nil {
		sourceUe.Log.Errorw("AmfUe is nil")
		return
	}
	amfUe.SetOnGoing(sourceUe.Ran.AnType, &context.OnGoingProcedureWithPrio{
		Procedure: context.OnGoingProcedureNothing,
	})
	pkt, err := BuildHandoverPreparationFailure(sourceUe, cause, criticalityDiagnostics)
	if err != nil {
		sourceUe.Log.Errorw("Build HandoverPreparationFailure failed", "error", err)
		return
	}
	SendToRanUe(sourceUe, pkt)
}

/*The PGW-C+SMF (V-SMF in the case of home-routed roaming scenario only) sends
a Nsmf_PDUSession_CreateSMContext Response(N2 SM Information (PDU Session ID, cause code)) to the AMF.*/
// Cause is from SMF
// pduSessionResourceSetupList provided by AMF, and the transfer data is from SMF
// sourceToTargetTransparentContainer is received from S-RAN
// nsci: new security context indicator, if amfUe has updated security context, set nsci to true, otherwise set to false
// N2 handover in same AMF
func SendHandoverRequest(sourceUe *context.RanUe, targetRan *context.AmfRan, cause ngapType.Cause,
	pduSessionResourceSetupListHOReq ngapType.PDUSessionResourceSetupListHOReq,
	sourceToTargetTransparentContainer ngapType.SourceToTargetTransparentContainer, nsci bool,
) {
	if sourceUe == nil {
		logger.NgapLog.Errorw("SourceUe is nil")
		return
	}

	sourceUe.Log.Infow("Handover request sent to the target gNB")

	amfUe := sourceUe.AmfUe
	if amfUe == nil {
		sourceUe.Log.Errorw("AmfUe is nil")
		return
	}
	if targetRan == nil {
		sourceUe.Log.Errorw("TargetRan is nil")
		return
	}

	if sourceUe.TargetUe != nil {
		sourceUe.Log.Errorw("Handover Required Duplicated")
		return
	}

	if len(pduSessionResourceSetupListHOReq.List) > context.MaxNumOfPDUSessions {
		sourceUe.Log.Errorw("Pdu List out of range")
		return
	}

	if len(sourceToTargetTransparentContainer.Value) == 0 {
		sourceUe.Log.Errorw("Source To Target TransparentContainer is nil")
		return
	}

	var targetUe *context.RanUe
	if targetUeTmp, err := targetRan.NewRanUe(context.RanUeNgapIdUnspecified); err != nil {
		sourceUe.Log.Errorw("Create target UE failed", "error", err)
	} else {
		targetUe = targetUeTmp
	}

	sourceUe.Log.Debugf("source: AMF_UE_NGAP_ID[%d], RAN_UE_NGAP_ID[%d]", sourceUe.AmfUeNgapId, sourceUe.RanUeNgapId)
	sourceUe.Log.Debugf("target: AMF_UE_NGAP_ID[%d], RAN_UE_NGAP_ID[Unknown]", targetUe.AmfUeNgapId)
	context.AttachSourceUeTargetUe(sourceUe, targetUe)

	pkt, err := BuildHandoverRequest(targetUe, cause, pduSessionResourceSetupListHOReq,
		sourceToTargetTransparentContainer, nsci)
	if err != nil {
		sourceUe.Log.Errorw("Build HandoverRequest failed", "error", err)
		return
	}
	SendToRanUe(targetUe, pkt)
}

// pduSessionResourceSwitchedList: provided by AMF, and the transfer data is from SMF
// pduSessionResourceReleasedList: provided by AMF, and the transfer data is from SMF
// newSecurityContextIndicator: if AMF has activated a new 5G NAS security context, set it to true,
// otherwise set to false
// coreNetworkAssistanceInformation: provided by AMF, based on collection of UE behaviour statistics
// and/or other available
// information about the expected UE behaviour. TS 23.501 5.4.6, 5.4.6.2
// rrcInactiveTransitionReportRequest: configured by amf
// criticalityDiagnostics: from received node when received not comprehended IE or missing IE
func SendPathSwitchRequestAcknowledge(
	ue *context.RanUe,
	pduSessionResourceSwitchedList ngapType.PDUSessionResourceSwitchedList,
	pduSessionResourceReleasedList ngapType.PDUSessionResourceReleasedListPSAck,
	newSecurityContextIndicator bool,
	coreNetworkAssistanceInformation *ngapType.CoreNetworkAssistanceInformationForInactive,
	rrcInactiveTransitionReportRequest *ngapType.RRCInactiveTransitionReportRequest,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	ue.Log.Infow("Path switch accepted")

	if len(pduSessionResourceSwitchedList.List) > context.MaxNumOfPDUSessions {
		ue.Log.Errorw("Pdu List out of range")
		return
	}

	if len(pduSessionResourceReleasedList.List) > context.MaxNumOfPDUSessions {
		ue.Log.Errorw("Pdu List out of range")
		return
	}

	pkt, err := BuildPathSwitchRequestAcknowledge(ue, pduSessionResourceSwitchedList, pduSessionResourceReleasedList,
		newSecurityContextIndicator, coreNetworkAssistanceInformation, rrcInactiveTransitionReportRequest,
		criticalityDiagnostics)
	if err != nil {
		ue.Log.Errorw("Build PathSwitchRequestAcknowledge failed", "error", err)
		return
	}
	SendToRanUe(ue, pkt)
}

// pduSessionResourceReleasedList: provided by AMF, and the transfer data is from SMF
// criticalityDiagnostics: from received node when received not comprehended IE or missing IE
func SendPathSwitchRequestFailure(
	ran *context.AmfRan,
	amfUeNgapId,
	ranUeNgapId int64,
	pduSessionResourceReleasedList *ngapType.PDUSessionResourceReleasedListPSFail,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	ran.Log.Infow("Path switch refused", "gnb_name", ran.Name)

	if pduSessionResourceReleasedList != nil && len(pduSessionResourceReleasedList.List) > context.MaxNumOfPDUSessions {
		ran.Log.Errorw("Pdu List out of range")
		return
	}

	pkt, err := BuildPathSwitchRequestFailure(amfUeNgapId, ranUeNgapId, pduSessionResourceReleasedList,
		criticalityDiagnostics)
	if err != nil {
		ran.Log.Errorw("Build PathSwitchRequestFailure failed", "error", err)
		return
	}
	SendToRan(ran, pkt)
}

// RanStatusTransferTransparentContainer from Uplink Ran Configuration Transfer
func SendDownlinkRanStatusTransfer(ue *context.RanUe, container ngapType.RANStatusTransferTransparentContainer) {
	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	ue.Log.Infow("Downlink RAN status transfer sent")

	if len(container.DRBsSubjectToStatusTransferList.List) > context.MaxNumOfDRBs {
		ue.Log.Errorw("Pdu List out of range")
		return
	}

	pkt, err := BuildDownlinkRanStatusTransfer(ue, container)
	if err != nil {
		ue.Log.Errorw("Build DownlinkRanStatusTransfer failed", "error", err)
		return
	}
	SendToRanUe(ue, pkt)
}

// anType indicate amfUe send this msg for which accessType
// Paging Priority: is included only if the AMF receives an Namf_Communication_N1N2MessageTransfer message
// with an ARP value associated with
// priority services (e.g., MPS, MCS), as configured by the operator. (TS 23.502 4.2.3.3, TS 23.501 5.22.3)
// pagingOriginNon3GPP: TS 23.502 4.2.3.3 step 4b: If the UE is simultaneously registered over 3GPP and non-3GPP
// accesses in the same PLMN,
// the UE is in CM-IDLE state in both 3GPP access and non-3GPP access, and the PDU Session ID in step 3a
// is associated with non-3GPP access, the AMF sends a Paging message with associated access "non-3GPP" to
// NG-RAN node(s) via 3GPP access.
// more paging policy with 3gpp/non-3gpp access is described in TS 23.501 5.6.8
func SendPaging(ue *context.AmfUe, ngapBuf []byte) {
	// var pagingPriority *ngapType.PagingPriority
	if ue == nil {
		logger.NgapLog.Errorw("AmfUe is nil")
		return
	}

	// if ppi != nil {
	// pagingPriority = new(ngapType.PagingPriority)
	// pagingPriority.Value = aper.Enumerated(*ppi)
	// }
	// pkt, err := BuildPaging(ue, pagingPriority, pagingOriginNon3GPP)
	// if err != nil {
	// 	ngaplog.Errorw("Build Paging failed", "error", err)
	// }
	taiList := ue.GetRegistrationArea(models.ACCESSTYPE__3_GPP_ACCESS)
	context.AMF_Self().AmfRanPool.Range(func(key, value interface{}) bool {
		ran := value.(*context.AmfRan)
		for _, item := range ran.SupportedTAListSnapshot() {
			if context.InTaiList(item.Tai, taiList) {
				ue.GmmLog.Infow("Paging sent", ue.LogFacts("gnb_name", ran.Name, "paged_tai",
					context.PlmnText(item.Tai.PlmnId)+"/"+item.Tai.Tac)...)
				SendToRan(ran, ngapBuf)
				break
			}
		}
		return true
	})

	if context.AMF_Self().T3513Cfg.Enable {
		cfg := context.AMF_Self().T3513Cfg
		ue.T3513 = context.NewTimer(cfg.ExpireTime, cfg.MaxRetryTimes, func(expireTimes int32) {
			ue.GmmLog.Warnw("No answer to the paging, sent again", ue.LogFacts("timer", "T3513", "retry", expireTimes)...)
			context.AMF_Self().AmfRanPool.Range(func(key, value interface{}) bool {
				ran := value.(*context.AmfRan)
				for _, item := range ran.SupportedTAListSnapshot() {
					if context.InTaiList(item.Tai, taiList) {
						SendToRan(ran, ngapBuf)
						break
					}
				}
				return true
			})
		}, func() {
			ue.GmmLog.Warnw("Paging unanswered after every try: procedure aborted", ue.LogFacts("timer", "T3513", "tries", cfg.MaxRetryTimes)...)
			ue.T3513 = nil // clear the timer
			if ue.GetOnGoing(models.ACCESSTYPE__3_GPP_ACCESS).Procedure != context.OnGoingProcedureN2Handover {
				callback.SendN1N2TransferFailureNotification(ue, models.N1N2MESSAGETRANSFERCAUSE_UE_NOT_RESPONDING)
			}
		})
	}
}

// TS 23.502 4.2.2.2.3
// anType: indicate amfUe send this msg for which accessType
// amfUeNgapID: initial AMF get it from target AMF
// ngapMessage: initial UE Message to reroute
// allowedNSSAI: provided by AMF, and AMF get it from NSSF (4.2.2.2.3 step 4b)
func SendRerouteNasRequest(ue *context.AmfUe, anType models.AccessType, amfUeNgapID *int64, ngapMessage []byte,
	allowedNSSAI *ngapType.AllowedNSSAI,
) {
	if ue == nil {
		logger.NgapLog.Errorw("AmfUe is nil")
		return
	}

	ranUe := ue.GetRanUe(anType)
	if ranUe == nil {
		logger.NgapLog.Errorw("Send Reroute Nas Request: RanUe is nil")
		return
	}

	ranUe.Log.Infow("NAS reroute request sent")

	if len(ngapMessage) == 0 {
		ranUe.Log.Errorw("Ngap Message is nil")
		return
	}

	pkt, err := BuildRerouteNasRequest(ue, anType, amfUeNgapID, ngapMessage, allowedNSSAI)
	if err != nil {
		ranUe.Log.Errorw("Build RerouteNasRequest failed", "error", err)
		return
	}
	NasSendToRan(ue, anType, pkt)
}

// criticality ->from received node when received node can't comprehend the IE or missing IE
func SendRanConfigurationUpdateAcknowledge(
	ran *context.AmfRan, criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ran == nil {
		logger.NgapLog.Errorw("Ran is nil")
		return
	}

	ran.Log.Infow("RAN configuration update accepted", "gnb_name", ran.Name)

	pkt, err := BuildRanConfigurationUpdateAcknowledge(criticalityDiagnostics)
	if err != nil {
		ran.Log.Errorw("Build RanConfigurationUpdateAcknowledge failed", "error", err)
		return
	}
	SendToRan(ran, pkt)
}

// criticality ->from received node when received node can't comprehend the IE or missing IE
// If the AMF cannot accept the update,
// it shall respond with a RAN CONFIGURATION UPDATE FAILURE message and appropriate cause value.
func SendRanConfigurationUpdateFailure(ran *context.AmfRan, cause ngapType.Cause,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ran == nil {
		logger.NgapLog.Errorw("Ran is nil")
		return
	}

	ran.Log.Infow("RAN configuration update failure sent to the gNB", "gnb_name", ran.Name)

	pkt, err := BuildRanConfigurationUpdateFailure(cause, criticalityDiagnostics)
	if err != nil {
		ran.Log.Errorw("Build RanConfigurationUpdateFailure failed", "error", err)
		return
	}
	SendToRan(ran, pkt)
}

// An AMF shall be able to instruct other peer CP NFs, subscribed to receive such a notification,
// that it will be unavailable on this AMF and its corresponding target AMF(s).
// If CP NF does not subscribe to receive AMF unavailable notification, the CP NF may attempt
// forwarding the transaction towards the old AMF and detect that the AMF is unavailable. When
// it detects unavailable, it marks the AMF and its associated GUAMI(s) as unavailable.
// Defined in 23.501 5.21.2.2.2
func SendAMFStatusIndication(ran *context.AmfRan, unavailableGUAMIList ngapType.UnavailableGUAMIList) {
	if ran == nil {
		logger.NgapLog.Errorw("Ran is nil")
		return
	}

	ran.Log.Infow("AMF status indication sent", "gnb_name", ran.Name)

	if len(unavailableGUAMIList.List) > context.MaxNumOfServedGuamiList {
		ran.Log.Errorw("GUAMI List out of range")
		return
	}

	pkt, err := BuildAMFStatusIndication(unavailableGUAMIList)
	if err != nil {
		ran.Log.Errorw("Build AMFStatusIndication failed", "error", err)
		return
	}
	SendToRan(ran, pkt)
}

// SONConfigurationTransfer = sONConfigurationTransfer from uplink Ran Configuration Transfer
func SendDownlinkRanConfigurationTransfer(ran *context.AmfRan, transfer *ngapType.SONConfigurationTransfer) {
	if ran == nil {
		logger.NgapLog.Errorw("Ran is nil")
		return
	}

	ran.Log.Infow("Downlink RAN configuration transfer sent", "gnb_name", ran.Name)

	pkt, err := BuildDownlinkRanConfigurationTransfer(transfer)
	if err != nil {
		ran.Log.Errorw("Build DownlinkRanConfigurationTransfer failed", "error", err)
		return
	}
	SendToRan(ran, pkt)
}

// AOI List is from SMF
// The SMF may subscribe to the UE mobility event notification from the AMF
// (e.g. location reporting, UE moving into or out of Area Of Interest) TS 23.502 4.3.2.2.1 Step.17
// The Location Reporting Control message shall identify the UE for which reports are requested and may include
// Reporting Type, Location Reporting Level, Area Of Interest and Request Reference ID
// TS 23.502 4.10 LocationReportingProcedure
// The AMF may request the NG-RAN location reporting with event reporting type (e.g. UE location or UE presence
// in Area of Interest), reporting mode and its related parameters (e.g. number of reporting) TS 23.501 5.4.7
// Location Reference ID To Be Cancelled IE shall be present if the Event Type IE is set to "Stop UE presence
// in the area of interest". otherwise set it to 0
func SendLocationReportingControl(
	ue *context.RanUe,
	AOIList *ngapType.AreaOfInterestList,
	LocationReportingReferenceIDToBeCancelled int64,
	eventType ngapType.EventType,
) {
	if ue == nil {
		logger.NgapLog.Errorw("RanUe is nil")
		return
	}

	ue.Log.Infow("Location reporting control sent")

	if AOIList != nil && len(AOIList.List) > context.MaxNumOfAOI {
		ue.Log.Errorw("AOI List out of range")
		return
	}

	if eventType.Value == ngapType.EventTypePresentStopUePresenceInAreaOfInterest {
		if LocationReportingReferenceIDToBeCancelled < 1 || LocationReportingReferenceIDToBeCancelled > 64 {
			ue.Log.Errorw("LocationReportingReferenceIDToBeCancelled out of range (should be 1 ~ 64)")
			return
		}
	}

	pkt, err := BuildLocationReportingControl(ue, AOIList, LocationReportingReferenceIDToBeCancelled, eventType)
	if err != nil {
		ue.Log.Errorw("Build LocationReportingControl failed", "error", err)
		return
	}
	SendToRanUe(ue, pkt)
}

// causeText names an NGAP cause (TS 38.413 9.3.1.2) for a log line: "misc/unknown-PLMN-or-SNPN", "protocol/3", ...
func causeText(cause ngapType.Cause) string {
	switch cause.Present {
	case ngapType.CausePresentRadioNetwork:
		if cause.RadioNetwork != nil {
			return fmt.Sprintf("radio-network/%d", cause.RadioNetwork.Value)
		}
	case ngapType.CausePresentTransport:
		if cause.Transport != nil {
			return fmt.Sprintf("transport/%d", cause.Transport.Value)
		}
	case ngapType.CausePresentNas:
		if cause.Nas != nil {
			return fmt.Sprintf("nas/%d", cause.Nas.Value)
		}
	case ngapType.CausePresentProtocol:
		if cause.Protocol != nil {
			return fmt.Sprintf("protocol/%d", cause.Protocol.Value)
		}
	case ngapType.CausePresentMisc:
		if cause.Misc != nil {
			names := []string{"control-processing-overload", "not-enough-user-plane-processing-resources",
				"hardware-failure", "om-intervention", "unknown-PLMN-or-SNPN", "unspecified"}
			if v := int(cause.Misc.Value); v >= 0 && v < len(names) {
				return "misc/" + names[v]
			}
			return fmt.Sprintf("misc/%d", cause.Misc.Value)
		}
	}
	return "none"
}

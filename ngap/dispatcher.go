// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0
//

package ngap

import (
	ctxt "context"
	"encoding/binary"
	"fmt"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"net"
	"os"

	"github.com/TOSSI-Foundation/Tossi-libs/ngap"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/ishidawataru/sctp"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/metrics"
	"github.com/TOSSI-Foundation/tossi-amf/msgtypes/ngapmsgtypes"
	"github.com/TOSSI-Foundation/tossi-amf/protos/tossiAmfServer"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

var tracer = otel.Tracer("amf/ngap")

func DispatchLb(ctx ctxt.Context, sctplbMsg *tossiAmfServer.SctplbMessage, Amf2RanMsgChan chan *tossiAmfServer.AmfMessage) {
	if sctplbMsg == nil {
		logger.NgapLog.Errorw("DispatchLb received nil SCTP LB message")
		return
	}

	logger.NgapLog.Infow("DispatchLb GnbId GnbIp", "gnb_id", tossilog.Text(sctplbMsg.GnbId), "gnb_ip", tossilog.Text(sctplbMsg.GnbIpAddr), "amf2_ran_msg_chan", fmt.Sprintf("%T", Amf2RanMsgChan))
	var ran *context.AmfRan
	amfSelf := context.AMF_Self()

	if sctplbMsg.GnbId != "" {
		var ok bool
		ran, ok = amfSelf.AmfRanFindByGnbId(sctplbMsg.GnbId)
		if !ok {
			logger.NgapLog.Infow("Create a new NG connection", "gnb_id", sctplbMsg.GnbId)
			ran = amfSelf.NewAmfRanId(sctplbMsg.GnbId)
			ran.Amf2RanMsgChan = Amf2RanMsgChan
			logger.NgapLog.Infow("New RAN context created for a gNB behind the SCTP load balancer", "gnb_id", sctplbMsg.GnbId)
		}
	} else if sctplbMsg.GnbIpAddr != "" {
		logger.NgapLog.Infow("GnbIpAddress received but no GnbId")
		ran = context.NewAmfRanDefault()
		ran.SupportedTAList = context.NewSupportedTAIList()
		ran.Amf2RanMsgChan = Amf2RanMsgChan
		ran.Log = logger.NgapLog.With(logger.FieldRanAddr, sctplbMsg.GnbIpAddr)
		ran.GnbIp = sctplbMsg.GnbIpAddr
		logger.NgapLog.Infow("DispatchLb, Create new Amf RAN with GnbIpAddress", "gnb_ip_addr", tossilog.Text(sctplbMsg.GnbIpAddr))
	}

	if ran == nil {
		logger.NgapLog.Errorw("DispatchLb could not resolve or create RAN context")
		return
	}

	if len(sctplbMsg.Msg) == 0 {
		logger.NgapLog.Infow("Empty message from the SCTP load balancer", "gnb_id", sctplbMsg.GnbId)
		ran.Log.Infow("RAN close the connection")
		ran.Remove()
		return
	}

	pdu, err := ngap.Decoder(sctplbMsg.Msg)
	if err != nil {
		ran.Log.Errorw("NGAP decode failed", "error", err)
		logger.NgapLog.Infow("DispatchLb, decode Messgae error", "gnb_id", tossilog.Text(sctplbMsg.GnbId))
		return
	}

	metrics.SetNgapLastMessage()

	ranUe, ngapId := FetchRanUeContext(ran, pdu)
	if ngapId != nil {
		//ranUe.Log.Debugln("RanUe RanNgapId AmfNgapId: ", ranUe.RanUeNgapId, ranUe.AmfUeNgapId)
		/* checking whether same AMF instance can handle this message */
		/* redirect it to correct owner if required */
		if amfSelf.EnableDbStore {
			id, err := amfSelf.Drsm.FindOwnerInt32ID(int32(ngapId.Value))
			if id == nil || err != nil {
				ran.Log.Warnw("DispatchLb, Couldn't find owner", "amf_ue_ngap_id", tossilog.Text(ngapId.Value))
			} else if id.PodName != os.Getenv("HOSTNAME") {
				rsp := &tossiAmfServer.AmfMessage{}
				rsp.VerboseMsg = "Redirect Msg From AMF Pod !"
				rsp.Msgtype = tossiAmfServer.MsgType_REDIRECT_MSG
				rsp.AmfId = os.Getenv("HOSTNAME")
				/* TODO set only pod name, for this release setting pod ip to simplify logic in sctplb */
				logger.NgapLog.Infow("DispatchLb is not for this amf instance, redirect to amf instance", "amf_ngap_id", tossilog.Text(ngapId.Value), "pod_name", tossilog.Text(id.PodName), "pod_ip", tossilog.Text(id.PodIp))
				rsp.RedirectId = id.PodIp
				rsp.GnbId = ran.GnbId
				rsp.Msg = make([]byte, len(sctplbMsg.Msg))
				copy(rsp.Msg, sctplbMsg.Msg)
				ran.Amf2RanMsgChan = Amf2RanMsgChan
				ran.Amf2RanMsgChan <- rsp
				if amfUe := ranUe.GetAmfUe(); amfUe != nil {
					amfUe.Remove()
				}
				if ranUe != nil {
					if err := ranUe.Remove(); err != nil {
						ran.Log.Errorw("Could not remove ranUe", "ran_ue", err)
					}
				}
				return
			} else {
				ran.Log.Debugf("DispatchLb, amfNgapId: %v for this amf instance", ngapId.Value)
			}
		}
	}

	/* uecontext is found, submit the message to transaction queue*/
	if amfUe := ranUe.GetAmfUe(); amfUe != nil {
		amfUe.SetEventChannel(ctx, NgapMsgHandler)
		// amfUe.TxLog.Debugw("Uecontext found. queuing ngap message to uechannel")
		amfUe.EventChannel.UpdateNgapHandler(NgapMsgHandler)
		ngapMsg := context.NgapMsg{
			Ran:       ran,
			NgapMsg:   pdu,
			SctplbMsg: sctplbMsg,
		}

		amfUe.EventChannel.SubmitMessage(ngapMsg)
	} else {
		go DispatchNgapMsg(ctx, ran, pdu, sctplbMsg)
	}
}

func Dispatch(conn net.Conn, msg []byte) {
	if conn == nil {
		logger.NgapLog.Errorw("Dispatch received nil connection")
		return
	}

	var ran *context.AmfRan
	amfSelf := context.AMF_Self()

	ctx := ctxt.Background()

	ran, ok := amfSelf.AmfRanFindByConn(conn)
	if !ok {
		if len(msg) == 0 {
			// No existing RAN context for this connection: either the connection
			// closed before any NGAP message arrived, or an SCTP notification
			// already triggered ran.Remove(). Skip creating a transient context.
			logger.NgapLog.Debugw("RAN context not found for closing connection[addr], nothing to remove", "conn", tossilog.Lazy(conn.RemoteAddr()))
			return
		}
		logger.NgapLog.Infow("New gNB connection, waiting for its NG Setup", "ran_addr", fmt.Sprint(conn.RemoteAddr()))
		ran = amfSelf.NewAmfRan(conn)
	}

	if len(msg) == 0 {
		ran.Log.Infow("RAN close the connection")
		ran.Remove()
		return
	}

	pdu, err := ngap.Decoder(msg)
	if err != nil {
		ran.Log.Errorw("NGAP decode failed", "error", err)
		return
	}

	metrics.SetNgapLastMessage()

	ranUe, _ := FetchRanUeContext(ran, pdu)

	/* uecontext is found, submit the message to transaction queue*/
	// One read of the association, used throughout. This runs on the connection's only
	// reader goroutine, which has no recover(), so a re-read that lands after a release
	// clears the pointer ends the process for every UE on every gNB, not just this one.
	if amfUe := ranUe.GetAmfUe(); amfUe != nil {
		amfUe.SetEventChannel(ctx, NgapMsgHandler)
		amfUe.TxLog.Debugw("Uecontext found. queuing ngap message to uechannel")
		amfUe.EventChannel.UpdateNgapHandler(NgapMsgHandler)
		ngapMsg := context.NgapMsg{
			Ran:       ran,
			NgapMsg:   pdu,
			SctplbMsg: nil,
		}
		if ranUe.Ran.GnbId == ran.GnbId {
			amfUe.TxLog.Infow("Gnbid match")
			ranUe.Ran.Conn = conn
		} else {
			amfUe.TxLog.Infow("Gnbid differ")
			amfUe.TxLog.Infow("In case of Xn handover source RAN gNB id, target RAN gNB id", "gnb_id", ranUe.Ran.GnbId, "gnb_id_2", ran.GnbId)
		}
		amfUe.EventChannel.SubmitMessage(ngapMsg)
	} else {
		go DispatchNgapMsg(ctx, ran, pdu, nil)
	}
}

func NgapMsgHandler(ue *context.AmfUe, msg context.NgapMsg) {
	DispatchNgapMsg(ctxt.Background(), msg.Ran, msg.NgapMsg, msg.SctplbMsg)
}

func DispatchNgapMsg(ctx ctxt.Context, ran *context.AmfRan, pdu *ngapType.NGAPPDU, sctplbMsg *tossiAmfServer.SctplbMessage) {
	if ran == nil {
		logger.NgapLog.Errorw("DispatchNgapMsg called with nil RAN")
		return
	}

	if pdu == nil {
		ran.Log.Errorw("DispatchNgapMsg received nil NGAP PDU")
		return
	}

	var code int64
	switch pdu.Present {
	case ngapType.NGAPPDUPresentInitiatingMessage:
		if pdu.InitiatingMessage != nil {
			code = pdu.InitiatingMessage.ProcedureCode.Value
		}
	case ngapType.NGAPPDUPresentSuccessfulOutcome:
		if pdu.SuccessfulOutcome != nil {
			code = pdu.SuccessfulOutcome.ProcedureCode.Value
		}
	case ngapType.NGAPPDUPresentUnsuccessfulOutcome:
		if pdu.UnsuccessfulOutcome != nil {
			code = pdu.UnsuccessfulOutcome.ProcedureCode.Value
		}
	}
	procName := ngapType.ProcedureName(code)

	peer := "unknown"
	if ran.Conn != nil {
		if addr := ran.Conn.RemoteAddr(); addr != nil {
			peer = addr.String()
		}
	}

	if procName == "" {
		procName = fmt.Sprintf("UnknownProcedureCode_%d", code)
		logger.AppLog.Warnw("Encountered unknown NGAP procedure code", "code", code, "ran", peer)
	}

	spanName := fmt.Sprintf("AMF NGAP %s", procName)
	ctx, span := tracer.Start(ctx, spanName,
		trace.WithAttributes(
			attribute.String("net.peer", peer),
			attribute.String("ngap.pdu_present", fmt.Sprintf("%d", pdu.Present)),
			attribute.String("ngap.procedureCode", procName),
		),
		trace.WithSpanKind(trace.SpanKindServer),
	)
	defer span.End()

	switch pdu.Present {
	case ngapType.NGAPPDUPresentInitiatingMessage:
		initiatingMessage := pdu.InitiatingMessage
		if initiatingMessage == nil {
			ran.Log.Errorw("Initiating Message is nil")
			return
		}

		metrics.IncrementNgapMsgStats(context.AMF_Self().NfId,
			ngapmsgtypes.NgapMsg[initiatingMessage.ProcedureCode.Value],
			"in",
			"",
			"")
		switch initiatingMessage.ProcedureCode.Value {
		case ngapType.ProcedureCodeNGSetup:
			HandleNGSetupRequest(ran, pdu)
		case ngapType.ProcedureCodeInitialUEMessage:
			HandleInitialUEMessage(ctx, ran, pdu, sctplbMsg)
		case ngapType.ProcedureCodeUplinkNASTransport:
			HandleUplinkNasTransport(ctx, ran, pdu)
		case ngapType.ProcedureCodeNGReset:
			HandleNGReset(ran, pdu)
		case ngapType.ProcedureCodeHandoverCancel:
			HandleHandoverCancel(ctx, ran, pdu)
		case ngapType.ProcedureCodeUEContextReleaseRequest:
			HandleUEContextReleaseRequest(ctx, ran, pdu)
		case ngapType.ProcedureCodeNASNonDeliveryIndication:
			HandleNasNonDeliveryIndication(ctx, ran, pdu)
		case ngapType.ProcedureCodeLocationReportingFailureIndication:
			HandleLocationReportingFailureIndication(ran, pdu)
		case ngapType.ProcedureCodeErrorIndication:
			HandleErrorIndication(ran, pdu)
		case ngapType.ProcedureCodeUERadioCapabilityInfoIndication:
			HandleUERadioCapabilityInfoIndication(ran, pdu)
		case ngapType.ProcedureCodeHandoverNotification:
			HandleHandoverNotify(ctx, ran, pdu)
		case ngapType.ProcedureCodeHandoverPreparation:
			HandleHandoverRequired(ctx, ran, pdu)
		case ngapType.ProcedureCodeRANConfigurationUpdate:
			HandleRanConfigurationUpdate(ran, pdu)
		case ngapType.ProcedureCodeRRCInactiveTransitionReport:
			HandleRRCInactiveTransitionReport(ran, pdu)
		case ngapType.ProcedureCodePDUSessionResourceNotify:
			HandlePDUSessionResourceNotify(ctx, ran, pdu)
		case ngapType.ProcedureCodePathSwitchRequest:
			HandlePathSwitchRequest(ctx, ran, pdu)
		case ngapType.ProcedureCodeLocationReport:
			HandleLocationReport(ran, pdu)
		case ngapType.ProcedureCodeUplinkUEAssociatedNRPPaTransport:
			HandleUplinkUEAssociatedNRPPATransport(ran, pdu)
		case ngapType.ProcedureCodeUplinkRANConfigurationTransfer:
			HandleUplinkRanConfigurationTransfer(ran, pdu)
		case ngapType.ProcedureCodePDUSessionResourceModifyIndication:
			HandlePDUSessionResourceModifyIndication(ctx, ran, pdu)
		case ngapType.ProcedureCodeCellTrafficTrace:
			HandleCellTrafficTrace(ran, pdu)
		case ngapType.ProcedureCodeUplinkRANStatusTransfer:
			HandleUplinkRanStatusTransfer(ran, pdu)
		case ngapType.ProcedureCodeUplinkNonUEAssociatedNRPPaTransport:
			HandleUplinkNonUEAssociatedNRPPATransport(ran, pdu)
		default:
			ran.Log.Warnw("Not implemented(choice)", "present", pdu.Present, "procedure_code", initiatingMessage.ProcedureCode.Value)
		}
	case ngapType.NGAPPDUPresentSuccessfulOutcome:
		successfulOutcome := pdu.SuccessfulOutcome
		if successfulOutcome == nil {
			ran.Log.Errorw("Successful Outcome is nil")
			return
		}
		metrics.IncrementNgapMsgStats(context.AMF_Self().NfId,
			ngapmsgtypes.NgapMsg[successfulOutcome.ProcedureCode.Value],
			"in",
			"",
			"")
		switch successfulOutcome.ProcedureCode.Value {
		case ngapType.ProcedureCodeNGReset:
			HandleNGResetAcknowledge(ran, pdu)
		case ngapType.ProcedureCodeUEContextRelease:
			HandleUEContextReleaseComplete(ctx, ran, pdu)
		case ngapType.ProcedureCodePDUSessionResourceRelease:
			HandlePDUSessionResourceReleaseResponse(ctx, ran, pdu)
		case ngapType.ProcedureCodeUERadioCapabilityCheck:
			HandleUERadioCapabilityCheckResponse(ran, pdu)
		case ngapType.ProcedureCodeAMFConfigurationUpdate:
			HandleAMFconfigurationUpdateAcknowledge(ran, pdu)
		case ngapType.ProcedureCodeInitialContextSetup:
			HandleInitialContextSetupResponse(ctx, ran, pdu)
		case ngapType.ProcedureCodeUEContextModification:
			HandleUEContextModificationResponse(ran, pdu)
		case ngapType.ProcedureCodePDUSessionResourceSetup:
			HandlePDUSessionResourceSetupResponse(ctx, ran, pdu)
		case ngapType.ProcedureCodePDUSessionResourceModify:
			HandlePDUSessionResourceModifyResponse(ctx, ran, pdu)
		case ngapType.ProcedureCodeHandoverResourceAllocation:
			HandleHandoverRequestAcknowledge(ctx, ran, pdu)
		default:
			ran.Log.Warnw("Not implemented(choice)", "present", pdu.Present, "procedure_code", successfulOutcome.ProcedureCode.Value)
		}
	case ngapType.NGAPPDUPresentUnsuccessfulOutcome:
		unsuccessfulOutcome := pdu.UnsuccessfulOutcome
		if unsuccessfulOutcome == nil {
			ran.Log.Errorw("Unsuccessful Outcome is nil")
			return
		}
		metrics.IncrementNgapMsgStats(context.AMF_Self().NfId,
			ngapmsgtypes.NgapMsg[unsuccessfulOutcome.ProcedureCode.Value],
			"in",
			"",
			"")
		switch unsuccessfulOutcome.ProcedureCode.Value {
		case ngapType.ProcedureCodeAMFConfigurationUpdate:
			HandleAMFconfigurationUpdateFailure(ran, pdu)
		case ngapType.ProcedureCodeInitialContextSetup:
			HandleInitialContextSetupFailure(ctx, ran, pdu)
		case ngapType.ProcedureCodeUEContextModification:
			HandleUEContextModificationFailure(ran, pdu)
		case ngapType.ProcedureCodeHandoverResourceAllocation:
			HandleHandoverFailure(ctx, ran, pdu)
		default:
			ran.Log.Warnw("Not implemented(choice)", "present", pdu.Present, "procedure_code", unsuccessfulOutcome.ProcedureCode.Value)
		}
	}
}

func HandleSCTPNotification(conn net.Conn, notificationData []byte) {
	if conn == nil {
		logger.NgapLog.Infow("Handle global SCTP notification")
		handleGlobalSCTPNotification(notificationData)
		return
	}

	amfSelf := context.AMF_Self()
	logger.NgapLog.Infow("Handle SCTP Notification[addr]", "conn", tossilog.Text(conn.RemoteAddr()))

	ran, ok := amfSelf.AmfRanFindByConn(conn)
	if !ok {
		logger.NgapLog.Warnw("RAN context has been removed[addr]", "conn", tossilog.Text(conn.RemoteAddr()))
		return
	}

	// Clean up stale connections in AmfRanPool
	amfSelf.AmfRanPool.Range(func(key, value any) bool {
		amfRan := value.(*context.AmfRan)
		if amfRan.Conn == nil {
			amfRan.Remove()
			ran.Log.Infow("Removed RAN with nil connection from AmfRan pool")
		}
		return true
	})

	// NotificationHeader = Type (2 bytes) + Flags (2 bytes) + Length (4 bytes) = 8 bytes
	if len(notificationData) < 8 {
		ran.Log.Warnw("Notification data too short bytes", "notification_data_count", len(notificationData))
		return
	}

	// Parse notification header using LittleEndian (host byte order)
	notificationType := sctp.SCTPNotificationType(binary.LittleEndian.Uint16(notificationData[0:2]))
	notificationFlags := binary.LittleEndian.Uint16(notificationData[2:4])
	notificationLength := binary.LittleEndian.Uint32(notificationData[4:8])

	ran.Log.Debugf("processing notification - Type: %d, Flags: %d, Length: %d",
		notificationType, notificationFlags, notificationLength)

	// Validate notification length matches actual data
	if uint32(len(notificationData)) < notificationLength {
		ran.Log.Warnw("Notification data length mismatch: got bytes, expected", "notification_data_count", len(notificationData), "notification_length", notificationLength)
		return
	}

	switch notificationType {
	case sctp.SCTP_ASSOC_CHANGE:
		ran.Log.Infow("SCTP_ASSOC_CHANGE notification")
		// SCTP Association Change Notification Structure:
		// notificationData = Type (2 bytes) + Flags (2 bytes) + Length (4 bytes) +
		// State (2 bytes) + Error (2 bytes) + outboundStreams (2 bytes) +
		// InboundStreams (2 bytes) + AssocID (4 bytes) = 20 bytes
		if len(notificationData) < 20 {
			ran.Log.Warnw("SCTP_ASSOC_CHANGE notification data too short: got bytes, need minimum 20", "notification_data_count", len(notificationData))
			return
		}
		state := sctp.SCTPState(binary.LittleEndian.Uint16(notificationData[8:10]))
		errorSctp := binary.LittleEndian.Uint16(notificationData[10:12])
		outboundStreams := binary.LittleEndian.Uint16(notificationData[12:14])
		inboundStreams := binary.LittleEndian.Uint16(notificationData[14:16])
		assocID := binary.LittleEndian.Uint32(notificationData[16:20])

		ran.Log.Debugf("association change - State: %v, Error: %d, Out: %d, In: %d, AssocID: %d",
			state, errorSctp, outboundStreams, inboundStreams, assocID)

		switch state {
		case sctp.SCTP_COMM_LOST:
			ran.Log.Infow("SCTP state is SCTP_COMM_LOST, close the connection")
			ran.Remove()
		case sctp.SCTP_SHUTDOWN_COMP:
			ran.Log.Infow("SCTP state is SCTP_SHUTDOWN_COMP, close the connection")
			ran.Remove()
		case sctp.SCTP_COMM_UP:
			ran.Log.Infow("SCTP association is up")
		case sctp.SCTP_RESTART:
			ran.Log.Infow("SCTP association restarted")
		default:
			ran.Log.Warnw("SCTP state is not handled", "state", state)
		}

	case sctp.SCTP_SHUTDOWN_EVENT:
		ran.Log.Infow("SCTP_SHUTDOWN_EVENT notification, close the connection")
		ran.Remove()

	case sctp.SCTP_PEER_ADDR_CHANGE:
		ran.Log.Infow("SCTP_PEER_ADDR_CHANGE notification")

	case sctp.SCTP_REMOTE_ERROR:
		ran.Log.Warnw("SCTP_REMOTE_ERROR notification - peer reported error")

	case sctp.SCTP_SEND_FAILED:
		ran.Log.Warnw("SCTP_SEND_FAILED notification - message delivery failed")

	default:
		ran.Log.Warnw("Unhandled notification type", "notification_type", notificationType)
	}
}

func handleGlobalSCTPNotification(notificationHeader []byte) {
	// notificationHeader = Type (2 bytes) + Flags (2 bytes) + Length (4 bytes) = 8 bytes
	if len(notificationHeader) < 8 {
		logger.NgapLog.Warnw("Global notification data too short bytes", "notification_header_count", len(notificationHeader))
		return
	}

	notificationType := sctp.SCTPNotificationType(binary.LittleEndian.Uint16(notificationHeader[0:2]))
	logger.NgapLog.Debugw("Handling global SCTP notification of type", "notification_type", notificationType)

	switch notificationType {
	case sctp.SCTP_SHUTDOWN_EVENT:
		logger.NgapLog.Warnw("Global SCTP_SHUTDOWN_EVENT notification - listener shutting down")

	case sctp.SCTP_ASSOC_CHANGE:
		logger.NgapLog.Infow("Global SCTP_ASSOC_CHANGE notification")

	default:
		logger.NgapLog.Debugw("Global notification type", "notification_type", notificationType)
	}
}

func HandleSCTPNotificationLb(gnbId string) {
	logger.NgapLog.Infow("Handle SCTP Notification[GnbId]", "gnb_id", tossilog.Text(gnbId))

	amfSelf := context.AMF_Self()
	ran, ok := amfSelf.AmfRanFindByGnbId(gnbId)
	if !ok {
		logger.NgapLog.Warnw("RAN context has been removed[gnbId]", "gnb_id", tossilog.Text(gnbId))
		return
	}

	// Removing Stale Connections in AmfRanPool
	amfSelf.AmfRanPool.Range(func(key, value interface{}) bool {
		amfRan := value.(*context.AmfRan)

		if amfRan.GnbId == gnbId {
			amfRan.Remove()
			ran.Log.Infow("Removed stale entry in AmfRan pool")
		}
		return true
	})

	ran.Log.Infow("SCTP state is SCTP_SHUTDOWN_COMP, close the connection")
	ran.Remove()
}

// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package gmm

import (
	ctxt "context"
	"errors"
	"fmt"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/consumer"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

// SMS over NAS (TS 23.502 4.13.3, TS 24.501 5.4.5). The AMF carries CP messages between the UE and the SMSF and never
// reads them: it asks the SMSF to take the UE (Activate) when the UE registers with "SMS requested", says in the
// Registration Accept whether that worked, and forwards each uplink SMS container to the SMSF. The downlink comes
// back by N1N2MessageTransfer, which the producer already turns into a DL NAS TRANSPORT.
//
// Nothing here fails a procedure. An SMSF that is absent, slow or refusing costs the UE "SMS allowed" and nothing
// more: the registration is accepted as before, and an uplink SMS that cannot be forwarded is dropped, as the spec
// asks; the phone's own CP timers then report the failure to the user.

// The reasons kept by NoteSmsUnavailable, so each is logged once per UE rather than on every registration.
const (
	smsReasonNoSmsf    = "no SMSF found"
	smsReasonActivate  = "the SMSF did not accept the UE"
	smsReasonNotActive = "SMS over NAS is not active for the UE"
)

// smsRequested reads the "SMS requested" bit of the 5GS update type IE (TS 24.501 9.11.3.9A). The IE is
// non-cleartext and optional: absent means the UE does not ask for SMS over NAS.
func smsRequested(req *nasMessage.RegistrationRequest) bool {
	return req != nil && req.UpdateType5GS != nil && req.GetSMSRequested() == 1
}

// activateSmsOverNas runs on an initial registration (TS 23.502 4.13.3.1 steps 3-5), before the Registration Accept
// is built: the accept's "SMS allowed" bit is ue.SmsAllowed. It never fails the registration.
func activateSmsOverNas(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType,
	req *nasMessage.RegistrationRequest,
) {
	ue.SmsAllowed = false
	if !smsRequested(req) {
		return
	}

	ctx, cancel := ctxt.WithTimeout(ctx, consumer.SmsfActivateTimeout)
	defer cancel()

	if err := selectAndActivateSms(ctx, ue, anType); err != nil {
		return
	}
	smsActive(ue, anType)
}

// refreshSmsOverNas runs on a mobility or periodic registration. Activate is idempotent, so it is repeated at the
// stored SMSF every time: that tells the SMSF the serving AMF, and restores a context the SMSF lost when it
// restarted. A UE that stops asking for SMS is no longer available for it, and the SMSF is told so (TS 24.501
// 5.5.1.3.4 NOTE 8 leaves that to the network).
func refreshSmsOverNas(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType,
	req *nasMessage.RegistrationRequest,
) {
	if !smsRequested(req) {
		if ue.SmsAllowed || ue.SmsfUri != "" {
			ue.GmmLog.Infow("SMS over NAS stopped: the UE no longer asks for it", "supi", context.MaskID(ue.GetSupi()))
			deactivateSmsOverNas(ue)
		}
		return
	}

	// One budget for both tries: this is on the registration path too.
	ctx, cancel := ctxt.WithTimeout(ctx, consumer.SmsfActivateTimeout)
	defer cancel()

	wasAllowed := ue.SmsAllowed
	if ue.SmsfUri != "" {
		err := activateSmsAtSmsf(ctx, ue.SmsfUri, ue, anType)
		if err == nil {
			ue.SmsAllowed = true
			if !wasAllowed {
				smsActive(ue, anType)
			}
			return
		}
		ue.GmmLog.Infow("The stored SMSF did not take the UE: selecting again", "supi", context.MaskID(ue.GetSupi()),
			"error", err)
	}

	if err := selectAndActivateSms(ctx, ue, anType); err != nil {
		return
	}
	smsActive(ue, anType)
}

// selectAndActivateSms finds an SMSF and activates the UE there, storing the SMSF only once it has accepted the UE.
// On failure the UE is not allowed SMS over NAS, and the reason is logged once.
func selectAndActivateSms(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType) error {
	smsfId, smsfUri, err := selectSmsfForRegistration(ctx, context.AMF_Self().NrfUri)
	if err != nil {
		smsUnavailable(ue, smsReasonNoSmsf, err)
		return err
	}
	if err = activateSmsAtSmsf(ctx, smsfUri, ue, anType); err != nil {
		smsUnavailable(ue, smsReasonActivate, err)
		return err
	}
	ue.SmsfId, ue.SmsfUri = smsfId, smsfUri
	return nil
}

func smsActive(ue *context.AmfUe, anType models.AccessType) {
	ue.SmsAllowed = true
	ue.NoteSmsUnavailable("") // a later failure is worth a warning again
	smsf := ue.SmsfId
	if smsf == "" {
		smsf = "configured"
	}
	ue.GmmLog.Infow("SMS over NAS active", "supi", context.MaskID(ue.GetSupi()), "smsf", smsf, "access", anType)
}

func smsUnavailable(ue *context.AmfUe, reason string, err error) {
	ue.SmsAllowed = false
	if ue.NoteSmsUnavailable(reason) {
		ue.GmmLog.Warnw("SMS over NAS unavailable: the UE is told SMS is not allowed", "supi",
			context.MaskID(ue.GetSupi()), "reason", reason, "error", err)
	}
}

// deactivateSmsOverNas is Nsmsf_SMService_Deactivate on deregistration (TS 23.502 4.13.3.2). The UE's SMSF state is
// cleared at once; the DELETE goes from its own goroutine so the deregistration does not wait on the SMSF, and its
// failure changes nothing for the UE.
func deactivateSmsOverNas(ue *context.AmfUe) {
	supi, smsfUri := ue.GetSupi(), ue.SmsfUri
	ue.SmsfId, ue.SmsfUri, ue.SmsAllowed = "", "", false
	if smsfUri == "" || supi == "" {
		return
	}

	go func() {
		if err := deactivateSmsAtSmsf(ctxt.Background(), smsfUri, supi); err != nil {
			logger.GmmLog.Infow("SMSF deactivate failed: ignored", "supi", context.MaskID(supi), "error", err)
		}
	}()
}

// transportSMSMessage forwards an uplink SMS container to the UE's SMSF (TS 24.501 5.4.5.2.3 b). With no SMSF to
// forward to, the procedure is aborted (5.4.5.2.5 b): the message is dropped and the UE gets no DL NAS, since none is
// defined for it. Log lines carry the CP message type and length only, never the payload.
func transportSMSMessage(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType, payload []byte) error {
	supi := context.MaskID(ue.GetSupi())
	cpType := cpMessageTypeText(payload)

	if !ue.SmsAllowed || ue.SmsfUri == "" {
		if ue.NoteSmsUnavailable(smsReasonNotActive) {
			ue.GmmLog.Warnw("Uplink SMS dropped: SMS over NAS is not active for the UE", "supi", supi, "cp", cpType,
				"length", len(payload))
		}
		return nil
	}

	err := sendUplinkSmsToSmsf(ctx, ue.SmsfUri, ue, anType, payload)
	if errors.Is(err, consumer.ErrSmsContextNotFound) {
		// The SMSF has lost the UE's context, most likely by restarting: restore it and send once more.
		activateCtx, cancel := ctxt.WithTimeout(ctx, consumer.SmsfActivateTimeout)
		err = activateSmsAtSmsf(activateCtx, ue.SmsfUri, ue, anType)
		cancel()
		if err == nil {
			err = sendUplinkSmsToSmsf(ctx, ue.SmsfUri, ue, anType, payload)
		}
	}
	if err != nil {
		ue.GmmLog.Warnw("Uplink SMS not taken by the SMSF: dropped", "supi", supi, "cp", cpType, "length",
			len(payload), "error", err)
		return nil
	}

	ue.GmmLog.Infow("Uplink SMS passed to the SMSF", "supi", supi, "cp", cpType, "length", len(payload))
	return nil
}

// cpMessageTypeText names a CP message by its second octet (TS 24.011 8.1.3).
func cpMessageTypeText(cp []byte) string {
	if len(cp) < 2 {
		return "short"
	}
	switch cp[1] {
	case 0x01:
		return "CP-DATA"
	case 0x04:
		return "CP-ACK"
	case 0x10:
		return "CP-ERROR"
	}
	return fmt.Sprintf("unknown(0x%02x)", cp[1])
}

// deliverPendingN1Only sends a stored N1-only message (an MT SMS, say) once the paged UE is reachable again, after
// the accept that answered it. A pending message that carries N2 information is left alone: the procedures that
// set up the user plane deliver those.
func deliverPendingN1Only(ue *context.AmfUe, anType models.AccessType, ranUe *context.RanUe) error {
	n1n2Message := ue.N1N2Message
	if n1n2Message == nil {
		return nil
	}
	requestData := n1n2Message.Request.JsonData
	if requestData == nil || !requestData.HasN1MessageContainer() || requestData.HasN2InfoContainer() ||
		len(n1n2Message.N2Info) != 0 || n1n2Message.Request.GetBinaryDataN2Information() != nil {
		return nil
	}

	n1Msg, _, err := n1n2Message.Payloads()
	if err != nil {
		logger.GmmLog.Errorw("Pending N1N2 message unusable", "error", err)
		ue.N1N2Message = nil
		return err
	}
	removePendingPayloadFiles(n1n2Message)

	sendPendingN1Message(ranUe, anType, requestData, n1Msg)
	ue.N1N2Message = nil
	return nil
}

// sendPendingN1Message sends a pending N1 message in a DL NAS TRANSPORT whose payload container type follows the
// message class; only class SM names a PDU session.
func sendPendingN1Message(ranUe *context.RanUe, anType models.AccessType,
	requestData *models.N1N2MessageTransferReqData, n1Msg []byte,
) {
	switch requestData.N1MessageContainer.N1MessageClass {
	case models.N1MESSAGECLASS_SM:
		sendDLNASTransport(ranUe, anType, nasMessage.PayloadContainerTypeN1SMInfo, n1Msg, requestData.GetPduSessionId(), 0, nil, 0)
	case models.N1MESSAGECLASS_LPP:
		sendDLNASTransport(ranUe, anType, nasMessage.PayloadContainerTypeLPP, n1Msg, 0, 0, nil, 0)
	case models.N1MESSAGECLASS_SMS:
		sendDLNASTransport(ranUe, anType, nasMessage.PayloadContainerTypeSMS, n1Msg, 0, 0, nil, 0)
	case models.N1MESSAGECLASS_UPDP:
		sendDLNASTransport(ranUe, anType, nasMessage.PayloadContainerTypeUEPolicy, n1Msg, 0, 0, nil, 0)
	}
}

// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0
//

package message

import (
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasType"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	ngap_message "github.com/TOSSI-Foundation/tossi-amf/ngap/message"
	"github.com/TOSSI-Foundation/tossi-amf/producer/callback"
)

// backOffTimerUint = 7 means backoffTimer is null
func SendDLNASTransport(ue *context.RanUe, anType models.AccessType, payloadContainerType uint8, nasPdu []byte,
	pduSessionId int32, cause uint8, backOffTimerUint *uint8, backOffTimer uint8,
) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}
	amfUe.GmmLog.Infow("Downlink NAS transport sent", amfUe.LogFacts("access", anType, "payload", context.PayloadTypeText(payloadContainerType))...)
	var causePtr *uint8
	if cause != 0 {
		causePtr = &cause
	}
	nasMsg, err := BuildDLNASTransport(amfUe, anType, payloadContainerType, nasPdu,
		uint8(pduSessionId), causePtr, backOffTimerUint, backOffTimer)
	if err != nil {
		amfUe.GmmLog.Errorw("Send DL NAS transport failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendNotification(ue *context.RanUe, nasMsg []byte) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}
	amfUe.GmmLog.Infow("Notification sent to the UE", amfUe.LogFacts()...)

	if context.AMF_Self().T3565Cfg.Enable {
		cfg := context.AMF_Self().T3565Cfg
		amfUe.T3565 = context.NewTimer(cfg.ExpireTime, cfg.MaxRetryTimes, func(expireTimes int32) {
			amfUe.GmmLog.Warnw("No answer to the notification, sent again", amfUe.LogFacts("timer", "T3565", "retry", expireTimes)...)
			ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
		}, func() {
			amfUe.GmmLog.Warnw("Notification unanswered after every try: procedure aborted", amfUe.LogFacts("timer", "T3565", "tries", cfg.MaxRetryTimes)...)
			if amfUe.GetOnGoing(models.ACCESSTYPE__3_GPP_ACCESS).Procedure != context.OnGoingProcedureN2Handover {
				callback.SendN1N2TransferFailureNotification(amfUe, models.N1N2MESSAGETRANSFERCAUSE_UE_NOT_RESPONDING)
			}
			amfUe.T3565 = nil // clear the timer
		})
	}
}

func SendIdentityRequest(ue *context.RanUe, typeOfIdentity uint8) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}
	amfUe.GmmLog.Infow("Identity request sent", amfUe.LogFacts("identity_type", typeOfIdentity)...)

	nasMsg, err := BuildIdentityRequest(typeOfIdentity)
	if err != nil {
		amfUe.GmmLog.Errorw("Send identity request failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendAuthenticationRequest(ue *context.RanUe) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}

	amfUe.GmmLog.Infow("Authentication request sent", amfUe.LogFacts("ngksi", amfUe.NgKsi.Ksi)...)

	if amfUe.AuthenticationCtx == nil {
		amfUe.GmmLog.Errorw("Authentication Context of UE is nil")
		return
	}

	nasMsg, err := BuildAuthenticationRequest(amfUe)
	if err != nil {
		amfUe.GmmLog.Errorw("Send authentication request failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)

	if context.AMF_Self().T3560Cfg.Enable {
		cfg := context.AMF_Self().T3560Cfg
		amfUe.T3560 = context.NewTimer(cfg.ExpireTime, cfg.MaxRetryTimes, func(expireTimes int32) {
			amfUe.GmmLog.Warnw("No answer to the authentication request, sent again", amfUe.LogFacts("timer", "T3560", "retry", expireTimes)...)
			ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
		}, func() {
			amfUe.GmmLog.Warnw("Authentication request unanswered after tries: authentication and the ongoing procedure aborted (timer T3560)", "max_retry_times", cfg.MaxRetryTimes)
			accessType := models.ACCESSTYPE__3_GPP_ACCESS
			if ue.Ran != nil {
				accessType = ue.Ran.AnType
			}
			// Remove() deletes the whole UE; publish the Del first or a resolved-SUPI subscriber is
			// left stale in Kafka (the Add published on SUPI resolution never gets a matching Del).
			// Serialized with the EventChannel so this can't race an in-flight NAS message for the
			// same UE (e.g. a concurrent AuthenticationResponse publishing an Add). Re-checked inside
			// the closure: an AuthenticationResponse already queued ahead of this one can advance the
			// UE past Authentication before this runs, and this abort is then stale.
			amfUe.RunSerialized(func() {
				if amfUe.State[accessType].Current() != context.Authentication {
					amfUe.GmmLog.Infow("T3560 abort is stale (state is now); skipping removal", "access_type", tossilog.Text(accessType), "state", tossilog.Text(amfUe.State[accessType].Current()))
					return
				}
				amfUe.PublishUeCtxtInfoOnRemoval(accessType)
				amfUe.Remove()
			})
		})
	}
}

func SendServiceAccept(ue *context.RanUe, anType models.AccessType, pDUSessionStatus *[16]bool, reactivationResult *[16]bool,
	errPduSessionId, errCause []uint8,
) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}
	amfUe.GmmLog.Infow("Service request accepted", amfUe.LogFacts("access", anType)...)

	nasMsg, err := BuildServiceAccept(amfUe, anType, pDUSessionStatus, reactivationResult, errPduSessionId, errCause)
	if err != nil {
		amfUe.GmmLog.Errorw("Send service accept failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendConfigurationUpdateCommand(amfUe *context.AmfUe, accessType models.AccessType,
	networkSlicingIndication *nasType.NetworkSlicingIndication,
) {
	amfUe.GmmLog.Infow("Configuration update command sent", amfUe.LogFacts("access", accessType)...)

	nasMsg, err := BuildConfigurationUpdateCommand(amfUe, accessType, networkSlicingIndication)
	if err != nil {
		amfUe.GmmLog.Errorw("Send configuration update command failed", "error", err)
		return
	}
	mobilityRestrictionList := ngap_message.BuildIEMobilityRestrictionList(amfUe)
	ngap_message.SendDownlinkNasTransport(amfUe.GetRanUe(accessType), nasMsg, &mobilityRestrictionList)
}

func SendAuthenticationReject(ue *context.RanUe, eapMsg string) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}
	amfUe.GmmLog.Infow("Authentication reject sent", amfUe.LogFacts()...)

	nasMsg, err := BuildAuthenticationReject(amfUe, eapMsg)
	if err != nil {
		amfUe.GmmLog.Errorw("Send authentication reject failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendAuthenticationResult(ue *context.RanUe, eapSuccess bool, eapMsg string) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	if ue.AmfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}

	ue.AmfUe.GmmLog.Infow("Authentication result sent", ue.AmfUe.LogFacts("eap_success", eapSuccess)...)

	nasMsg, err := BuildAuthenticationResult(ue.AmfUe, eapSuccess, eapMsg)
	if err != nil {
		ue.AmfUe.GmmLog.Errorw("Send authentication result failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendServiceReject(ue *context.RanUe, pDUSessionStatus *[16]bool, cause uint8) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}
	amfUe.GmmLog.Infow("Service request rejected", amfUe.LogFacts("cause", nasMessage.Cause5GMMToString(cause))...)

	nasMsg, err := BuildServiceReject(pDUSessionStatus, cause)
	if err != nil {
		amfUe.GmmLog.Errorw("Send service reject failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

// T3502: This IE may be included to indicate a value for timer T3502 during the initial registration
// eapMessage: if the REGISTRATION REJECT message is used to convey EAP-failure message
func SendRegistrationReject(ue *context.RanUe, cause5GMM uint8, eapMessage string) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}
	amfUe.GmmLog.Infow("Registration rejected", amfUe.LogFacts("cause", nasMessage.Cause5GMMToString(cause5GMM))...)

	nasMsg, err := BuildRegistrationReject(amfUe, cause5GMM, eapMessage)
	if err != nil {
		amfUe.GmmLog.Errorw("Send registration reject failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

// eapSuccess: only used when authType is EAP-AKA', set the value to false if authType is not EAP-AKA'
// eapMessage: only used when authType is EAP-AKA', set the value to "" if authType is not EAP-AKA'
func SendSecurityModeCommand(ue *context.RanUe, anType models.AccessType, eapSuccess bool, eapMessage string) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}
	amfUe.GmmLog.Infow("Security mode command sent", amfUe.LogFacts("access", anType, "ciphering", amfUe.CipheringText(),
		"integrity", amfUe.IntegrityText())...)

	nasMsg, err := BuildSecurityModeCommand(amfUe, anType, eapSuccess, eapMessage)
	if err != nil {
		amfUe.GmmLog.Errorw("Send security mode command failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)

	if context.AMF_Self().T3560Cfg.Enable {
		cfg := context.AMF_Self().T3560Cfg
		amfUe.T3560 = context.NewTimer(cfg.ExpireTime, cfg.MaxRetryTimes, func(expireTimes int32) {
			amfUe.GmmLog.Warnw("No answer to the security mode command, sent again", amfUe.LogFacts("timer", "T3560", "retry", expireTimes)...)
			ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
		}, func() {
			amfUe.GmmLog.Warnw("Security mode command unanswered after every try: procedure aborted", amfUe.LogFacts("timer", "T3560", "tries", cfg.MaxRetryTimes)...)
			// Remove() deletes the whole UE; publish the Del first or a resolved-SUPI subscriber is
			// left stale in Kafka (the Add published on SUPI resolution never gets a matching Del).
			// Serialized with the EventChannel so this can't race an in-flight NAS message for the
			// same UE (e.g. a concurrent SecurityModeComplete publishing a Mod). Re-checked inside the
			// closure: a response already queued ahead of this one can advance the UE past
			// SecurityMode before this runs, and this abort is then stale.
			amfUe.RunSerialized(func() {
				if amfUe.State[anType].Current() != context.SecurityMode {
					amfUe.GmmLog.Infow("T3560 abort is stale (state is now); skipping removal", "access_type", tossilog.Text(anType), "state", tossilog.Text(amfUe.State[anType].Current()))
					return
				}
				amfUe.PublishUeCtxtInfoOnRemoval(anType)
				amfUe.Remove()
			})
		})
	}
}

func SendDeregistrationRequest(ue *context.RanUe, accessType uint8, reRegistrationRequired bool, cause5GMM uint8) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}
	amfUe.GmmLog.Infow("Deregistration request sent to the UE", amfUe.LogFacts("re_registration_required", reRegistrationRequired,
		"cause", nasMessage.Cause5GMMToString(cause5GMM))...)

	// setting accesstype
	amfUe.DeregistrationTargetAccessType = accessType

	nasMsg, err := BuildDeregistrationRequest(ue, accessType, reRegistrationRequired, cause5GMM)
	if err != nil {
		amfUe.GmmLog.Errorw("Send deregistration request failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)

	if context.AMF_Self().T3522Cfg.Enable {
		cfg := context.AMF_Self().T3522Cfg
		amfUe.T3522 = context.NewTimer(cfg.ExpireTime, cfg.MaxRetryTimes, func(expireTimes int32) {
			amfUe.GmmLog.Warnw("No answer to the deregistration request, sent again", amfUe.LogFacts("timer", "T3522", "retry", expireTimes)...)
			ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
		}, func() {
			amfUe.GmmLog.Warnw("Deregistration request unanswered after every try: procedure aborted", amfUe.LogFacts("timer", "T3522", "tries", cfg.MaxRetryTimes)...)
			amfUe.T3522 = nil // clear the timer
			// Remove() deletes the whole UE; publish the Del first or a resolved-SUPI subscriber is
			// left stale in Kafka (the Add published on SUPI resolution never gets a matching Del).
			// Serialized with the EventChannel so this can't race an in-flight NAS message for the
			// same UE (e.g. a concurrent DeregistrationAccept publishing a Del itself). Each branch
			// re-checks inside the closure that the access is still DeregistrationInitiated: a
			// DeregistrationAccept already queued ahead of this one can advance the UE past it before
			// this runs, and this abort is then stale.
			switch accessType {
			case nasMessage.AccessType3GPP:
				amfUe.GmmLog.Warnw("UE deregistered on 3GPP access", amfUe.LogFacts()...)
				amfUe.RunSerialized(func() {
					if amfUe.State[models.ACCESSTYPE__3_GPP_ACCESS].Current() != context.DeregistrationInitiated {
						amfUe.GmmLog.Infow("T3522 abort for accessType[3GPP] is stale (state is now); skipping removal", "state", tossilog.Text(amfUe.State[models.ACCESSTYPE__3_GPP_ACCESS].Current()))
						return
					}
					amfUe.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Deregistered)
					amfUe.PublishUeCtxtInfoOnRemoval(models.ACCESSTYPE__3_GPP_ACCESS)
					context.ReportUeEvent(amfUe, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)
					amfUe.Remove()
				})
			case nasMessage.AccessTypeNon3GPP:
				amfUe.GmmLog.Warnw("UE deregistered on non-3GPP access", amfUe.LogFacts()...)
				amfUe.RunSerialized(func() {
					if amfUe.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Current() != context.DeregistrationInitiated {
						amfUe.GmmLog.Infow("T3522 abort for accessType[Non3GPP] is stale (state is now); skipping removal", "state", tossilog.Text(amfUe.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Current()))
						return
					}
					amfUe.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Set(context.Deregistered)
					amfUe.PublishUeCtxtInfoOnRemoval(models.ACCESSTYPE_NON_3_GPP_ACCESS)
					context.ReportUeEvent(amfUe, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)
					amfUe.Remove()
				})
			default:
				amfUe.GmmLog.Warnw("UE deregistered on 3GPP access", amfUe.LogFacts()...)
				amfUe.GmmLog.Warnw("UE deregistered on non-3GPP access", amfUe.LogFacts()...)
				amfUe.RunSerialized(func() {
					threeGppDeregistering := amfUe.State[models.ACCESSTYPE__3_GPP_ACCESS].Current() == context.DeregistrationInitiated
					non3GppDeregistering := amfUe.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Current() == context.DeregistrationInitiated
					if !threeGppDeregistering && !non3GppDeregistering {
						amfUe.GmmLog.Infow("T3522 abort for both access types is stale; skipping removal")
						return
					}
					amfUe.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Deregistered)
					amfUe.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Set(context.Deregistered)
					amfUe.PublishUeCtxtInfoOnRemoval(models.ACCESSTYPE__3_GPP_ACCESS)
					context.ReportUeEvent(amfUe, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)
					amfUe.Remove()
				})
			}
		})
	}
}

func SendDeregistrationAccept(ue *context.RanUe) {
	if ue == nil {
		logger.GmmLog.Errorw("RanUe is nil")
		return
	}
	amfUe := ue.AmfUe
	if amfUe == nil {
		logger.GmmLog.Errorw("AmfUe is nil")
		return
	}
	amfUe.GmmLog.Infow("Deregistration accepted", amfUe.LogFacts()...)

	nasMsg, err := BuildDeregistrationAccept()
	if err != nil {
		amfUe.GmmLog.Errorw("Send deregistration accept failed", "error", err)
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendRegistrationAccept(
	ue *context.AmfUe,
	anType models.AccessType,
	pDUSessionStatus *[16]bool,
	reactivationResult *[16]bool,
	errPduSessionId, errCause []uint8,
	pduSessionResourceSetupList *ngapType.PDUSessionResourceSetupListCxtReq,
) {
	ue.GmmLog.Infow("Registration accepted", ue.LogFacts("access", anType, "allowed_slices", ue.AllowedSlicesText(anType),
		"registration_area", ue.RegistrationAreaText(anType))...)

	nasMsg, err := BuildRegistrationAccept(ue, anType, pDUSessionStatus, reactivationResult, errPduSessionId, errCause)
	if err != nil {
		ue.GmmLog.Errorw("Send registration accept failed", "error", err)
		return
	}

	ranUe := ue.GetRanUe(anType)
	if ranUe == nil {
		ue.GmmLog.Errorw("Error in sending RegistrationAccept")
		return
	}

	if ranUe.UeContextRequest {
		ngap_message.SendInitialContextSetupRequest(ue, anType, nasMsg, pduSessionResourceSetupList, nil, nil, nil)
	} else {
		ngap_message.SendDownlinkNasTransport(ue.GetRanUe(models.ACCESSTYPE__3_GPP_ACCESS), nasMsg, nil)
	}

	if context.AMF_Self().T3550Cfg.Enable {
		cfg := context.AMF_Self().T3550Cfg
		ue.T3550 = context.NewTimer(cfg.ExpireTime, cfg.MaxRetryTimes, func(expireTimes int32) {
			ranUe := ue.GetRanUe(anType)
			if ranUe == nil {
				ue.GmmLog.Warnw("UE context released: the registration accept is no longer sent again", ue.LogFacts()...)
				ue.T3550 = nil
			} else {
				if ranUe.UeContextRequest && !ranUe.RecvdInitialContextSetupResponse {
					ngap_message.SendInitialContextSetupRequest(ue, anType, nasMsg, pduSessionResourceSetupList, nil, nil, nil)
				} else {
					ue.GmmLog.Warnw("No answer to the registration accept, sent again", ue.LogFacts("timer", "T3550", "retry", expireTimes)...)
					ngap_message.SendDownlinkNasTransport(ranUe, nasMsg, nil)
				}
			}
		}, func() {
			ue.GmmLog.Warnw("Registration accept unanswered after every try: procedure aborted", ue.LogFacts("timer", "T3550", "tries", cfg.MaxRetryTimes)...)
			ue.T3550 = nil // clear the timer
			// TS 24.501 5.5.1.2.8 case c, 5.5.1.3.8 case c
			ue.State[anType].Set(context.Registered)
			ue.ClearRegistrationRequestData(anType)
			context.ReportUeEvent(ue, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)
		})
	}
}

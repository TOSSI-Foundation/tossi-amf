// SPDX-FileCopyrightText: 2022-present Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0
//

package gmm

import (
	ctxt "context"
	"fmt"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"

	"github.com/TOSSI-Foundation/Tossi-libs/nas"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/security"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/util/fsm"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	gmm_message "github.com/TOSSI-Foundation/tossi-amf/gmm/message"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/util"
)

func DeRegistered(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	switch event {
	case fsm.EntryEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		amfUe.ClearRegistrationRequestData(accessType)
		amfUe.GmmLog.Debugw("EntryEvent at GMM State[DeRegistered]")
		context.ReportUeEvent(amfUe, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)
	case GmmMessageEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		procedureCode := args[ArgProcedureCode].(int64)
		gmmMessage := args[ArgNASMessage].(*nas.GmmMessage)
		accessType := args[ArgAccessType].(models.AccessType)
		amfUe.GmmLog.Debugw("GmmMessageEvent at GMM State[DeRegistered]")
		switch gmmMessage.GetMessageType() {
		case nas.MsgTypeRegistrationRequest:
			if err := HandleRegistrationRequest(ctx, amfUe, accessType, procedureCode, gmmMessage.RegistrationRequest); err != nil {
				logger.GmmLog.Errorw("De registered failed", "error", err)
			} else {
				if err := GmmFSM.SendEvent(ctx, state, StartAuthEvent, fsm.ArgsType{
					ArgAmfUe:         amfUe,
					ArgAccessType:    accessType,
					ArgProcedureCode: procedureCode,
				}); err != nil {
					logger.GmmLog.Errorw("De registered failed", "error", err)
				}
			}
		case nas.MsgTypeServiceRequest:
			if err := HandleServiceRequest(ctx, amfUe, accessType, gmmMessage.ServiceRequest); err != nil {
				logger.GmmLog.Errorw("De registered failed", "error", err)
			}
		default:
			amfUe.GmmLog.Errorw("State mismatch: receieve gmm message[message type 0x] at state", "message_type", fmt.Sprintf("%x", gmmMessage.GetMessageType()), "state", state.Current())
		}
	case NwInitiatedDeregistrationEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		if err := NetworkInitiatedDeregistrationProcedure(ctx, amfUe, accessType); err != nil {
			logger.GmmLog.Errorw("De registered failed", "error", err)
		}
	case StartAuthEvent:
		logger.GmmLog.Debugw("De registered", "event", tossilog.Lazy(event))
	case fsm.ExitEvent:
		logger.GmmLog.Debugw("De registered", "event", tossilog.Lazy(event))
	default:
		logger.GmmLog.Errorw("Unknown event", "event", tossilog.Text(event))
	}
}

func Registered(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	switch event {
	case fsm.EntryEvent:
		// clear stored registration request data for this registration
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		amfUe.ClearRegistrationRequestData(accessType)
		amfUe.GmmLog.Debugw("EntryEvent at GMM State[Registered]")
		// store context in DB. Registration procedure is complete.
		amfUe.PublishUeCtxtInfo(accessType)
		context.StoreContextInDB(amfUe)
		context.ReportUeEvent(amfUe, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)
		// A UE first seen without a SUPI could not be reported when it connected.
		context.ReportUeEvent(amfUe, models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT)
	case GmmMessageEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		procedureCode := args[ArgProcedureCode].(int64)
		gmmMessage := args[ArgNASMessage].(*nas.GmmMessage)
		accessType := args[ArgAccessType].(models.AccessType)
		amfUe.GmmLog.Debugw("GmmMessageEvent at GMM State[Registered]")
		switch gmmMessage.GetMessageType() {
		// Mobility Registration update / Periodic Registration update
		case nas.MsgTypeRegistrationRequest:
			if err := HandleRegistrationRequest(ctx, amfUe, accessType, procedureCode, gmmMessage.RegistrationRequest); err != nil {
				logger.GmmLog.Errorw("Registered failed", "error", err)
			} else {
				if err := GmmFSM.SendEvent(ctx, state, StartAuthEvent, fsm.ArgsType{
					ArgAmfUe:         amfUe,
					ArgAccessType:    accessType,
					ArgProcedureCode: procedureCode,
				}); err != nil {
					logger.GmmLog.Errorw("Registered failed", "error", err)
				}
			}
		case nas.MsgTypeULNASTransport:
			if err := HandleULNASTransport(ctx, amfUe, accessType, gmmMessage.ULNASTransport); err != nil {
				logger.GmmLog.Errorw("Registered failed", "error", err)
			}
		case nas.MsgTypeConfigurationUpdateComplete:
			if err := HandleConfigurationUpdateComplete(amfUe, gmmMessage.ConfigurationUpdateComplete); err != nil {
				logger.GmmLog.Errorw("Registered failed", "error", err)
			}
		case nas.MsgTypeServiceRequest:
			if err := HandleServiceRequest(ctx, amfUe, accessType, gmmMessage.ServiceRequest); err != nil {
				logger.GmmLog.Errorw("Registered failed", "error", err)
			}
		case nas.MsgTypeNotificationResponse:
			if err := HandleNotificationResponse(amfUe, gmmMessage.NotificationResponse); err != nil {
				logger.GmmLog.Errorw("Registered failed", "error", err)
			}
		case nas.MsgTypeDeregistrationRequestUEOriginatingDeregistration:
			if err := GmmFSM.SendEvent(ctx, state, InitDeregistrationEvent, fsm.ArgsType{
				ArgAmfUe:      amfUe,
				ArgAccessType: accessType,
				ArgNASMessage: gmmMessage,
			}); err != nil {
				logger.GmmLog.Errorw("Registered failed", "error", err)
			}
		case nas.MsgTypeStatus5GMM:
			if err := HandleStatus5GMM(amfUe, accessType, gmmMessage.Status5GMM); err != nil {
				logger.GmmLog.Errorw("Registered failed", "error", err)
			}
		default:
			amfUe.GmmLog.Errorw("State mismatch: receieve gmm message[message type 0x] at state", "message_type", fmt.Sprintf("%x", gmmMessage.GetMessageType()), "state", state.Current())
		}
	case StartAuthEvent:
		logger.GmmLog.Debugw("Registered", "event", tossilog.Lazy(event))
	case InitDeregistrationEvent:
		logger.GmmLog.Debugw("Registered", "event", tossilog.Lazy(event))
	case NwInitiatedDeregistrationEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		if err := NetworkInitiatedDeregistrationProcedure(ctx, amfUe, accessType); err != nil {
			logger.GmmLog.Errorw("Registered failed", "error", err)
		}
	/*TODO */
	case SliceInfoAddEvent:
	case SliceInfoDeleteEvent:
	case fsm.ExitEvent:
		logger.GmmLog.Debugw("Registered", "event", tossilog.Lazy(event))
	default:
		logger.GmmLog.Errorw("Unknown event", "event", tossilog.Text(event))
	}
}

func Authentication(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	var amfUe *context.AmfUe
	switch event {
	case fsm.EntryEvent:
		amfUe = args[ArgAmfUe].(*context.AmfUe)
		amfUe.GmmLog = amfUe.GmmLog.With(logger.FieldSuci, amfUe.Suci)
		amfUe.TxLog = amfUe.TxLog.With(logger.FieldSuci, amfUe.Suci)
		amfUe.GmmLog.Debugw("EntryEvent at GMM State[Authentication]")
		amfUe.PublishUeCtxtInfo(args[ArgAccessType].(models.AccessType))
		fallthrough
	case AuthRestartEvent:
		amfUe = args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		amfUe.GmmLog.Debugw("AuthRestartEvent at GMM State[Authentication]")

		pass, err := AuthenticationProcedure(ctx, amfUe, accessType)
		if err != nil {
			if err := GmmFSM.SendEvent(ctx, state, AuthErrorEvent, fsm.ArgsType{
				ArgAmfUe:      amfUe,
				ArgAccessType: accessType,
			}); err != nil {
				logger.GmmLog.Errorw("Authentication failed", "error", err)
			}
			// AuthErrorEvent transitions straight to Deregistered, whose entry does not publish -- a
			// re-authentication with an already-resolved SUPI (Add already sent) needs the Del here.
			if amfUe.State[accessType].Current() == context.Deregistered {
				amfUe.PublishUeCtxtInfo(accessType)
			}
		}
		if pass {
			if err := GmmFSM.SendEvent(ctx, state, AuthSuccessEvent, fsm.ArgsType{
				ArgAmfUe:      amfUe,
				ArgAccessType: accessType,
			}); err != nil {
				logger.GmmLog.Errorw("Authentication failed", "error", err)
			}
		}
	case GmmMessageEvent:
		amfUe = args[ArgAmfUe].(*context.AmfUe)
		gmmMessage := args[ArgNASMessage].(*nas.GmmMessage)
		accessType := args[ArgAccessType].(models.AccessType)
		amfUe.GmmLog.Debugw("GmmMessageEvent at GMM State[Authentication]")

		switch gmmMessage.GetMessageType() {
		case nas.MsgTypeIdentityResponse:
			if err := HandleIdentityResponse(amfUe, gmmMessage.IdentityResponse); err != nil {
				logger.GmmLog.Errorw("Authentication failed", "error", err)
			}
			err := GmmFSM.SendEvent(ctx, state, AuthRestartEvent, fsm.ArgsType{ArgAmfUe: amfUe, ArgAccessType: accessType})
			if err != nil {
				logger.GmmLog.Errorw("Authentication failed", "error", err)
			}
		case nas.MsgTypeAuthenticationResponse:
			// HandleAuthenticationResponse already publishes the Add on first SUPI resolution and
			// drives the SecurityMode entry (which publishes its own Mod) on success; a trailing,
			// unconditional publish here would duplicate that Add if the transition failed and
			// state stayed Authentication with the SUPI now set. But on auth failure the FSM moves
			// to Deregistered, whose entry doesn't publish -- so a UE with an already-resolved SUPI
			// (e.g. re-authentication) needs the Del published here; the unresolved-SUPI guard in
			// PublishUeCtxtInfo suppresses a spurious Del for a UE that never got a SUPI.
			if err := HandleAuthenticationResponse(ctx, amfUe, accessType, gmmMessage.AuthenticationResponse); err != nil {
				logger.GmmLog.Errorw("Authentication failed", "error", err)
			}
			if amfUe.State[accessType].Current() == context.Deregistered {
				amfUe.PublishUeCtxtInfo(accessType)
			}
		case nas.MsgTypeAuthenticationFailure:
			if err := HandleAuthenticationFailure(ctx, amfUe, accessType, gmmMessage.AuthenticationFailure); err != nil {
				logger.GmmLog.Errorw("Authentication failed", "error", err)
			}
			// Some failure causes send AuthFailEvent straight to Deregistered, whose entry does not
			// publish -- a re-authentication with an already-resolved SUPI needs the Del here.
			if amfUe.State[accessType].Current() == context.Deregistered {
				amfUe.PublishUeCtxtInfo(accessType)
			}
		case nas.MsgTypeStatus5GMM:
			if err := HandleStatus5GMM(amfUe, accessType, gmmMessage.Status5GMM); err != nil {
				logger.GmmLog.Errorw("Authentication failed", "error", err)
			}
		default:
			logger.GmmLog.Errorw("UE state mismatch: receieve gmm message[message type 0x] at state", "message_type", fmt.Sprintf("%x", gmmMessage.GetMessageType()), "state", state.Current())
			// called SendEvent() to move to deregistered state if state mismatch occurs
			err := GmmFSM.SendEvent(ctx, state, AuthFailEvent, fsm.ArgsType{
				ArgAmfUe:      amfUe,
				ArgAccessType: accessType,
			})
			if err != nil {
				logger.GmmLog.Errorw("Authentication failed", "error", err)
			} else {
				amfUe.GmmLog.Infow("UE state back to Deregistered", amfUe.LogFacts()...)
			}
		}
	case AuthSuccessEvent:
		logger.GmmLog.Debugw("Authentication", "event", tossilog.Lazy(event))
	case AuthFailEvent:
		logger.GmmLog.Debugw("Authentication", "event", tossilog.Lazy(event))
		logger.GmmLog.Warnw("Authentication rejected by the network")
	case AuthErrorEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		logger.GmmLog.Debugw("Authentication", "event", tossilog.Lazy(event))
		if err := HandleAuthenticationError(amfUe, accessType); err != nil {
			logger.GmmLog.Errorw("Authentication failed", "error", err)
		}
	case NwInitiatedDeregistrationEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		if err := NetworkInitiatedDeregistrationProcedure(ctx, amfUe, accessType); err != nil {
			logger.GmmLog.Errorw("Authentication failed", "error", err)
		}
	case fsm.ExitEvent:
		// clear authentication related data at exit
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		amfUe.GmmLog.Debugw("Authentication", "event", tossilog.Lazy(event))
		amfUe.AuthenticationCtx = nil
		amfUe.AuthFailureCauseSynchFailureTimes = 0
	default:
		logger.GmmLog.Errorw("Unknown event", "event", tossilog.Text(event))
	}
}

func SecurityMode(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	switch event {
	case fsm.EntryEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		// set log information
		amfUe.NASLog = amfUe.NASLog.With(logger.FieldSupi, amfUe.GetSupi())
		amfUe.TxLog = amfUe.TxLog.With(logger.FieldSupi, amfUe.GetSupi())
		amfUe.GmmLog = amfUe.GmmLog.With(logger.FieldSupi, amfUe.GetSupi())
		amfUe.ProducerLog = logger.ProducerLog.With(logger.FieldSupi, amfUe.GetSupi())
		amfUe.PublishUeCtxtInfo(accessType)
		amfUe.GmmLog.Debugw("EntryEvent at GMM State[SecurityMode]")
		if amfUe.SecurityContextIsValid() {
			amfUe.GmmLog.Debugw("UE has a valid security context - skip security mode control procedure")
			if err := GmmFSM.SendEvent(ctx, state, SecurityModeSuccessEvent, fsm.ArgsType{
				ArgAmfUe:      amfUe,
				ArgAccessType: accessType,
				ArgNASMessage: amfUe.RegistrationRequest,
			}); err != nil {
				logger.GmmLog.Errorw("Security mode failed", "error", err)
			}
		} else {
			eapSuccess := args[ArgEAPSuccess].(bool)
			eapMessage := args[ArgEAPMessage].(string)
			// Select enc/int algorithm based on ue security capability & amf's policy,
			amfSelf := context.AMF_Self()
			amfUe.SelectSecurityAlg(amfSelf.SecurityAlgorithm.IntegrityOrder, amfSelf.SecurityAlgorithm.CipheringOrder)
			// Generate KnasEnc, KnasInt
			amfUe.DerivateAlgKey()
			if amfUe.CipheringAlg == security.AlgCiphering128NEA0 && amfUe.IntegrityAlg == security.AlgIntegrity128NIA0 {
				err := GmmFSM.SendEvent(ctx, state, SecuritySkipEvent, fsm.ArgsType{
					ArgAmfUe:      amfUe,
					ArgAccessType: accessType,
					ArgNASMessage: amfUe.RegistrationRequest,
				})
				if err != nil {
					logger.GmmLog.Errorw("Security mode failed", "error", err)
				}
			} else {
				gmm_message.SendSecurityModeCommand(amfUe.GetRanUe(accessType), accessType, eapSuccess, eapMessage)
			}
		}
	case GmmMessageEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		procedureCode := args[ArgProcedureCode].(int64)
		gmmMessage := args[ArgNASMessage].(*nas.GmmMessage)
		accessType := args[ArgAccessType].(models.AccessType)
		amfUe.GmmLog.Debugw("GmmMessageEvent to GMM State[SecurityMode]")
		switch gmmMessage.GetMessageType() {
		case nas.MsgTypeSecurityModeComplete:
			if err := HandleSecurityModeComplete(ctx, amfUe, accessType, procedureCode, gmmMessage.SecurityModeComplete); err != nil {
				logger.GmmLog.Errorw("Security mode failed", "error", err)
			}
		case nas.MsgTypeSecurityModeReject:
			if err := HandleSecurityModeReject(amfUe, accessType, gmmMessage.SecurityModeReject); err != nil {
				logger.GmmLog.Errorw("Security mode failed", "error", err)
			}
			err := GmmFSM.SendEvent(ctx, state, SecurityModeFailEvent, fsm.ArgsType{
				ArgAmfUe:      amfUe,
				ArgAccessType: accessType,
			})
			if err != nil {
				logger.GmmLog.Errorw("Security mode failed", "error", err)
			}
		case nas.MsgTypeRegistrationRequest:
			// Sending AbortEvent to ongoing procedure
			err := GmmFSM.SendEvent(ctx, state, SecurityModeAbortEvent, fsm.ArgsType{
				ArgAmfUe:      amfUe,
				ArgAccessType: accessType,
			})
			if err != nil {
				logger.GmmLog.Errorw("Security mode failed", "error", err)
			}

			err = GmmFSM.SendEvent(ctx, state, GmmMessageEvent, fsm.ArgsType{
				ArgAmfUe:         amfUe,
				ArgAccessType:    accessType,
				ArgNASMessage:    gmmMessage,
				ArgProcedureCode: procedureCode,
			})
			if err != nil {
				logger.GmmLog.Errorw("Security mode failed", "error", err)
			}

		case nas.MsgTypeStatus5GMM:
			if err := HandleStatus5GMM(amfUe, accessType, gmmMessage.Status5GMM); err != nil {
				logger.GmmLog.Errorw("Security mode failed", "error", err)
			}
		default:
			amfUe.GmmLog.Errorw("State mismatch: receieve gmm message[message type 0x] at state", "message_type", fmt.Sprintf("%x", gmmMessage.GetMessageType()), "state", state.Current())
			// called SendEvent() to move to deregistered state if state mismatch occurs
			err := GmmFSM.SendEvent(ctx, state, SecurityModeFailEvent, fsm.ArgsType{
				ArgAmfUe:      amfUe,
				ArgAccessType: accessType,
			})
			if err != nil {
				logger.GmmLog.Errorw("Security mode failed", "error", err)
			} else {
				amfUe.GmmLog.Infow("UE state back to Deregistered", amfUe.LogFacts()...)
			}
		}
	case SecurityModeAbortEvent:
		logger.GmmLog.Debugw("Security mode", "event", tossilog.Lazy(event))
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		// stopping security mode command timer
		amfUe.SecurityContextAvailable = false
		amfUe.T3560.Stop()
		amfUe.T3560 = nil
		// SecurityModeAbortEvent always transitions SecurityMode -> Deregistered (see gmm/init.go), and
		// Deregistered's own EntryEvent never publishes; without this, the Add published on SUPI
		// resolution never gets a matching Del.
		amfUe.State[accessType].Set(context.Deregistered)
		amfUe.PublishUeCtxtInfo(accessType)
	case NwInitiatedDeregistrationEvent:
		logger.GmmLog.Debugw("Security mode", "event", tossilog.Lazy(event))
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		amfUe.T3560.Stop()
		amfUe.T3560 = nil
		if err := NetworkInitiatedDeregistrationProcedure(ctx, amfUe, accessType); err != nil {
			logger.GmmLog.Errorw("Security mode failed", "error", err)
		}
	case SecurityModeSuccessEvent:
		logger.GmmLog.Debugw("Security mode", "event", tossilog.Lazy(event))
	case SecurityModeFailEvent:
		logger.GmmLog.Debugw("Security mode", "event", tossilog.Lazy(event))
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		// SecurityModeFailEvent always transitions SecurityMode -> Deregistered (see gmm/init.go), and
		// Deregistered's own EntryEvent never publishes; without this, the Add published on SUPI
		// resolution never gets a matching Del.
		amfUe.State[accessType].Set(context.Deregistered)
		amfUe.PublishUeCtxtInfo(accessType)
	case fsm.ExitEvent:
		logger.GmmLog.Debugw("Security mode", "event", tossilog.Lazy(event))
		return
	default:
		logger.GmmLog.Errorw("Unknown event", "event", tossilog.Text(event))
	}
}

func ContextSetup(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	switch event {
	case fsm.EntryEvent:
		amfUe, ok := args[ArgAmfUe].(*context.AmfUe)
		if !ok {
			logger.GmmLog.Errorw("Invalid type assertion for ArgAmfUe")
			return
		}
		gmmMessage := args[ArgNASMessage]
		accessType, ok := args[ArgAccessType].(models.AccessType)
		if !ok {
			logger.GmmLog.Errorw("Invalid type assertion for ArgAccessType")
			return
		}
		amfUe.GmmLog.Debugw("EntryEvent at GMM State[ContextSetup]")
		amfUe.PublishUeCtxtInfo(accessType)
		switch message := gmmMessage.(type) {
		case *nasMessage.RegistrationRequest:
			amfUe.RegistrationRequest = message
			switch amfUe.GetRegistrationType5GS() {
			case nasMessage.RegistrationType5GSInitialRegistration:
				if err := HandleInitialRegistration(ctx, amfUe, accessType); err != nil {
					logger.GmmLog.Errorw("Context setup failed", "error", err)
				}
			case nasMessage.RegistrationType5GSMobilityRegistrationUpdating:
				fallthrough
			case nasMessage.RegistrationType5GSPeriodicRegistrationUpdating:
				if err := HandleMobilityAndPeriodicRegistrationUpdating(ctx, amfUe, accessType); err != nil {
					logger.GmmLog.Errorw("Context setup failed", "error", err)
				}
			}
		case *nasMessage.ServiceRequest:
			if err := HandleServiceRequest(ctx, amfUe, accessType, message); err != nil {
				logger.GmmLog.Errorw("Context setup failed", "error", err)
			}
		default:
			logger.GmmLog.Errorw("UE state mismatch: receieve wrong gmm message")
		}
	case GmmMessageEvent:
		amfUe, ok := args[ArgAmfUe].(*context.AmfUe)
		if !ok {
			logger.GmmLog.Errorw("Invalid type assertion for ArgAmfUe")
			return
		}
		gmmMessage, ok := args[ArgNASMessage].(*nas.GmmMessage)
		if !ok {
			logger.GmmLog.Errorw("Invalid type assertion for ArgNASMessage")
			return
		}
		accessType, ok := args[ArgAccessType].(models.AccessType)
		if !ok {
			logger.GmmLog.Errorw("Invalid type assertion for ArgAccessType")
			return
		}
		amfUe.GmmLog.Debugw("GmmMessageEvent at GMM State[ContextSetup]")
		switch gmmMessage.GetMessageType() {
		case nas.MsgTypeIdentityResponse:
			if err := HandleIdentityResponse(amfUe, gmmMessage.IdentityResponse); err != nil {
				logger.GmmLog.Errorw("Context setup failed", "error", err)
			}
			switch amfUe.GetRegistrationType5GS() {
			case nasMessage.RegistrationType5GSInitialRegistration:
				if err := HandleInitialRegistration(ctx, amfUe, accessType); err != nil {
					logger.GmmLog.Errorw("Context setup failed", "error", err)
					err = GmmFSM.SendEvent(ctx, state, ContextSetupFailEvent, fsm.ArgsType{
						ArgAmfUe:      amfUe,
						ArgAccessType: accessType,
					})
					if err != nil {
						logger.GmmLog.Errorw("Context setup failed", "error", err)
					}
				}
			case nasMessage.RegistrationType5GSMobilityRegistrationUpdating:
				fallthrough
			case nasMessage.RegistrationType5GSPeriodicRegistrationUpdating:
				if err := HandleMobilityAndPeriodicRegistrationUpdating(ctx, amfUe, accessType); err != nil {
					logger.GmmLog.Errorw("Context setup failed", "error", err)
					err = GmmFSM.SendEvent(ctx, state, ContextSetupFailEvent, fsm.ArgsType{
						ArgAmfUe:      amfUe,
						ArgAccessType: accessType,
					})
					if err != nil {
						logger.GmmLog.Errorw("Context setup failed", "error", err)
					}
				}
			}
		case nas.MsgTypeRegistrationComplete:
			if err := HandleRegistrationComplete(ctx, amfUe, accessType, gmmMessage.RegistrationComplete); err != nil {
				logger.GmmLog.Errorw("Context setup failed", "error", err)
			}
		case nas.MsgTypeStatus5GMM:
			if err := HandleStatus5GMM(amfUe, accessType, gmmMessage.Status5GMM); err != nil {
				logger.GmmLog.Errorw("Context setup failed", "error", err)
			}
		default:
			amfUe.GmmLog.Errorw("State mismatch: receieve gmm message[message type 0x] at state", "message_type", fmt.Sprintf("%x", gmmMessage.GetMessageType()), "state", state.Current())
			msgType := gmmMessage.GetMessageType()
			if msgType == nas.MsgTypeRegistrationRequest {
				// called SendEvent() to move to deregistered state if state mismatch occurs
				err := GmmFSM.SendEvent(ctx, state, ContextSetupFailEvent, fsm.ArgsType{
					ArgAmfUe:      amfUe,
					ArgAccessType: accessType,
				})
				if err != nil {
					logger.GmmLog.Errorw("Context setup failed", "error", err)
				} else {
					amfUe.GmmLog.Infow("UE state back to Deregistered", amfUe.LogFacts()...)
				}
			}
		}
	case ContextSetupSuccessEvent:
		logger.GmmLog.Debugw("Context setup", "event", tossilog.Lazy(event))
	case NwInitiatedDeregistrationEvent:
		logger.GmmLog.Debugw("Context setup", "event", tossilog.Lazy(event))
		amfUe, ok := args[ArgAmfUe].(*context.AmfUe)
		if !ok {
			logger.GmmLog.Errorw("Invalid type assertion for ArgAmfUe")
			return
		}
		accessType, ok := args[ArgAccessType].(models.AccessType)
		if !ok {
			logger.GmmLog.Errorw("Invalid type assertion for ArgAccessType")
			return
		}
		amfUe.T3550.Stop()
		amfUe.T3550 = nil
		amfUe.State[accessType].Set(context.Registered)
		context.ReportUeEvent(amfUe, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)
		if err := NetworkInitiatedDeregistrationProcedure(ctx, amfUe, accessType); err != nil {
			logger.GmmLog.Errorw("Context setup failed", "error", err)
		}
	case ContextSetupFailEvent:
		logger.GmmLog.Debugw("Context setup", "event", tossilog.Lazy(event))
		amfUe, ok := args[ArgAmfUe].(*context.AmfUe)
		if !ok {
			logger.GmmLog.Errorw("Invalid type assertion for ArgAmfUe")
			return
		}
		accessType, ok := args[ArgAccessType].(models.AccessType)
		if !ok {
			logger.GmmLog.Errorw("Invalid type assertion for ArgAccessType")
			return
		}
		// ContextSetupFailEvent always transitions ContextSetup -> Deregistered (see gmm/init.go), and
		// Deregistered's own EntryEvent never publishes; without this, the Add published on SUPI
		// resolution never gets a matching Del.
		amfUe.State[accessType].Set(context.Deregistered)
		amfUe.PublishUeCtxtInfo(accessType)
	case fsm.ExitEvent:
		logger.GmmLog.Debugw("Context setup", "event", tossilog.Lazy(event))
	default:
		logger.GmmLog.Errorw("Unknown event", "event", tossilog.Text(event))
	}
}

func DeregisteredInitiated(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	switch event {
	case fsm.EntryEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		if args[ArgNASMessage] != nil {
			gmmMessage := args[ArgNASMessage].(*nas.GmmMessage)
			if gmmMessage != nil {
				amfUe.GmmLog.Debugw("EntryEvent at GMM State[DeregisteredInitiated]")
				if err := HandleDeregistrationRequest(ctx, amfUe, accessType,
					gmmMessage.DeregistrationRequestUEOriginatingDeregistration); err != nil {
					logger.GmmLog.Errorw("Deregistered initiated failed", "error", err)
				}
			}
		}
		amfUe.PublishUeCtxtInfo(accessType)
	case GmmMessageEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		gmmMessage := args[ArgNASMessage].(*nas.GmmMessage)
		accessType := args[ArgAccessType].(models.AccessType)
		amfUe.GmmLog.Debugw("GmmMessageEvent at GMM State[DeregisteredInitiated]")
		switch gmmMessage.GetMessageType() {
		case nas.MsgTypeDeregistrationAcceptUETerminatedDeregistration:
			if err := HandleDeregistrationAccept(ctx, amfUe, accessType,
				gmmMessage.DeregistrationAcceptUETerminatedDeregistration); err != nil {
				logger.GmmLog.Errorw("Deregistered initiated failed", "error", err)
			}
		default:
			amfUe.GmmLog.Errorw("State mismatch: receieve gmm message[message type 0x] at state", "message_type", fmt.Sprintf("%x", gmmMessage.GetMessageType()), "state", state.Current())
			// called SendEvent() to move to deregistered state if state mismatch occurs
			err := GmmFSM.SendEvent(ctx, state, DeregistrationAcceptEvent, fsm.ArgsType{
				ArgAmfUe:      amfUe,
				ArgAccessType: accessType,
			})
			if err != nil {
				logger.GmmLog.Errorw("Deregistered initiated failed", "error", err)
			} else {
				amfUe.GmmLog.Infow("UE state back to Deregistered", amfUe.LogFacts()...)
			}
		}
	case DeregistrationAcceptEvent:
		amfUe := args[ArgAmfUe].(*context.AmfUe)
		accessType := args[ArgAccessType].(models.AccessType)
		SetDeregisteredState(amfUe, util.AnTypeToNas(accessType))
		logger.GmmLog.Debugw("Deregistered initiated", "event", tossilog.Lazy(event))
	case fsm.ExitEvent:
		logger.GmmLog.Debugw("Deregistered initiated", "event", tossilog.Lazy(event))
	default:
		logger.GmmLog.Errorw("Unknown event", "event", tossilog.Text(event))
	}
}

func SetDeregisteredState(amfUe *context.AmfUe, anType uint8) {
	amfUe.SubscriptionDataValid = false
	switch anType {
	case nasMessage.AccessType3GPP:
		amfUe.GmmLog.Warnw("UE deregistered on 3GPP access", amfUe.LogFacts()...)
		amfUe.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Deregistered)
	case nasMessage.AccessTypeNon3GPP:
		amfUe.GmmLog.Warnw("UE deregistered on non-3GPP access", amfUe.LogFacts()...)
		amfUe.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Set(context.Deregistered)
	default:
		amfUe.GmmLog.Warnw("UE deregistered on 3GPP access", amfUe.LogFacts()...)
		amfUe.State[models.ACCESSTYPE__3_GPP_ACCESS].Set(context.Deregistered)
		amfUe.GmmLog.Warnw("UE deregistered on non-3GPP access", amfUe.LogFacts()...)
		amfUe.State[models.ACCESSTYPE_NON_3_GPP_ACCESS].Set(context.Deregistered)
	}
	// Not through the FSM: the Deregistered entry, which reports otherwise, does not run.
	context.ReportUeEvent(amfUe, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)
}

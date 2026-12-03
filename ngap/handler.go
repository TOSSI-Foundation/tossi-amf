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
	"encoding/hex"
	"fmt"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"os"
	"strconv"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	libngap "github.com/TOSSI-Foundation/Tossi-libs/ngap"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/aper"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapConvert"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	mi "github.com/TOSSI-Foundation/Tossi-libs/util/metricinfo"
	"github.com/TOSSI-Foundation/tossi-amf/consumer"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/factory"
	gmm_message "github.com/TOSSI-Foundation/tossi-amf/gmm/message"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/metrics"
	"github.com/TOSSI-Foundation/tossi-amf/nas"
	ngap_message "github.com/TOSSI-Foundation/tossi-amf/ngap/message"
	"github.com/TOSSI-Foundation/tossi-amf/protos/tossiAmfServer"
	"github.com/TOSSI-Foundation/tossi-amf/util"
)

func findRanUeByRanNgapID(ran *context.AmfRan, ranUENGAPID *ngapType.RANUENGAPID) *context.RanUe {
	if ranUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID is nil")
		return nil
	}
	return ran.RanUeFindByRanUeNgapID(ranUENGAPID.Value)
}

func findRanUeByAmfNgapID(ran *context.AmfRan, aMFUENGAPID *ngapType.AMFUENGAPID) *context.RanUe {
	if aMFUENGAPID == nil {
		ran.Log.Errorw("AMFUENGAPID is nil")
		return nil
	}
	return context.AMF_Self().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
}

// recordUnknownSmContext records a RAN message that named a PDU session this AMF holds no SM
// context for. Every place in this file that reaches that condition comes through here, so that
// what the AMF does about it is decided once.
//
// It deliberately does not try to resolve the condition, because neither route is open. The
// session management function cannot be told: its URI lives in the SM context that is missing.
// And the session cannot be released RAN-side by this element alone: TS 38.413 clause 9.2.1.3
// carries the PDU Session Resource Release Command Transfer as mandatory in that message, and
// clause 9.3.4.12 declares that IE transparent to the AMF - so the AMF relays one the SMF
// authored rather than writing its own.
//
// So the obligation is to leave the condition discoverable instead of dropping it: the counter
// says how often and for which message, and the log line names the UE and the session. A RAN
// holding a tunnel and an SMF holding a pending session are then both findable, which is what
// this element can honestly offer.
//
// A caller must not carry on to the session management function with the context it just failed
// to find: SendUpdateSmContextRequest reads the SMF's URI out of it while opening its trace
// span, before it builds anything, so a nil one ends the process rather than the message. No
// caller does.
func recordUnknownSmContext(ranUe *context.RanUe, message string, pduSessionID int32) {
	metrics.IncrementUnknownSmContext(message)

	// Nil-safe on purpose: this function exists because a missing pointer was dropped silently,
	// and it must not become a second one.
	log := logger.NgapLog
	if ranUe != nil && ranUe.Log != nil {
		log = ranUe.Log
	}

	log.Errorw("SmContext[PDU Session ID] not found, named", "pdu_session_id", pduSessionID, "message", message)
}

func FetchRanUeContext(ran *context.AmfRan, message *ngapType.NGAPPDU) (*context.RanUe, *ngapType.AMFUENGAPID) {
	amfSelf := context.AMF_Self()

	var rANUENGAPID *ngapType.RANUENGAPID
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var fiveGSTMSI *ngapType.FiveGSTMSI
	var ranUe *context.RanUe

	if !amfSelf.Rcvd {
		logger.NgapLog.Errorw("AMF not ready to handle signalling traffic")
		return nil, nil
	}
	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return nil, nil
	}
	switch message.Present {
	case ngapType.NGAPPDUPresentInitiatingMessage:
		initiatingMessage := message.InitiatingMessage
		if initiatingMessage == nil {
			ran.Log.Errorw("InitiatingMessage is nil")
			return nil, nil
		}
		switch initiatingMessage.ProcedureCode.Value {
		case ngapType.ProcedureCodeNGSetup:
		case ngapType.ProcedureCodeInitialUEMessage:
			ngapMsg := initiatingMessage.Value.InitialUEMessage
			if ngapMsg == nil {
				ran.Log.Errorw("InitialUEMessage is nil")
				return nil, nil
			}
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RanUeNgapID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDFiveGSTMSI: // optional, reject
					fiveGSTMSI = ie.Value.FiveGSTMSI
					ran.Log.Debugln("decode IE 5G-S-TMSI")
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)
			if ranUe == nil {
				var err error

				if fiveGSTMSI != nil && rANUENGAPID != nil {
					servedGuami := amfSelf.ServedGuamiList[0]

					// <5G-S-TMSI> := <AMF Set ID><AMF Pointer><5G-TMSI>
					// GUAMI := <MCC><MNC><AMF Region ID><AMF Set ID><AMF Pointer>
					// 5G-GUTI := <GUAMI><5G-TMSI>
					tmpReginID, _, _ := ngapConvert.AmfIdToNgap(servedGuami.AmfId)
					amfID := ngapConvert.AmfIdToModels(tmpReginID, fiveGSTMSI.AMFSetID.Value, fiveGSTMSI.AMFPointer.Value)

					tmsi := hex.EncodeToString(fiveGSTMSI.FiveGTMSI.Value)

					guti := servedGuami.PlmnId.GetMcc() + servedGuami.PlmnId.GetMnc() + amfID + tmsi

					// TODO: invoke Namf_Communication_UEContextTransfer if serving AMF has changed since
					// last Registration Request procedure
					// Described in TS 23.502 4.2.2.2.2 step 4 (without UDSF deployment)

					if amfUe, ok := amfSelf.AmfUeFindByGuti(guti); ok {
						ranUe, err = ran.NewRanUe(rANUENGAPID.Value)
						if err != nil {
							ran.Log.Errorw("NewRanUe failed", "error", err)
						}
						ranUe.Log.Warnw("Known UE [GUTI]", "guti", guti)
						amfUe.AttachRanUe(ranUe)
					}
				}
			}

		case ngapType.ProcedureCodeUplinkNASTransport:
			ngapMsg := initiatingMessage.Value.UplinkNASTransport
			if ngapMsg == nil {
				ran.Log.Errorw("UplinkNasTransport is nil")
				return nil, nil
			}
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RanUeNgapID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)
		case ngapType.ProcedureCodeHandoverCancel:
			ngapMsg := initiatingMessage.Value.HandoverCancel
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)
		case ngapType.ProcedureCodeUEContextReleaseRequest:
			ngapMsg := initiatingMessage.Value.UEContextReleaseRequest
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
					ran.Log.Debugln("decode IE AmfUeNgapID")
					if aMFUENGAPID == nil {
						ran.Log.Errorw("AMFUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				}
			}
			ranUe = findRanUeByAmfNgapID(ran, aMFUENGAPID)
			if ranUe == nil {
				ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)
			}
		case ngapType.ProcedureCodeNASNonDeliveryIndication:
			ngapMsg := initiatingMessage.Value.NASNonDeliveryIndication
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)
		case ngapType.ProcedureCodeLocationReportingFailureIndication:
		case ngapType.ProcedureCodeErrorIndication:
		case ngapType.ProcedureCodeUERadioCapabilityInfoIndication:
			ngapMsg := initiatingMessage.Value.UERadioCapabilityInfoIndication
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)

		case ngapType.ProcedureCodeHandoverNotification:
			ngapMsg := initiatingMessage.Value.HandoverNotification
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)
		case ngapType.ProcedureCodeHandoverPreparation:
			ngapMsg := initiatingMessage.Value.HandoverPreparation
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)
		case ngapType.ProcedureCodeRANConfigurationUpdate:
		case ngapType.ProcedureCodeRRCInactiveTransitionReport:
		case ngapType.ProcedureCodePDUSessionResourceNotify:
			ngapMsg := initiatingMessage.Value.PDUSessionResourceNotify
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)

		case ngapType.ProcedureCodePathSwitchRequest:
			ngapMsg := initiatingMessage.Value.PathSwitchRequest
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDSourceAMFUENGAPID:
					aMFUENGAPID = ie.Value.SourceAMFUENGAPID
					ran.Log.Debugln("decode IE AmfUeNgapID")
					if aMFUENGAPID == nil {
						ran.Log.Errorw("AMFUENGAPID is nil")
						return nil, nil
					}
				}
			}
			ranUe = findRanUeByAmfNgapID(ran, aMFUENGAPID)
		case ngapType.ProcedureCodeLocationReport:
		case ngapType.ProcedureCodeUplinkUEAssociatedNRPPaTransport:
		case ngapType.ProcedureCodeUplinkRANConfigurationTransfer:
		case ngapType.ProcedureCodePDUSessionResourceModifyIndication:
			ngapMsg := initiatingMessage.Value.PDUSessionResourceModifyIndication
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
					ran.Log.Debugln("decode IE AmfUeNgapID")
					if aMFUENGAPID == nil {
						ran.Log.Errorw("AMFUENGAPID is nil")
						return nil, nil
					}
				}
			}
			ranUe = findRanUeByAmfNgapID(ran, aMFUENGAPID)
		case ngapType.ProcedureCodeCellTrafficTrace:
		case ngapType.ProcedureCodeUplinkRANStatusTransfer:
		case ngapType.ProcedureCodeUplinkNonUEAssociatedNRPPaTransport:
		}

	case ngapType.NGAPPDUPresentSuccessfulOutcome:
		successfulOutcome := message.SuccessfulOutcome
		if successfulOutcome == nil {
			ran.Log.Errorw("SuccessfulOutcome is nil")
			return nil, nil
		}

		switch successfulOutcome.ProcedureCode.Value {
		case ngapType.ProcedureCodeNGReset:
		case ngapType.ProcedureCodeUEContextRelease:
			ngapMsg := successfulOutcome.Value.UEContextRelease
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
					ran.Log.Debugln("decode IE AmfUeNgapID")
					if aMFUENGAPID == nil {
						ran.Log.Errorw("AMFUENGAPID is nil")
						return nil, nil
					}
				}
			}
			ranUe = findRanUeByAmfNgapID(ran, aMFUENGAPID)

		case ngapType.ProcedureCodePDUSessionResourceRelease:
			ngapMsg := successfulOutcome.Value.PDUSessionResourceRelease
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)

		case ngapType.ProcedureCodeUERadioCapabilityCheck:
		case ngapType.ProcedureCodeAMFConfigurationUpdate:
		case ngapType.ProcedureCodeInitialContextSetup:
			ngapMsg := successfulOutcome.Value.InitialContextSetup
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)

		case ngapType.ProcedureCodeUEContextModification:
			ngapMsg := successfulOutcome.Value.UEContextModification
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)

		case ngapType.ProcedureCodePDUSessionResourceSetup:
			ngapMsg := successfulOutcome.Value.PDUSessionResourceSetup
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)

		case ngapType.ProcedureCodePDUSessionResourceModify:
			ngapMsg := successfulOutcome.Value.PDUSessionResourceModify
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)

		case ngapType.ProcedureCodeHandoverResourceAllocation:
			ngapMsg := successfulOutcome.Value.HandoverResourceAllocation
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
					ran.Log.Debugln("decode IE AmfUeNgapID")
					if aMFUENGAPID == nil {
						ran.Log.Errorw("AMFUENGAPID is nil")
						return nil, nil
					}
				}
			}
			ranUe = findRanUeByAmfNgapID(ran, aMFUENGAPID)
		}
	case ngapType.NGAPPDUPresentUnsuccessfulOutcome:
		unsuccessfulOutcome := message.UnsuccessfulOutcome
		if unsuccessfulOutcome == nil {
			ran.Log.Errorw("UnsuccessfulOutcome is nil")
			return nil, nil
		}
		switch unsuccessfulOutcome.ProcedureCode.Value {
		case ngapType.ProcedureCodeAMFConfigurationUpdate:
		case ngapType.ProcedureCodeInitialContextSetup:
			ngapMsg := unsuccessfulOutcome.Value.InitialContextSetup
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)

		case ngapType.ProcedureCodeUEContextModification:
			ngapMsg := unsuccessfulOutcome.Value.UEContextModification
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDRANUENGAPID:
					rANUENGAPID = ie.Value.RANUENGAPID
					ran.Log.Debugln("decode IE RanUeNgapID")
					if rANUENGAPID == nil {
						ran.Log.Errorw("RANUENGAPID is nil")
						return nil, nil
					}
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
				}
			}
			ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)

		case ngapType.ProcedureCodeHandoverResourceAllocation:
			ngapMsg := unsuccessfulOutcome.Value.HandoverResourceAllocation
			for i := 0; i < len(ngapMsg.ProtocolIEs.List); i++ {
				ie := ngapMsg.ProtocolIEs.List[i]
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDAMFUENGAPID:
					aMFUENGAPID = ie.Value.AMFUENGAPID
					ran.Log.Debugln("decode IE AmfUeNgapID")
					if aMFUENGAPID == nil {
						ran.Log.Errorw("AMFUENGAPID is nil")
						return nil, nil
					}
				}
			}
			ranUe = findRanUeByAmfNgapID(ran, aMFUENGAPID)
		}
	}
	return ranUe, aMFUENGAPID
}

func HandleNGSetupRequest(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var globalRANNodeID *ngapType.GlobalRANNodeID
	var rANNodeName *ngapType.RANNodeName
	var supportedTAList *ngapType.SupportedTAList
	var pagingDRX *ngapType.PagingDRX

	var cause ngapType.Cause

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	sendResponse := false
	// The tracking areas this setup replaces, and the identity they were published under, kept
	// so their exported state can be retired once the RAN's lock is released - RetireDepartedTacs
	// takes the read lock through statsSnapshot, which cannot be acquired from inside the write
	// lock held below.
	var departedTAList []context.SupportedTAI
	var previousName, previousGnbIP string
	shouldSend := func() bool {
		ran.LockRanState()
		defer ran.UnlockRanState()

		// Captured before the RAN Node Name IE below can rename the RAN: the gauge's id label
		// is this name, and a rename means nothing ever writes the old one again.
		previousName = ran.Name
		previousGnbIP = ran.GnbIp

		initiatingMessage := message.InitiatingMessage
		if initiatingMessage == nil {
			ran.Log.Errorw("InitiatingMessage is nil")
			return false
		}
		nGSetupRequest := initiatingMessage.Value.NGSetup
		if nGSetupRequest == nil {
			ran.Log.Errorw("NGSetupRequest is nil")
			return false
		}
		ran.Log.Infow("NG Setup request received", "ies", len(nGSetupRequest.ProtocolIEs.List))
		for i := 0; i < len(nGSetupRequest.ProtocolIEs.List); i++ {
			ie := nGSetupRequest.ProtocolIEs.List[i]
			switch ie.Id.Value {
			case ngapType.ProtocolIEIDGlobalRANNodeID:
				globalRANNodeID = ie.Value.GlobalRANNodeID
				ran.Log.Debugln("decode IE GlobalRANNodeID")
				if globalRANNodeID == nil {
					ran.Log.Errorw("GlobalRANNodeID is nil")
					return false
				}
			case ngapType.ProtocolIEIDSupportedTAList:
				supportedTAList = ie.Value.SupportedTAList
				ran.Log.Debugln("decode IE SupportedTAList")
				if supportedTAList == nil {
					ran.Log.Errorw("SupportedTAList is nil")
					return false
				}
			case ngapType.ProtocolIEIDRANNodeName:
				rANNodeName = ie.Value.RANNodeName
				ran.Log.Debugln("decode IE RANNodeName")
				if rANNodeName == nil {
					ran.Log.Errorw("RANNodeName is nil")
					return false
				}
			case ngapType.ProtocolIEIDDefaultPagingDRX:
				pagingDRX = ie.Value.DefaultPagingDRX
				ran.Log.Debugln("decode IE DefaultPagingDRX")
				if pagingDRX == nil {
					ran.Log.Errorw("DefaultPagingDRX is nil")
					return false
				}
			}
		}
		if globalRANNodeID != nil {
			if err := ran.SetRanId(globalRANNodeID); err != nil {
				ran.Log.Errorw("NG setup request failed", "error", err)
				cause.Present = ngapType.CausePresentMisc
				cause.Misc = &ngapType.CauseMisc{
					Value: ngapType.CauseMiscPresentUnspecified,
				}
				return true
			}
		}

		if rANNodeName != nil {
			ran.Name = rANNodeName.Value
		}
		if pagingDRX != nil {
			ran.Log.Debugf("PagingDRX[%d]", pagingDRX.Value)
		}
		if supportedTAList == nil {
			ran.Log.Warnw("NG Setup refused: the request lists no tracking area", "gnb_id", ran.GnbId, "gnb_name", ran.Name)
			cause.Present = ngapType.CausePresentMisc
			cause.Misc = &ngapType.CauseMisc{Value: ngapType.CauseMiscPresentUnspecified}
			// The RAN Node Name IE above may already have renamed ran, but this failure
			// leaves ran.SupportedTAList untouched: publish it as "departed" so
			// RetireDepartedTacs still retires the old name's series on a rename, and
			// is a no-op otherwise since the TAC list did not actually change.
			if len(ran.SupportedTAList) != 0 {
				departedTAList = make([]context.SupportedTAI, len(ran.SupportedTAList))
				copy(departedTAList, ran.SupportedTAList)
			}
			return true
		}

		// Clearing any existing contents of ran.SupportedTAList
		if len(ran.SupportedTAList) != 0 {
			departedTAList = make([]context.SupportedTAI, len(ran.SupportedTAList))
			copy(departedTAList, ran.SupportedTAList)
			ran.SupportedTAList = context.NewSupportedTAIList()
		}

		for i := 0; i < len(supportedTAList.List); i++ {
			supportedTAItem := supportedTAList.List[i]
			tac := hex.EncodeToString(supportedTAItem.TAC.Value)
			// RATInformation is an optional Rel-18 extension on SupportedTAItem
			// (3GPP TS 38.413). When present it classifies this TAC's RAT
			// (e.g. NRLEO/NRMEO/NRGEO/NROTHERSAT) and lets later registration
			// flows assign an orbit-specific ue.RatType. Copy the value out
			// so the long-lived RAN context does not retain the decoded PDU.
			var ratInformation *ngapType.RATInformation
			if supportedTAItem.IEExtensions != nil {
				if found := supportedTAItem.IEExtensions.FindRATInformation(); found != nil {
					ratInformation = &ngapType.RATInformation{Value: found.Value}
				}
			}
			capOfSupportTai := cap(ran.SupportedTAList)
			for j := 0; j < len(supportedTAItem.BroadcastPLMNList.List); j++ {
				supportedTAI := context.NewSupportedTAI()
				supportedTAI.Tai.Tac = tac
				supportedTAI.RatInformation = ratInformation
				broadcastPLMNItem := supportedTAItem.BroadcastPLMNList.List[j]
				plmnId, err := ngapConvert.PlmnIdToModels(broadcastPLMNItem.PLMNIdentity)
				if err != nil {
					ran.Log.Errorw("Decode supported TA PLMN failed", "error", err)
					continue
				}
				plmnIdCopy := plmnId
				supportedTAI.Tai.PlmnId = plmnIdCopy
				capOfSNssaiList := cap(supportedTAI.SNssaiList)
				for k := 0; k < len(broadcastPLMNItem.TAISliceSupportList.List); k++ {
					tAISliceSupportItem := broadcastPLMNItem.TAISliceSupportList.List[k]
					if len(supportedTAI.SNssaiList) < capOfSNssaiList {
						snssai, err := ngapConvert.SNssaiToModels(tAISliceSupportItem.SNSSAI)
						if err != nil {
							ran.Log.Errorw("Decode supported TA S-NSSAI failed", "error", err)
							continue
						}
						supportedTAI.SNssaiList = append(supportedTAI.SNssaiList, snssai)
					} else {
						break
					}
				}
				ran.Log.Debugf("PLMN_ID %+v TAC %s", plmnId, tac)
				if len(ran.SupportedTAList) < capOfSupportTai {
					ran.SupportedTAList = append(ran.SupportedTAList, supportedTAI)
				} else {
					break
				}
			}
		}

		drx := "-"
		if pagingDRX != nil {
			drx = pagingDRXText(pagingDRX.Value)
		}
		ran.Log.Infow("NG Setup request details", "gnb_id", ran.GnbId, "gnb_name", ran.Name, "plmn", context.SupportedPlmnsText(ran.SupportedTAList),
			"tac", context.SupportedTacsText(ran.SupportedTAList), "slices", context.SupportedSlicesText(ran.SupportedTAList),
			"paging_drx", drx)

		if len(ran.SupportedTAList) == 0 {
			ran.Log.Warnw("NG Setup refused: no usable tracking area in the request", "gnb_id", ran.GnbId, "gnb_name", ran.Name)
			cause.Present = ngapType.CausePresentMisc
			cause.Misc = &ngapType.CauseMisc{
				Value: ngapType.CauseMiscPresentUnspecified,
			}
		} else {
			var found bool
			taiList := make([]models.Tai, len(context.AMF_Self().SupportTaiLists))
			copy(taiList, context.AMF_Self().SupportTaiLists)
			for i := range taiList {
				taiList[i].Tac = util.TACConfigToModels(taiList[i].Tac)
			}
			ran.Log.Infow("Tracking areas this AMF serves", "tai", context.TaisText(taiList))

			for i, tai := range ran.SupportedTAList {
				if context.InTaiList(tai.Tai, taiList) {
					ran.Log.Debugf("SERVED_TAI_INDEX[%d]", i)
					found = true
					break
				}
			}
			if !found {
				ran.Log.Warnw("NG Setup refused: none of the gNB's tracking areas is served by this AMF", "gnb_id", ran.GnbId, "gnb_name", ran.Name,
					"gnb_tai", gnbTais(ran.SupportedTAList), "amf_tai", context.TaisText(taiList), "cause", "unknown-PLMN-or-SNPN")
				cause.Present = ngapType.CausePresentMisc
				cause.Misc = &ngapType.CauseMisc{
					Value: ngapType.CauseMiscPresentUnknownPLMNOrSNPN,
				}
			}
		}

		sendResponse = cause.Present == ngapType.CausePresentNothing
		return true
	}()
	if !shouldSend {
		return
	}

	// Replacing the list is only half of it: the gauge is written from the list, so a tracking
	// area that has just left it would never be written again and would keep its last sample for
	// ever. This is outside the "did the setup succeed" question below, because the list is
	// replaced before the AMF decides that - and a refused setup is the case where nothing writes
	// the gauge at all.
	ran.RetireDepartedTacs(previousName, previousGnbIP, departedTAList)

	ran.RLockRanState()
	gnbID := ran.GnbId
	ran.RUnlockRanState()

	if sendResponse {
		ngap_message.SendNGSetupResponse(ran)
		// send nf(gnb) status notification
		gnbStatus := mi.MetricEvent{
			EventType: mi.CNfStatusEvt,
			NfStatusData: mi.CNfStatus{
				NfType:   mi.NfTypeGnb,
				NfStatus: mi.NfStatusConnected,
				NfName:   gnbID,
			},
		}
		if *factory.AmfConfig.Configuration.KafkaInfo.EnableKafka {
			if err := metrics.StatWriter.PublishNfStatusEvent(gnbStatus); err != nil {
				ran.Log.Errorw("Could not publish NfStatusEvent", "nf_status_event", err)
			}
		}
	} else {
		ngap_message.SendNGSetupFailure(ran, cause)
	}
}

func HandleUplinkNasTransport(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var nASPDU *ngapType.NASPDU
	var userLocationInformation *ngapType.UserLocationInformation

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}

	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("Initiating Message is nil")
		return
	}

	uplinkNasTransport := initiatingMessage.Value.UplinkNASTransport
	if uplinkNasTransport == nil {
		ran.Log.Errorw("UplinkNasTransport is nil")
		return
	}
	ran.Log.Infow("Uplink NAS transport received", "gnb_name", ran.Name)

	for i := 0; i < len(uplinkNasTransport.ProtocolIEs.List); i++ {
		ie := uplinkNasTransport.ProtocolIEs.List[i]
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDNASPDU:
			nASPDU = ie.Value.NASPDU
			ran.Log.Debugln("decode IE NasPdu")
			if nASPDU == nil {
				ran.Log.Errorw("NASPDU is nil")
				return
			}
		case ngapType.ProtocolIEIDUserLocationInformation:
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE UserLocationInformation")
			if userLocationInformation == nil {
				ran.Log.Errorw("UserLocationInformation is nil")
				return
			}
		}
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID IE missing from UplinkNasTransport")
		return
	}
	if aMFUENGAPID == nil {
		ran.Log.Errorw("AMFUENGAPID IE missing from UplinkNasTransport")
		return
	}
	if nASPDU == nil {
		ran.Log.Errorw("NASPDU IE missing from UplinkNasTransport")
		return
	}

	ranUe := findRanUeByRanNgapID(ran, rANUENGAPID)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}

	ranUe.Ran = ran
	amfUe := ranUe.AmfUe
	if amfUe == nil {
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorw("Uplink NAS transport failed", "error", err)
		}
		ran.Log.Errorw("No UE Context of RanUe AMFUENGAPID", "ran_ue_ngap_id", rANUENGAPID.Value, "amf_ue_ngap_id", aMFUENGAPID.Value)
		return
	}

	ranUe.Log.Infow("Uplink NAS transport for the UE", "ran_ue_ngap_id", ranUe.RanUeNgapId)

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}

	nas.HandleNAS(ctx, ranUe, ngapType.ProcedureCodeUplinkNASTransport, nASPDU.Value)
}

func HandleNGReset(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var cause *ngapType.Cause
	var resetType *ngapType.ResetType

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("Initiating Message is nil")
		return
	}
	nGReset := initiatingMessage.Value.NGReset
	if nGReset == nil {
		ran.Log.Errorw("NGReset is nil")
		return
	}

	ran.Log.Infow("NG reset received from the gNB", "gnb_name", ran.Name)

	for _, ie := range nGReset.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDCause:
			cause = ie.Value.Cause
			ran.Log.Debugln("decode IE Cause")
			if cause == nil {
				ran.Log.Errorw("Cause is nil")
				return
			}
		case ngapType.ProtocolIEIDResetType:
			resetType = ie.Value.ResetType
			ran.Log.Debugln("decode IE ResetType")
			if resetType == nil {
				ran.Log.Errorw("ResetType is nil")
				return
			}
		}
	}
	if resetType == nil {
		ran.Log.Errorw("ResetType is missing")
		return
	}

	printAndGetCause(ran, cause)

	switch resetType.Present {
	case ngapType.ResetTypePresentNGInterface:
		ran.Log.Debugln("resetType Present: NG Interface")
		ran.RemoveAllUeInRan()
		ngap_message.SendNGResetAcknowledge(ran, nil, nil)
	case ngapType.ResetTypePresentPartOfNGInterface:
		ran.Log.Debugln("resetType Present: Part of NG Interface")

		partOfNGInterface := resetType.PartOfNGInterface
		if partOfNGInterface == nil {
			ran.Log.Errorw("PartOfNGInterface is nil")
			return
		}

		var ranUe *context.RanUe

		for _, ueAssociatedLogicalNGConnectionItem := range partOfNGInterface.List {
			ranUe = nil
			if ueAssociatedLogicalNGConnectionItem.AMFUENGAPID != nil {
				ran.Log.Debugf("AmfUeNgapID[%d]", ueAssociatedLogicalNGConnectionItem.AMFUENGAPID.Value)
				ranUe = findRanUeByAmfNgapID(ran, ueAssociatedLogicalNGConnectionItem.AMFUENGAPID)
				// Reject UEs that have moved to a different RAN (e.g. after handover).
				if ranUe != nil && ranUe.Ran != ran {
					ranUe = nil
				}
			} else if ueAssociatedLogicalNGConnectionItem.RANUENGAPID != nil {
				ran.Log.Debugf("RanUeNgapID[%d]", ueAssociatedLogicalNGConnectionItem.RANUENGAPID.Value)
				ranUe = ran.RanUeFindByRanUeNgapID(ueAssociatedLogicalNGConnectionItem.RANUENGAPID.Value)
			}

			if ranUe == nil {
				ran.Log.Warnw("Cannot not find UE Context")
				if ueAssociatedLogicalNGConnectionItem.AMFUENGAPID != nil {
					ran.Log.Warnw("AmfUeNgapID", "amf_ue_ngap_id", ueAssociatedLogicalNGConnectionItem.AMFUENGAPID.Value)
				}
				if ueAssociatedLogicalNGConnectionItem.RANUENGAPID != nil {
					ran.Log.Warnw("NG reset covers this UE", "ran_ue_ngap_id", ueAssociatedLogicalNGConnectionItem.RANUENGAPID.Value)
				}
				continue
			}

			err := ranUe.Remove()
			if err != nil {
				ran.Log.Errorw("NG reset failed", "error", err)
			}
		}
		ngap_message.SendNGResetAcknowledge(ran, partOfNGInterface, nil)
	default:
		ran.Log.Warnw("Invalid ResetType", "reset_type", resetType.Present)
	}
}

func HandleNGResetAcknowledge(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var uEAssociatedLogicalNGConnectionList *ngapType.UEAssociatedLogicalNGConnectionList
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	successfulOutcome := message.SuccessfulOutcome
	if successfulOutcome == nil {
		ran.Log.Errorw("SuccessfulOutcome is nil")
		return
	}
	nGResetAcknowledge := successfulOutcome.Value.NGReset
	if nGResetAcknowledge == nil {
		ran.Log.Errorw("NGResetAcknowledge is nil")
		return
	}

	ran.Log.Infow("NG reset acknowledged by the gNB", "gnb_name", ran.Name)

	for _, ie := range nGResetAcknowledge.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDUEAssociatedLogicalNGConnectionList:
			uEAssociatedLogicalNGConnectionList = ie.Value.UEAssociatedLogicalNGConnectionList
		case ngapType.ProtocolIEIDCriticalityDiagnostics:
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
		}
	}

	if uEAssociatedLogicalNGConnectionList != nil {
		ran.Log.Debugf("%d UE association(s) has been reset", len(uEAssociatedLogicalNGConnectionList.List))
		for i, item := range uEAssociatedLogicalNGConnectionList.List {
			if item.AMFUENGAPID != nil && item.RANUENGAPID != nil {
				ran.Log.Debugf("%d: AmfUeNgapID[%d] RanUeNgapID[%d]", i+1, item.AMFUENGAPID.Value, item.RANUENGAPID.Value)
			} else if item.AMFUENGAPID != nil {
				ran.Log.Debugf("%d: AmfUeNgapID[%d] RanUeNgapID[-1]", i+1, item.AMFUENGAPID.Value)
			} else if item.RANUENGAPID != nil {
				ran.Log.Debugf("%d: AmfUeNgapID[-1] RanUeNgapID[%d]", i+1, item.RANUENGAPID.Value)
			}
		}
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func HandleUEContextReleaseComplete(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var userLocationInformation *ngapType.UserLocationInformation
	var infoOnRecommendedCellsAndRANNodesForPaging *ngapType.InfoOnRecommendedCellsAndRANNodesForPaging
	var pDUSessionResourceList *ngapType.PDUSessionResourceListCxtRelCpl
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	successfulOutcome := message.SuccessfulOutcome
	if successfulOutcome == nil {
		ran.Log.Errorw("SuccessfulOutcome is nil")
		return
	}
	uEContextReleaseComplete := successfulOutcome.Value.UEContextRelease
	if uEContextReleaseComplete == nil {
		ran.Log.Errorw("NGResetAcknowledge is nil")
		return
	}

	ran.Log.Infow("UE context release completed by the gNB", "gnb_name", ran.Name)

	for _, ie := range uEContextReleaseComplete.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDUserLocationInformation:
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE UserLocationInformation")
		case ngapType.ProtocolIEIDInfoOnRecommendedCellsAndRANNodesForPaging:
			infoOnRecommendedCellsAndRANNodesForPaging = ie.Value.InfoOnRecommendedCellsAndRANNodesForPaging
			ran.Log.Debugln("decode IE InfoOnRecommendedCellsAndRANNodesForPaging")
			if infoOnRecommendedCellsAndRANNodesForPaging != nil {
				ran.Log.Warnw("IE infoOnRecommendedCellsAndRANNodesForPaging is not support")
			}
		case ngapType.ProtocolIEIDPDUSessionResourceListCxtRelCpl:
			pDUSessionResourceList = ie.Value.PDUSessionResourceListCxtRelCpl
			ran.Log.Debugln("decode IE PDUSessionResourceList")
		case ngapType.ProtocolIEIDCriticalityDiagnostics:
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}

	if aMFUENGAPID == nil {
		ran.Log.Errorw("AMFUENGAPID IE missing from UEContextReleaseComplete")
		return
	}

	ranUe := findRanUeByAmfNgapID(ran, aMFUENGAPID)
	if ranUe == nil {
		ran.Log.Errorw("No RanUe Context[AmfUeNgapID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
		cause := ngapType.Cause{
			Present: ngapType.CausePresentRadioNetwork,
			RadioNetwork: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
			},
		}
		ngap_message.SendErrorIndication(ran, nil, nil, &cause, nil)
		return
	}

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}
	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	ranUe.Ran = ran
	amfUe := ranUe.AmfUe
	if amfUe == nil {
		ran.Log.Infow("Release UE Context: RanUe[AmfUeNgapId]", "amf_ue_ngap_id", ranUe.AmfUeNgapId)
		context.DetachSourceUeTargetUe(ranUe)
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorw("UE context release complete failed", "error", err)
		}
		return
	}
	if currentRanUe := amfUe.GetRanUe(ran.AnType); currentRanUe != nil && currentRanUe != ranUe {
		ran.Log.Infow("Release UE Context for stale RanUe[AmfUeNgapId]; keeping current RanUe[AmfUeNgapId]", "amf_ue_ngap_id", ranUe.AmfUeNgapId, "amf_ue_ngap_id_2", currentRanUe.AmfUeNgapId)
		context.DetachSourceUeTargetUe(ranUe)
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorw("UE context release complete failed", "error", err)
		}
		return
	}
	// TODO: AMF shall, if supported, store it and may use it for subsequent paging
	if infoOnRecommendedCellsAndRANNodesForPaging != nil {
		amfUe.InfoOnRecommendedCellsAndRanNodesForPaging = new(context.InfoOnRecommendedCellsAndRanNodesForPaging)

		recommendedCells := &amfUe.InfoOnRecommendedCellsAndRanNodesForPaging.RecommendedCells
		for _, item := range infoOnRecommendedCellsAndRANNodesForPaging.RecommendedCellsForPaging.RecommendedCellList.List {
			recommendedCell := context.RecommendedCell{}
			skipRecommendedCell := false

			switch item.NGRANCGI.Present {
			case ngapType.NGRANCGIPresentNRCGI:
				recommendedCell.NgRanCGI.Present = context.NgRanCgiPresentNRCGI
				recommendedCell.NgRanCGI.NRCGI = new(models.Ncgi)
				plmnID, err := ngapConvert.PlmnIdToModels(item.NGRANCGI.NRCGI.PLMNIdentity)
				if err != nil {
					ran.Log.Errorw("Decode recommended NR CGI PLMN failed", "error", err)
					skipRecommendedCell = true
					break
				}
				plmnIDCopy := plmnID
				recommendedCell.NgRanCGI.NRCGI.PlmnId = plmnIDCopy
				recommendedCell.NgRanCGI.NRCGI.NrCellId = ngapConvert.BitStringToHex(&item.NGRANCGI.NRCGI.NRCellIdentity.Value)
			case ngapType.NGRANCGIPresentEUTRACGI:
				recommendedCell.NgRanCGI.Present = context.NgRanCgiPresentEUTRACGI
				recommendedCell.NgRanCGI.EUTRACGI = new(models.Ecgi)
				plmnID, err := ngapConvert.PlmnIdToModels(item.NGRANCGI.EUTRACGI.PLMNIdentity)
				if err != nil {
					ran.Log.Errorw("Decode recommended EUTRA CGI PLMN failed", "error", err)
					skipRecommendedCell = true
					break
				}
				plmnIDCopy := plmnID
				recommendedCell.NgRanCGI.EUTRACGI.PlmnId = plmnIDCopy
				recommendedCell.NgRanCGI.EUTRACGI.EutraCellId = ngapConvert.BitStringToHex(
					&item.NGRANCGI.EUTRACGI.EUTRACellIdentity.Value)
			}

			if skipRecommendedCell {
				continue
			}

			if item.TimeStayedInCell != nil {
				recommendedCell.TimeStayedInCell = new(int64)
				*recommendedCell.TimeStayedInCell = *item.TimeStayedInCell
			}

			*recommendedCells = append(*recommendedCells, recommendedCell)
		}

		recommendedRanNodes := &amfUe.InfoOnRecommendedCellsAndRanNodesForPaging.RecommendedRanNodes
		ranNodeList := infoOnRecommendedCellsAndRANNodesForPaging.RecommendRANNodesForPaging.RecommendedRANNodeList.List
		for _, item := range ranNodeList {
			recommendedRanNode := context.RecommendRanNode{}

			switch item.AMFPagingTarget.Present {
			case ngapType.AMFPagingTargetPresentGlobalRANNodeID:
				recommendedRanNode.Present = context.RecommendRanNodePresentRanNode
				recommendedRanNode.GlobalRanNodeId = new(models.GlobalRanNodeId)
				// TODO: Convert item.AMFPagingTarget.GlobalRANNodeID with
				// globalRanNodeID, err := ngapConvert.RanIdToModels(item.AMFPagingTarget.GlobalRANNodeID),
				// handle err, then assign recommendedRanNode.GlobalRanNodeId = &globalRanNodeID.
			case ngapType.AMFPagingTargetPresentTAI:
				recommendedRanNode.Present = context.RecommendRanNodePresentTAI
				tai, err := ngapConvert.TaiToModels(*item.AMFPagingTarget.TAI)
				if err != nil {
					ran.Log.Errorw("Decode recommended paging TAI failed", "error", err)
					continue
				}
				recommendedRanNode.Tai = &tai
			}
			*recommendedRanNodes = append(*recommendedRanNodes, recommendedRanNode)
		}
	}

	// for each pduSessionID invoke Nsmf_PDUSession_UpdateSMContext Request
	var cause context.CauseAll
	if tmp, exist := amfUe.GetReleaseCause(ran.AnType); exist {
		if tmp != nil {
			cause = *tmp
		}
	}
	if amfUe.GetOnGoing(ran.AnType).Procedure == context.OnGoingProcedureN2Handover {
		ranUe.Log.Infow("Setting target UE on going procedure to nothing after N2 Handover")
		amfUe.SetOnGoing(ran.AnType, &context.OnGoingProcedureWithPrio{
			Procedure: context.OnGoingProcedureNothing,
		})
	} else {
		if amfUe.State[ran.AnType].Is(context.Registered) {
			ranUe.Log.Infow("Rel Ue Context in GMM-Registered")
			if pDUSessionResourceList != nil {
				for _, pduSessionReourceItem := range pDUSessionResourceList.List {
					pduSessionID := int32(pduSessionReourceItem.PDUSessionID.Value)
					smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
					if !ok {
						recordUnknownSmContext(ranUe, "UEContextReleaseComplete", pduSessionID)
						continue
					}
					response, _, _, err := consumer.SendUpdateSmContextDeactivateUpCnxState(ctx, amfUe, smContext, cause)
					if err != nil {
						ran.Log.Errorw("Send Update SmContextDeactivate UpCnxState failed", "error", err)
					} else if response == nil {
						ran.Log.Errorw("Send Update SmContextDeactivate UpCnxState Error")
					}
				}
			} else {
				ranUe.Log.Infow("Pdu Session IDs not received from gNB, Releasing the UE Context with SMF using local context")
				amfUe.SmContextList.Range(func(key, value interface{}) bool {
					smContext := value.(*context.SmContext)
					response, _, _, err := consumer.SendUpdateSmContextDeactivateUpCnxState(ctx, amfUe, smContext, cause)
					if err != nil {
						ran.Log.Errorw("Send Update SmContextDeactivate UpCnxState failed", "error", err)
					} else if response == nil {
						ran.Log.Errorw("Send Update SmContextDeactivate UpCnxState Error")
					}
					return true
				})
			}
		}
	}

	// Remove UE N2 Connection
	amfUe.SetReleaseCause(ran.AnType, nil)
	switch ranUe.ReleaseAction {
	case context.UeContextN2NormalRelease:
		ran.Log.Infow("UE context release done: N2 connection released, the UE stays registered", amfUe.LogFacts()...)
		// amfUe.DetachRanUe(ran.AnType)
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorw("UE context release complete failed", "error", err)
		}
		amfUe.PublishUeCtxtInfo(ran.AnType)
		context.StoreContextInDB(amfUe)
	case context.UeContextReleaseUeContext:
		ran.Log.Infow("UE context release done: the UE context is removed", amfUe.LogFacts()...)
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorw("UE context release complete failed", "error", err)
		}

		// Valid Security is not exist for this UE then only delete AMfUe Context
		if !amfUe.SecurityContextAvailable {
			ran.Log.Infow("The UE has no valid security context: its AMF context is deleted", amfUe.LogFacts()...)
			// Remove() tears down every access, so force Del regardless of the other access's state.
			amfUe.PublishUeCtxtInfoOnRemoval(ran.AnType)
			amfUe.Remove()
			context.DeleteContextFromDB(amfUe)
		} else {
			amfUe.PublishUeCtxtInfo(ran.AnType)
			context.StoreContextInDB(amfUe)
		}
	case context.UeContextReleaseDueToNwInitiatedDeregistraion:
		ran.Log.Infow("UE context release done (network-initiated deregistration): the UE context is removed", amfUe.LogFacts()...)
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorw("UE context release complete failed", "error", err)
		}
		// Remove() tears down every access, so force Del regardless of the other access's state.
		amfUe.PublishUeCtxtInfoOnRemoval(ran.AnType)
		amfUe.Remove()
		context.DeleteContextFromDB(amfUe)
	case context.UeContextReleaseHandover:
		ran.Log.Infow("UE context release done: released at the source gNB for a handover", amfUe.LogFacts()...)
		// TODO: it's a workaround, need to fix it.
		targetRanUe := context.AMF_Self().RanUeFindByAmfUeNgapID(ranUe.TargetUe.AmfUeNgapId)

		if targetRanUe == nil {
			ran.Log.Errorw("TargetRanUe is nil", "amf_ue_ngap_id", tossilog.Text(ranUe.TargetUe.AmfUeNgapId))
			return
		}
		// If target UE RAN is nil, set it to current RAN
		if targetRanUe.Ran == nil {
			ran.Log.Warnw("TargetRanUe RAN is nil - Setting current RAN for target UE", "amf_ue_ngap_id", tossilog.Text(ranUe.TargetUe.AmfUeNgapId))
			targetRanUe.Ran = ran
		}
		context.DetachSourceUeTargetUe(ranUe)
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorw("UE context release complete failed", "error", err)
		}
		amfUe.AttachRanUe(targetRanUe)
		amfUe.PublishUeCtxtInfo(ran.AnType)
		// Todo: remove indirect tunnel
	default:
		ran.Log.Errorw("Invalid Release Action", "release_action", ranUe.ReleaseAction)
	}
}

func HandlePDUSessionResourceReleaseResponse(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var pDUSessionResourceReleasedList *ngapType.PDUSessionResourceReleasedListRelRes
	var userLocationInformation *ngapType.UserLocationInformation
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	successfulOutcome := message.SuccessfulOutcome
	if successfulOutcome == nil {
		ran.Log.Errorw("SuccessfulOutcome is nil")
		return
	}
	pDUSessionResourceReleaseResponse := successfulOutcome.Value.PDUSessionResourceRelease
	if pDUSessionResourceReleaseResponse == nil {
		ran.Log.Errorw("PDUSessionResourceReleaseResponse is nil")
		return
	}

	ran.Log.Infow("PDU session resources released by the gNB", "gnb_name", ran.Name)

	for _, ie := range pDUSessionResourceReleaseResponse.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUENgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDPDUSessionResourceReleasedListRelRes:
			pDUSessionResourceReleasedList = ie.Value.PDUSessionResourceReleasedListRelRes
			ran.Log.Debugln("decode IE PDUSessionResourceReleasedList")
			if pDUSessionResourceReleasedList == nil {
				ran.Log.Errorw("PDUSessionResourceReleasedList is nil")
				return
			}
		case ngapType.ProtocolIEIDUserLocationInformation:
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE UserLocationInformation")
		case ngapType.ProtocolIEIDCriticalityDiagnostics:
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID IE missing from PDUSessionResourceReleaseResponse")
		return
	}

	ranUe := findRanUeByRanNgapID(ran, rANUENGAPID)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	amfUe := ranUe.AmfUe
	if amfUe == nil {
		ranUe.Log.Errorw("AmfUe is nil")
		return
	}
	if pDUSessionResourceReleasedList != nil {
		ranUe.Log.Debugln("Send PDUSessionResourceReleaseResponseTransfer to SMF")

		for _, item := range pDUSessionResourceReleasedList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := item.PDUSessionResourceReleaseResponseTransfer
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				recordUnknownSmContext(ranUe, "PDUSessionResourceReleaseResponse", pduSessionID)
				continue
			}
			_, responseErr, problemDetail, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
				models.N2SMINFOTYPE_PDU_RES_REL_RSP, transfer)
			if err == nil && smContext != nil {
				smContext.SetPduSessionInActive(true)
			}
			// TODO: error handling
			if err != nil {
				ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceReleaseResponse] failed", "error", err)
			} else if responseErr != nil && responseErr.JsonData != nil && responseErr.JsonData.Error.Cause != nil {
				ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceReleaseResponse] Error", "cause", tossilog.Text(responseErr.JsonData.Error.GetCause()))
			} else if problemDetail != nil {
				ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceReleaseResponse] Failed", "problem_detail", tossilog.Text(problemDetail))
			}
		}
	}
}

func HandleUERadioCapabilityCheckResponse(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var iMSVoiceSupportIndicator *ngapType.IMSVoiceSupportIndicator
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics
	var ranUe *context.RanUe

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	successfulOutcome := message.SuccessfulOutcome
	if successfulOutcome == nil {
		ran.Log.Errorw("SuccessfulOutcome is nil")
		return
	}

	uERadioCapabilityCheckResponse := successfulOutcome.Value.UERadioCapabilityCheck
	if uERadioCapabilityCheckResponse == nil {
		ran.Log.Errorw("UERadioCapabilityCheckResponse is nil")
		return
	}
	ran.Log.Infow("UE radio capability check answered by the gNB", "gnb_name", ran.Name)

	for i := 0; i < len(uERadioCapabilityCheckResponse.ProtocolIEs.List); i++ {
		ie := uERadioCapabilityCheckResponse.ProtocolIEs.List[i]
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDIMSVoiceSupportIndicator:
			iMSVoiceSupportIndicator = ie.Value.IMSVoiceSupportIndicator
			ran.Log.Debugln("decode IE IMSVoiceSupportIndicator")
			if iMSVoiceSupportIndicator == nil {
				ran.Log.Errorw("IMSVoiceSupportIndicator is nil")
				return
			}
		case ngapType.ProtocolIEIDCriticalityDiagnostics:
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}
	if rANUENGAPID == nil {
		ran.Log.Errorw("RanUeNgapID is missing")
		return
	}

	ranUe = ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}

	// TODO: handle iMSVoiceSupportIndicator

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func HandleLocationReportingFailureIndication(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var ranUe *context.RanUe

	var cause *ngapType.Cause

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("Initiating Message is nil")
		return
	}
	locationReportingFailureIndication := initiatingMessage.Value.LocationReportingFailureIndication
	if locationReportingFailureIndication == nil {
		ran.Log.Errorw("LocationReportingFailureIndication is nil")
		return
	}

	ran.Log.Infow("Location reporting failed at the gNB", "gnb_name", ran.Name)

	for i := 0; i < len(locationReportingFailureIndication.ProtocolIEs.List); i++ {
		ie := locationReportingFailureIndication.ProtocolIEs.List[i]
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDCause:
			cause = ie.Value.Cause
			ran.Log.Debugln("decode IE Cause")
			if cause == nil {
				ran.Log.Errorw("Cause is nil")
				return
			}
		}
	}

	if cause == nil {
		ran.Log.Errorw("Cause is nil")
		return
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RanUeNgapID is nil")
		return
	}

	printAndGetCause(ran, cause)

	ranUe = ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}
}

func HandleInitialUEMessage(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU, sctplbMsg *tossiAmfServer.SctplbMessage) {
	amfSelf := context.AMF_Self()

	var rANUENGAPID *ngapType.RANUENGAPID
	var nASPDU *ngapType.NASPDU
	var userLocationInformation *ngapType.UserLocationInformation
	var rRCEstablishmentCause *ngapType.RRCEstablishmentCause
	var fiveGSTMSI *ngapType.FiveGSTMSI
	// var aMFSetID *ngapType.AMFSetID
	var uEContextRequest *ngapType.UEContextRequest
	// var allowedNSSAI *ngapType.AllowedNSSAI

	var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList

	if !amfSelf.Rcvd {
		logger.NgapLog.Errorw("AMF not ready to handle signalling traffic")
		return
	}

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}

	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("Initiating Message is nil")
		return
	}
	initialUEMessage := initiatingMessage.Value.InitialUEMessage
	if initialUEMessage == nil {
		ran.Log.Errorw("InitialUEMessage is nil")
		return
	}

	// When enableDBStore is enabled, if AMF restarts, the AmfRan
	// will not have RANID information because NG setup is not
	// done. It will be populated from the RAN structure stored in DB

	// 38413 10.4, logical error case2, checking InitialUE is recevived before NgSetup Message
	if !amfSelf.EnableSctpLb {
		if ran.RanId == nil {
			procedureCode := ngapType.ProcedureCodeInitialUEMessage
			triggeringMessage := ngapType.TriggeringMessagePresentInitiatingMessage
			procedureCriticality := ngapType.CriticalityPresentIgnore
			criticalityDiagnostics := buildCriticalityDiagnostics(&procedureCode, &triggeringMessage, &procedureCriticality,
				nil)
			cause := ngapType.Cause{
				Present: ngapType.CausePresentProtocol,
				Protocol: &ngapType.CauseProtocol{
					Value: ngapType.CauseProtocolPresentMessageNotCompatibleWithReceiverState,
				},
			}
			ngap_message.SendErrorIndication(ran, nil, nil, &cause, &criticalityDiagnostics)
			return
		}
	}

	ran.Log.Infow("UE arrived at the gNB (Initial UE Message)", "gnb_name", ran.Name)

	for _, ie := range initialUEMessage.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDRANUENGAPID: // reject
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				item := buildCriticalityDiagnosticsIEItem(
					ngapType.ProtocolIEIDRANUENGAPID)
				iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
			}
		case ngapType.ProtocolIEIDNASPDU: // reject
			nASPDU = ie.Value.NASPDU
			ran.Log.Debugln("decode IE NasPdu")
			if nASPDU == nil {
				ran.Log.Errorw("NasPdu is nil")
				item := buildCriticalityDiagnosticsIEItem(ngapType.ProtocolIEIDNASPDU)
				iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
			}
		case ngapType.ProtocolIEIDUserLocationInformation: // reject
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE UserLocationInformation")
			if userLocationInformation == nil {
				ran.Log.Errorw("UserLocationInformation is nil")
				item := buildCriticalityDiagnosticsIEItem(
					ngapType.ProtocolIEIDUserLocationInformation)
				iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
			}
		case ngapType.ProtocolIEIDRRCEstablishmentCause: // ignore
			rRCEstablishmentCause = ie.Value.RRCEstablishmentCause
			ran.Log.Debugln("decode IE RRCEstablishmentCause")
		case ngapType.ProtocolIEIDFiveGSTMSI: // optional, reject
			fiveGSTMSI = ie.Value.FiveGSTMSI
			ran.Log.Debugln("decode IE 5G-S-TMSI")
		case ngapType.ProtocolIEIDAMFSetID: // optional, ignore
			// aMFSetID = ie.Value.AMFSetID
			ran.Log.Debugln("decode IE AmfSetID")
		case ngapType.ProtocolIEIDUEContextRequest: // optional, ignore
			uEContextRequest = ie.Value.UEContextRequest
			ran.Log.Debugln("decode IE UEContextRequest")
		case ngapType.ProtocolIEIDAllowedNSSAI: // optional, reject
			// allowedNSSAI = ie.Value.AllowedNSSAI
			ran.Log.Debugln("decode IE Allowed NSSAI")
		}
	}

	if len(iesCriticalityDiagnostics.List) > 0 {
		ran.Log.Debugln("has missing reject IE(s)")

		procedureCode := ngapType.ProcedureCodeInitialUEMessage
		triggeringMessage := ngapType.TriggeringMessagePresentInitiatingMessage
		procedureCriticality := ngapType.CriticalityPresentIgnore
		criticalityDiagnostics := buildCriticalityDiagnostics(&procedureCode, &triggeringMessage, &procedureCriticality,
			&iesCriticalityDiagnostics)
		ngap_message.SendErrorIndication(ran, nil, nil, nil, &criticalityDiagnostics)
		return
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID IE missing from InitialUEMessage")
		return
	}
	if nASPDU == nil {
		ran.Log.Errorw("NASPDU IE missing from InitialUEMessage")
		return
	}

	ranUe := ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if ranUe != nil && ranUe.AmfUe == nil {
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorw("Initial UE message failed", "error", err)
		}
		ranUe = nil
	}
	if ranUe == nil {
		var err error
		ranUe, err = ran.NewRanUe(rANUENGAPID.Value)
		if err != nil {
			ran.Log.Errorw("NewRanUe failed", "error", err)
		}
		ran.Log.Debugf("New RanUe [RanUeNgapID: %d]", ranUe.RanUeNgapId)

		if fiveGSTMSI != nil {
			ranUe.Log.Debug("Receive 5G-S-TMSI")

			servedGuami := amfSelf.ServedGuamiList[0]

			// <5G-S-TMSI> := <AMF Set ID><AMF Pointer><5G-TMSI>
			// GUAMI := <MCC><MNC><AMF Region ID><AMF Set ID><AMF Pointer>
			// 5G-GUTI := <GUAMI><5G-TMSI>
			tmpReginID, _, _ := ngapConvert.AmfIdToNgap(servedGuami.AmfId)
			amfID := ngapConvert.AmfIdToModels(tmpReginID, fiveGSTMSI.AMFSetID.Value, fiveGSTMSI.AMFPointer.Value)

			tmsi := hex.EncodeToString(fiveGSTMSI.FiveGTMSI.Value)

			guti := servedGuami.PlmnId.GetMcc() + servedGuami.PlmnId.GetMnc() + amfID + tmsi

			// TODO: invoke Namf_Communication_UEContextTransfer if serving AMF has changed since
			// last Registration Request procedure
			// Described in TS 23.502 4.2.2.2.2 step 4 (without UDSF deployment)

			if amfUe, ok := amfSelf.AmfUeFindByGuti(guti); !ok {
				ranUe.Log.Warnw("Unknown UE [GUTI]", "guti", guti)
			} else {
				ranUe.Log.Debugf("find AmfUe [GUTI: %s]", guti)
				/* checking the guti-ue belongs to this amf instance */
				if amfSelf.EnableDbStore {
					id, err := amfSelf.Drsm.FindOwnerInt32ID(amfUe.GetTmsi())
					if err != nil {
						ranUe.Log.Errorw("Error checking the guti-ue in this instance", "error", err)
					}
					if id != nil && id.PodName != os.Getenv("HOSTNAME") && amfSelf.EnableSctpLb {
						rsp := &tossiAmfServer.AmfMessage{}
						rsp.VerboseMsg = "Redirect Msg From AMF Pod !"
						rsp.Msgtype = tossiAmfServer.MsgType_REDIRECT_MSG
						rsp.AmfId = os.Getenv("HOSTNAME")
						/* TODO for this release setting pod ip to simplify logic in sctplb */
						rsp.RedirectId = id.PodIp
						rsp.GnbId = ran.GnbId
						rsp.Msg = sctplbMsg.Msg
						if ranUe != nil && ranUe.AmfUe != nil {
							ranUe.AmfUe.Remove()
						} else if ranUe != nil {
							if err := ranUe.Remove(); err != nil {
								ranUe.Log.Errorw("Could not remove ranUe", "ran_ue", err)
							}
						}
						ran.Amf2RanMsgChan <- rsp
						return
					}
				}

				if amfUe.CmConnect(ran.AnType) {
					ranUe.Log.Debug("Implicit Deregistration")
					if currentRanUe := amfUe.GetRanUe(ran.AnType); currentRanUe != nil {
						ranUe.Log.Debugf("RanUeNgapID[%d]", currentRanUe.RanUeNgapId)
					}
					amfUe.DetachRanUe(ran.AnType)
				}
				// TODO: stop Implicit Deregistration timer
				ranUe.Log.Debugf("AmfUe Attach RanUe [RanUeNgapID: %d]", ranUe.RanUeNgapId)
				amfUe.AttachRanUe(ranUe)
			}
		}
	} else {
		ranUe.Ran = ran
		ranUe.AmfUe.AttachRanUe(ranUe)
	}

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}

	if rRCEstablishmentCause != nil {
		ranUe.Log.Debugf("[Initial UE Message] RRC Establishment Cause[%d]", rRCEstablishmentCause.Value)
		ranUe.RRCEstablishmentCause = strconv.Itoa(int(rRCEstablishmentCause.Value))
	}

	if uEContextRequest != nil {
		ran.Log.Debug("Trigger initial Context Setup procedure")
		ranUe.UeContextRequest = true
		// TODO: Trigger Initial Context Setup procedure
	} else {
		ranUe.UeContextRequest = false
	}

	// TS 23.502 4.2.2.2.3 step 6a Nnrf_NFDiscovery_Request (NF type, AMF Set)
	// if aMFSetID != nil {
	// TODO: This is a rerouted message
	// TS 38.413: AMF shall, if supported, use the IE as described in TS 23.502
	// }

	// ng-ran propagate allowedNssai in the rerouted initial ue message (TS 38.413 8.6.5)
	// TS 23.502 4.2.2.2.3 step 4a Nnssf_NSSelection_Get
	// if allowedNSSAI != nil {
	// TODO: AMF should use it as defined in TS 23.502
	// }

	pdu, err := libngap.Encoder(*message)
	if err != nil {
		ran.Log.Errorw("Libngap Encoder failed", "error", err)
	}
	ranUe.InitialUEMessage = pdu
	if amfSelf.EnableSctpLb {
		ranUe.SctplbMsg = sctplbMsg.Msg
	}
	nas.HandleNAS(ctx, ranUe, ngapType.ProcedureCodeInitialUEMessage, nASPDU.Value)
}

func HandlePDUSessionResourceSetupResponse(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var pDUSessionResourceSetupResponseList *ngapType.PDUSessionResourceSetupListSURes
	var pDUSessionResourceFailedToSetupList *ngapType.PDUSessionResourceFailedToSetupListSURes
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	var ranUe *context.RanUe

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	successfulOutcome := message.SuccessfulOutcome
	if successfulOutcome == nil {
		ran.Log.Errorw("SuccessfulOutcome is nil")
		return
	}
	pDUSessionResourceSetupResponse := successfulOutcome.Value.PDUSessionResourceSetup
	if pDUSessionResourceSetupResponse == nil {
		ran.Log.Errorw("PDUSessionResourceSetupResponse is nil")
		return
	}

	ran.Log.Infow("PDU session resources set up by the gNB", "gnb_name", ran.Name)

	for _, ie := range pDUSessionResourceSetupResponse.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // ignore
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
		case ngapType.ProtocolIEIDRANUENGAPID: // ignore
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
		case ngapType.ProtocolIEIDPDUSessionResourceSetupListSURes: // ignore
			pDUSessionResourceSetupResponseList = ie.Value.PDUSessionResourceSetupListSURes
			ran.Log.Debugln("decode IE PDUSessionResourceSetupListSURes")
		case ngapType.ProtocolIEIDPDUSessionResourceFailedToSetupListSURes: // ignore
			pDUSessionResourceFailedToSetupList = ie.Value.PDUSessionResourceFailedToSetupListSURes
			ran.Log.Debugln("decode IE PDUSessionResourceFailedToSetupListSURes")
		case ngapType.ProtocolIEIDCriticalityDiagnostics: // optional, ignore
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}

	if rANUENGAPID != nil {
		ranUe = ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
		if ranUe == nil {
			ran.Log.Warnw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		}
	}

	if aMFUENGAPID != nil {
		ranUe = context.AMF_Self().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
		if ranUe == nil {
			ran.Log.Warnw("No UE Context[AmfUeNgapID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
			return
		}
	}

	if ranUe != nil {
		ranUe.Ran = ran
		ranUe.Log.Debugf("AmfUeNgapID[%d] RanUeNgapID[%d]", ranUe.AmfUeNgapId, ranUe.RanUeNgapId)
		amfUe := ranUe.AmfUe
		if amfUe == nil {
			ranUe.Log.Errorw("AmfUe is nil")
			return
		}

		if pDUSessionResourceSetupResponseList != nil {
			ranUe.Log.Debugln("Send PDUSessionResourceSetupResponseTransfer to SMF")

			for _, item := range pDUSessionResourceSetupResponseList.List {
				pduSessionID := int32(item.PDUSessionID.Value)
				transfer := item.PDUSessionResourceSetupResponseTransfer
				smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
				if !ok {
					recordUnknownSmContext(ranUe, "PDUSessionResourceSetupResponse", pduSessionID)
					continue
				}
				response, errResponse, _, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
					models.N2SMINFOTYPE_PDU_RES_SETUP_RSP, transfer)
				if err != nil {
					ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceSetupResponseTransfer] failed", "error", err)
				}
				// RAN initiated QoS Flow Mobility in subclause 5.2.2.3.7
				if response != nil && response.BinaryDataN2SmInformation != nil {
					// TODO: n2SmInfo send to RAN
				} else if response == nil {
					// TODO: error handling
					ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceSetupResponseTransfer] Error: received error response from SMF")
					if errResponse != nil {
						responseData := errResponse.GetJsonData()
						n1Msg, err := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN1SmMessage())
						if err != nil {
							ranUe.Log.Errorw("ReadAll BinaryDataN1SmMessage failed", "error", err)
						}
						n2Info, err := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN2SmInformation())
						if err != nil {
							ranUe.Log.Errorw("ReadAll BinaryDataN2SmInformation failed", "error", err)
						}
						BuildAndSendN1N2Msg(ranUe, ran.AnType, n1Msg, n2Info, responseData.GetN2SmInfoType(), pduSessionID)
					}
				}
			}
		}

		if pDUSessionResourceFailedToSetupList != nil {
			ranUe.Log.Debugln("Send PDUSessionResourceSetupUnsuccessfulTransfer to SMF")

			for _, item := range pDUSessionResourceFailedToSetupList.List {
				pduSessionID := int32(item.PDUSessionID.Value)
				transfer := item.PDUSessionResourceSetupUnsuccessfulTransfer
				smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
				if !ok {
					recordUnknownSmContext(ranUe, "PDUSessionResourceSetupResponse", pduSessionID)
					continue
				}
				_, _, _, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
					models.N2SMINFOTYPE_PDU_RES_SETUP_FAIL, transfer)
				if err != nil {
					ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceSetupUnsuccessfulTransfer] failed", "error", err)
				}

				// if response != nil && response.BinaryDataN2SmInformation != nil {
				// TODO: n2SmInfo send to RAN
				// } else if response == nil {
				// TODO: error handling
				// }
			}
		}

		// store context in DB. PDU Establishment is complete.
		amfUe.PublishUeCtxtInfo(ran.AnType)
		context.StoreContextInDB(amfUe)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func BuildAndSendN1N2Msg(ranUe *context.RanUe, anType models.AccessType, n1Msg, n2Info []byte, N2SmInfoType models.N2SmInfoType, pduSessId int32) {
	amfUe := ranUe.AmfUe
	if n2Info != nil {
		switch N2SmInfoType {
		case models.N2SMINFOTYPE_PDU_RES_REL_CMD:
			ranUe.Log.Debugln("AMF Transfer NGAP PDU Session Resource Rel Co from SMF")
			var nasPdu []byte
			if n1Msg != nil {
				pduSessionId := uint8(pduSessId)
				var err error
				nasPdu, err = gmm_message.BuildDLNASTransport(
					amfUe, anType, nasMessage.PayloadContainerTypeN1SMInfo, n1Msg, pduSessionId, nil, nil, 0)
				if err != nil {
					ranUe.Log.Warnw("GMM Message build DL NAS Transport filaed", "error", err)
				}
			}
			list := ngapType.PDUSessionResourceToReleaseListRelCmd{}
			ngap_message.AppendPDUSessionResourceToReleaseListRelCmd(&list, pduSessId, n2Info)
			ngap_message.SendPDUSessionResourceReleaseCommand(ranUe, nasPdu, list)
		}
	}
}

func HandlePDUSessionResourceModifyResponse(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var pduSessionResourceModifyResponseList *ngapType.PDUSessionResourceModifyListModRes
	var pduSessionResourceFailedToModifyList *ngapType.PDUSessionResourceFailedToModifyListModRes
	var userLocationInformation *ngapType.UserLocationInformation
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	var ranUe *context.RanUe

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	successfulOutcome := message.SuccessfulOutcome
	if successfulOutcome == nil {
		ran.Log.Errorw("SuccessfulOutcome is nil")
		return
	}
	pDUSessionResourceModifyResponse := successfulOutcome.Value.PDUSessionResourceModify
	if pDUSessionResourceModifyResponse == nil {
		ran.Log.Errorw("PDUSessionResourceModifyResponse is nil")
		return
	}

	ran.Log.Infow("PDU session resources modified by the gNB", "gnb_name", ran.Name)

	for _, ie := range pDUSessionResourceModifyResponse.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // ignore
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
		case ngapType.ProtocolIEIDRANUENGAPID: // ignore
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
		case ngapType.ProtocolIEIDPDUSessionResourceModifyListModRes: // ignore
			pduSessionResourceModifyResponseList = ie.Value.PDUSessionResourceModifyListModRes
			ran.Log.Debugln("decode IE PDUSessionResourceModifyListModRes")
		case ngapType.ProtocolIEIDPDUSessionResourceFailedToModifyListModRes: // ignore
			pduSessionResourceFailedToModifyList = ie.Value.PDUSessionResourceFailedToModifyListModRes
			ran.Log.Debugln("decode IE PDUSessionResourceFailedToModifyListModRes")
		case ngapType.ProtocolIEIDUserLocationInformation: // optional, ignore
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE UserLocationInformation")
		case ngapType.ProtocolIEIDCriticalityDiagnostics: // optional, ignore
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}

	if rANUENGAPID != nil {
		ranUe = ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
		if ranUe == nil {
			ran.Log.Warnw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		}
	}

	if aMFUENGAPID != nil {
		ranUe = context.AMF_Self().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
		if ranUe == nil {
			ran.Log.Warnw("No UE Context[AmfUeNgapID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
			return
		}
	}

	if ranUe != nil {
		ranUe.Ran = ran
		ranUe.Log.Debugf("AmfUeNgapID[%d] RanUeNgapID[%d]", ranUe.AmfUeNgapId, ranUe.RanUeNgapId)
		amfUe := ranUe.AmfUe
		if amfUe == nil {
			ranUe.Log.Errorw("AmfUe is nil")
			return
		}

		if pduSessionResourceModifyResponseList != nil {
			ranUe.Log.Debugln("Send PDUSessionResourceModifyResponseTransfer to SMF")

			for _, item := range pduSessionResourceModifyResponseList.List {
				pduSessionID := int32(item.PDUSessionID.Value)
				transfer := item.PDUSessionResourceModifyResponseTransfer
				smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
				if !ok {
					recordUnknownSmContext(ranUe, "PDUSessionResourceModifyResponse", pduSessionID)
					continue
				}
				_, _, _, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
					models.N2SMINFOTYPE_PDU_RES_MOD_RSP, transfer)
				if err != nil {
					ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceModifyResponseTransfer] failed", "error", err)
				}
				// if response != nil && response.BinaryDataN2SmInformation != nil {
				// TODO: n2SmInfo send to RAN
				// } else if response == nil {
				// TODO: error handling
				// }
			}
		}

		if pduSessionResourceFailedToModifyList != nil {
			ranUe.Log.Debugln("send PDUSessionResourceModifyUnsuccessfulTransfer to SMF")

			for _, item := range pduSessionResourceFailedToModifyList.List {
				pduSessionID := int32(item.PDUSessionID.Value)
				transfer := item.PDUSessionResourceModifyUnsuccessfulTransfer
				smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
				if !ok {
					recordUnknownSmContext(ranUe, "PDUSessionResourceModifyResponse", pduSessionID)
					continue
				}
				// response, _, _, err := consumer.SendUpdateSmContextN2Info(amfUe, pduSessionID,
				_, _, _, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
					models.N2SMINFOTYPE_PDU_RES_MOD_FAIL, transfer)
				if err != nil {
					ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceModifyUnsuccessfulTransfer] failed", "error", err)
				}
				// if response != nil && response.BinaryDataN2SmInformation != nil {
				// TODO: n2SmInfo send to RAN
				// } else if response == nil {
				// TODO: error handling
				// }
			}
		}

		if userLocationInformation != nil {
			ranUe.UpdateLocation(userLocationInformation)
		}
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func HandlePDUSessionResourceNotify(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var pDUSessionResourceNotifyList *ngapType.PDUSessionResourceNotifyList
	var pDUSessionResourceReleasedListNot *ngapType.PDUSessionResourceReleasedListNot
	var userLocationInformation *ngapType.UserLocationInformation

	var ranUe *context.RanUe

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	PDUSessionResourceNotify := initiatingMessage.Value.PDUSessionResourceNotify
	if PDUSessionResourceNotify == nil {
		ran.Log.Errorw("PDUSessionResourceNotify is nil")
		return
	}

	for _, ie := range PDUSessionResourceNotify.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID // reject
			ran.Log.Debugln("decode IE AmfUeNgapID")
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID // reject
			ran.Log.Debugln("decode IE RanUeNgapID")
		case ngapType.ProtocolIEIDPDUSessionResourceNotifyList: // reject
			pDUSessionResourceNotifyList = ie.Value.PDUSessionResourceNotifyList
			ran.Log.Debugln("decode IE pDUSessionResourceNotifyList")
			if pDUSessionResourceNotifyList == nil {
				ran.Log.Errorw("PDUSessionResourceNotifyList is nil")
			}
		case ngapType.ProtocolIEIDPDUSessionResourceReleasedListNot: // ignore
			pDUSessionResourceReleasedListNot = ie.Value.PDUSessionResourceReleasedListNot
			ran.Log.Debugln("decode IE PDUSessionResourceReleasedListNot")
			if pDUSessionResourceReleasedListNot == nil {
				ran.Log.Errorw("PDUSessionResourceReleasedListNot is nil")
			}
		case ngapType.ProtocolIEIDUserLocationInformation: // optional, ignore
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE userLocationInformation")
			if userLocationInformation == nil {
				ran.Log.Warnw("UserLocationInformation is nil [optional]")
			}
		}
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID IE missing from PDUSessionResourceNotify")
		return
	}
	if aMFUENGAPID == nil {
		ran.Log.Errorw("AMFUENGAPID IE missing from PDUSessionResourceNotify")
		return
	}
	if pDUSessionResourceNotifyList == nil {
		ran.Log.Errorw("PDUSessionResourceNotifyList IE missing from PDUSessionResourceNotify")
		return
	}

	ranUe = ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Warnw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
	}

	ranUe = context.AMF_Self().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Warnw("No UE Context[AmfUeNgapID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
		return
	}

	ranUe.Ran = ran
	ranUe.Log.Debugf("AmfUeNgapID[%d] RanUeNgapID[%d]", ranUe.AmfUeNgapId, ranUe.RanUeNgapId)
	amfUe := ranUe.AmfUe
	if amfUe == nil {
		ranUe.Log.Errorw("AmfUe is nil")
		return
	}

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}

	ranUe.Log.Debugln("send PDUSessionResourceNotifyTransfer to SMF")

	for _, item := range pDUSessionResourceNotifyList.List {
		pduSessionID := int32(item.PDUSessionID.Value)
		transfer := item.PDUSessionResourceNotifyTransfer
		smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
		if !ok {
			recordUnknownSmContext(ranUe, "PDUSessionResourceNotify", pduSessionID)
			continue
		}
		response, errResponse, problemDetail, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
			models.N2SMINFOTYPE_PDU_RES_NTY, transfer)
		if err != nil {
			ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceNotifyTransfer] failed", "error", err)
		}

		if response != nil {
			responseData := response.GetJsonData()
			n1Msg, err1 := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN1SmMessage())
			if err1 != nil {
				ranUe.Log.Errorw("ReadAll BinaryDataN1SmMessage failed", "error", err1)
			}
			n2Info, err2 := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
			if err2 != nil {
				ranUe.Log.Errorw("ReadAll BinaryDataN2SmInformation failed", "error", err2)
			}
			if n2Info != nil {
				switch responseData.GetN2SmInfoType() {
				case models.N2SMINFOTYPE_PDU_RES_MOD_REQ:
					ranUe.Log.Debugln("AMF Transfer NGAP PDU Resource Modify Req from SMF")
					var nasPdu []byte
					if n1Msg != nil {
						pduSessionId := uint8(pduSessionID)
						nasPdu, err = gmm_message.BuildDLNASTransport(amfUe, ran.AnType, nasMessage.PayloadContainerTypeN1SMInfo, n1Msg, pduSessionId, nil, nil, 0)
						if err != nil {
							ranUe.Log.Warnw("GMM Message build DL NAS Transport filaed", "error", err)
						}
					}
					list := ngapType.PDUSessionResourceModifyListModReq{}
					ngap_message.AppendPDUSessionResourceModifyListModReq(&list, pduSessionID, nasPdu, n2Info)
					ngap_message.SendPDUSessionResourceModifyRequest(ranUe, list)
				}
			}
		} else if errResponse != nil {
			errJSON := errResponse.GetJsonData()
			binaryDataN1SmMessage, err1 := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN1SmMessage())
			if err1 != nil {
				ranUe.Log.Errorw("ReadAll BinaryDataN1SmMessage failed", "error", err1)
			}
			ranUe.Log.Warnw("The SMF refused the PDU session modification", "pdu_session_id", pduSessionID,
				"cause", errJSON.Error.GetCause())
			if binaryDataN1SmMessage != nil {
				gmm_message.SendDLNASTransport(
					ranUe, ran.AnType, nasMessage.PayloadContainerTypeN1SMInfo, binaryDataN1SmMessage, pduSessionID, 0, nil, 0)
			}
			// TODO: handle n2 info transfer
		} else if err != nil {
			return
		} else {
			// TODO: error handling
			ranUe.Log.Errorw("Failed to Update smContext[pduSessionID], Error", "pdu_session_id", pduSessionID, "problem_detail", tossilog.Text(problemDetail))
			return
		}
	}

	if pDUSessionResourceReleasedListNot != nil {
		ranUe.Log.Debugln("send PDUSessionResourceNotifyReleasedTransfer to SMF")
		for _, item := range pDUSessionResourceReleasedListNot.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := item.PDUSessionResourceNotifyReleasedTransfer
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				recordUnknownSmContext(ranUe, "PDUSessionResourceNotify", pduSessionID)
				continue
			}
			response, errResponse, problemDetail, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
				models.N2SMINFOTYPE_PDU_RES_NTY_REL, transfer)
			if err != nil {
				ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceNotifyReleasedTransfer] failed", "error", err)
			}
			if response != nil {
				responseData := response.GetJsonData()
				n1Msg, err1 := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN1SmMessage())
				if err1 != nil {
					ranUe.Log.Errorw("ReadAll BinaryDataN1SmMessage failed", "error", err1)
				}
				n2Info, err2 := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
				if err2 != nil {
					ranUe.Log.Errorw("ReadAll BinaryDataN2SmInformation failed", "error", err2)
				}
				BuildAndSendN1N2Msg(ranUe, ran.AnType, n1Msg, n2Info, responseData.GetN2SmInfoType(), pduSessionID)
			} else if errResponse != nil {
				errJSON := errResponse.JsonData
				binaryDataN1SmMessage, err1 := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN1SmMessage())
				if err1 != nil {
					ranUe.Log.Errorw("ReadAll BinaryDataN1SmMessage failed", "error", err1)
				}
				ranUe.Log.Warnw("The SMF refused the PDU session release", "pdu_session_id", pduSessionID,
					"cause", errJSON.Error.Cause)
				if binaryDataN1SmMessage != nil {
					gmm_message.SendDLNASTransport(ranUe, ran.AnType, nasMessage.PayloadContainerTypeN1SMInfo, binaryDataN1SmMessage, pduSessionID, 0, nil, 0)
				}
			} else if err != nil {
				return
			} else {
				// TODO: error handling
				ranUe.Log.Errorw("Failed to Update smContext[pduSessionID], Error", "pdu_session_id", pduSessionID, "problem_detail", tossilog.Text(problemDetail))
				return
			}
		}
	}
}

func HandlePDUSessionResourceModifyIndication(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var pduSessionResourceModifyIndicationList *ngapType.PDUSessionResourceModifyListModInd

	var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList

	var ranUe *context.RanUe

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage // reject
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		cause := ngapType.Cause{
			Present: ngapType.CausePresentProtocol,
			Protocol: &ngapType.CauseProtocol{
				Value: ngapType.CauseProtocolPresentAbstractSyntaxErrorReject,
			},
		}
		ngap_message.SendErrorIndication(ran, nil, nil, &cause, nil)
		return
	}
	pDUSessionResourceModifyIndication := initiatingMessage.Value.PDUSessionResourceModifyIndication
	if pDUSessionResourceModifyIndication == nil {
		ran.Log.Errorw("PDUSessionResourceModifyIndication is nil")
		cause := ngapType.Cause{
			Present: ngapType.CausePresentProtocol,
			Protocol: &ngapType.CauseProtocol{
				Value: ngapType.CauseProtocolPresentAbstractSyntaxErrorReject,
			},
		}
		ngap_message.SendErrorIndication(ran, nil, nil, &cause, nil)
		return
	}

	ran.Log.Infow("PDU session resource change requested by the gNB", "gnb_name", ran.Name)

	for _, ie := range pDUSessionResourceModifyIndication.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // reject
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				item := buildCriticalityDiagnosticsIEItem(
					ngapType.ProtocolIEIDAMFUENGAPID)
				iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
			}
		case ngapType.ProtocolIEIDRANUENGAPID: // reject
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				item := buildCriticalityDiagnosticsIEItem(
					ngapType.ProtocolIEIDRANUENGAPID)
				iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
			}
		case ngapType.ProtocolIEIDPDUSessionResourceModifyListModInd: // reject
			pduSessionResourceModifyIndicationList = ie.Value.PDUSessionResourceModifyListModInd
			ran.Log.Debugln("decode IE PDUSessionResourceModifyListModInd")
			if pduSessionResourceModifyIndicationList == nil {
				ran.Log.Errorw("PDUSessionResourceModifyListModInd is nil")
				item := buildCriticalityDiagnosticsIEItem(
					ngapType.ProtocolIEIDPDUSessionResourceModifyListModInd)
				iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
			}
		}
	}

	if len(iesCriticalityDiagnostics.List) > 0 {
		ran.Log.Errorw("Has missing reject IE(s)")

		procedureCode := ngapType.ProcedureCodePDUSessionResourceModifyIndication
		triggeringMessage := ngapType.TriggeringMessagePresentInitiatingMessage
		procedureCriticality := ngapType.CriticalityPresentReject
		criticalityDiagnostics := buildCriticalityDiagnostics(&procedureCode, &triggeringMessage, &procedureCriticality,
			&iesCriticalityDiagnostics)
		ngap_message.SendErrorIndication(ran, nil, nil, nil, &criticalityDiagnostics)
		return
	}
	if rANUENGAPID == nil {
		ran.Log.Errorw("RanUeNgapID is missing")
		return
	}
	if pduSessionResourceModifyIndicationList == nil {
		ran.Log.Errorw("PDUSessionResourceModifyListModInd is missing")
		return
	}

	ranUe = ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		cause := ngapType.Cause{
			Present: ngapType.CausePresentRadioNetwork,
			RadioNetwork: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
			},
		}
		ngap_message.SendErrorIndication(ran, nil, nil, &cause, nil)
		return
	}

	ran.Log.Debugf("UE Context AmfUeNgapID[%d] RanUeNgapID[%d]", ranUe.AmfUeNgapId, ranUe.RanUeNgapId)

	amfUe := ranUe.AmfUe
	if amfUe == nil {
		ran.Log.Errorw("AmfUe is nil")
		return
	}

	pduSessionResourceModifyListModCfm := ngapType.PDUSessionResourceModifyListModCfm{}
	pduSessionResourceFailedToModifyListModCfm := ngapType.PDUSessionResourceFailedToModifyListModCfm{}

	ran.Log.Debugln("send PDUSessionResourceModifyIndicationTransfer to SMF")
	for _, item := range pduSessionResourceModifyIndicationList.List {
		pduSessionID := int32(item.PDUSessionID.Value)
		transfer := item.PDUSessionResourceModifyIndicationTransfer
		smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
		if !ok {
			recordUnknownSmContext(ranUe, "PDUSessionResourceModifyIndication", pduSessionID)
			continue
		}
		response, errResponse, _, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
			models.N2SMINFOTYPE_PDU_RES_MOD_IND, transfer)
		if err != nil {
			ran.Log.Errorw("SendUpdateSmContextN2Info failed", "error", err)
		}

		if response != nil && response.BinaryDataN2SmInformation != nil {
			binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
			if err != nil {
				ranUe.Log.Errorw("ReadAll BinaryDataN2SmInformation failed", "error", err)
			}
			ngap_message.AppendPDUSessionResourceModifyListModCfm(&pduSessionResourceModifyListModCfm, int64(pduSessionID),
				binaryDataN2SmInformation)
		}
		if errResponse != nil && errResponse.BinaryDataN2SmInformation != nil {
			binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN2SmInformation())
			if err != nil {
				ranUe.Log.Errorw("ReadAll BinaryDataN2SmInformation failed", "error", err)
			}
			ngap_message.AppendPDUSessionResourceFailedToModifyListModCfm(&pduSessionResourceFailedToModifyListModCfm,
				int64(pduSessionID), binaryDataN2SmInformation)
		}
	}

	ngap_message.SendPDUSessionResourceModifyConfirm(ranUe, pduSessionResourceModifyListModCfm,
		pduSessionResourceFailedToModifyListModCfm, nil)
}

func HandleInitialContextSetupResponse(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var pDUSessionResourceSetupResponseList *ngapType.PDUSessionResourceSetupListCxtRes
	var pDUSessionResourceFailedToSetupList *ngapType.PDUSessionResourceFailedToSetupListCxtRes
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	successfulOutcome := message.SuccessfulOutcome
	if successfulOutcome == nil {
		ran.Log.Errorw("SuccessfulOutcome is nil")
		return
	}
	initialContextSetupResponse := successfulOutcome.Value.InitialContextSetup
	if initialContextSetupResponse == nil {
		ran.Log.Errorw("InitialContextSetupResponse is nil")
		return
	}

	ran.Log.Infow("UE context set up at the gNB (Initial Context Setup)", "gnb_name", ran.Name)

	for _, ie := range initialContextSetupResponse.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Warnw("AmfUeNgapID is nil")
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Warnw("Empty IE in the message: RAN UE NGAP ID", "gnb_name", ran.Name)
			}
		case ngapType.ProtocolIEIDPDUSessionResourceSetupListCxtRes:
			pDUSessionResourceSetupResponseList = ie.Value.PDUSessionResourceSetupListCxtRes
			ran.Log.Debugln("decode IE PDUSessionResourceSetupResponseList")
			if pDUSessionResourceSetupResponseList == nil {
				ran.Log.Warnw("Empty IE in the message: PDU session resource setup response list", "gnb_name", ran.Name)
			}
		case ngapType.ProtocolIEIDPDUSessionResourceFailedToSetupListCxtRes:
			pDUSessionResourceFailedToSetupList = ie.Value.PDUSessionResourceFailedToSetupListCxtRes
			ran.Log.Debugln("decode IE PDUSessionResourceFailedToSetupList")
			if pDUSessionResourceFailedToSetupList == nil {
				ran.Log.Warnw("Empty IE in the message: PDU session resources failed to set up", "gnb_name", ran.Name)
			}
		case ngapType.ProtocolIEIDCriticalityDiagnostics:
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE Criticality Diagnostics")
			if criticalityDiagnostics == nil {
				ran.Log.Warnw("Criticality Diagnostics is nil")
			}
		}
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID IE missing from InitialContextSetupResponse")
		return
	}

	ranUe := findRanUeByRanNgapID(ran, rANUENGAPID)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}
	amfUe := ranUe.AmfUe
	if amfUe == nil {
		ran.Log.Errorw("AmfUe is nil")
		return
	}

	ran.Log.Debugf("RanUeNgapID[%d] AmfUeNgapID[%d]", ranUe.RanUeNgapId, ranUe.AmfUeNgapId)

	if pDUSessionResourceSetupResponseList != nil {
		ranUe.Log.Debugln("send PDUSessionResourceSetupResponseTransfer to SMF")

		for _, item := range pDUSessionResourceSetupResponseList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := item.PDUSessionResourceSetupResponseTransfer
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				recordUnknownSmContext(ranUe, "InitialContextSetupResponse", pduSessionID)
				continue
			}
			// response, _, _, err := consumer.SendUpdateSmContextN2Info(amfUe, pduSessionID,
			response, errResponse, _, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
				models.N2SMINFOTYPE_PDU_RES_SETUP_RSP, transfer)
			if err != nil {
				ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceSetupResponseTransfer] failed", "error", err)
			}
			// RAN initiated QoS Flow Mobility in subclause 5.2.2.3.7
			if response != nil && response.BinaryDataN2SmInformation != nil {
				// TODO: n2SmInfo send to RAN
			} else if response == nil {
				// error handling
				ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceSetupResponseTransfer] Error: received error response from SMF")
				if errResponse != nil {
					responseData := errResponse.GetJsonData()
					n1Msg, err := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN1SmMessage())
					if err != nil {
						ranUe.Log.Errorw("ReadAll BinaryDataN1SmMessage failed", "error", err)
					}
					n2Info, err := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN2SmInformation())
					if err != nil {
						ranUe.Log.Errorw("ReadAll BinaryDataN2SmInformation failed", "error", err)
					}
					BuildAndSendN1N2Msg(ranUe, ran.AnType, n1Msg, n2Info, responseData.GetN2SmInfoType(), pduSessionID)
				}
			}
		}
	}

	if pDUSessionResourceFailedToSetupList != nil {
		ranUe.Log.Debugln("send PDUSessionResourceSetupUnsuccessfulTransfer to SMF")

		for _, item := range pDUSessionResourceFailedToSetupList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := item.PDUSessionResourceSetupUnsuccessfulTransfer
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				recordUnknownSmContext(ranUe, "InitialContextSetupResponse", pduSessionID)
				continue
			}
			// response, _, _, err := consumer.SendUpdateSmContextN2Info(amfUe, pduSessionID,
			_, _, _, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
				models.N2SMINFOTYPE_PDU_RES_SETUP_FAIL, transfer)
			if err != nil {
				ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceSetupUnsuccessfulTransfer] failed", "error", err)
			}

			// if response != nil && response.BinaryDataN2SmInformation != nil {
			// TODO: n2SmInfo send to RAN
			// } else if response == nil {
			// TODO: error handling
			// }
		}
	}

	if ranUe.Ran.AnType == models.ACCESSTYPE_NON_3_GPP_ACCESS {
		ngap_message.SendDownlinkNasTransport(ranUe, amfUe.RegistrationAcceptForNon3GPPAccess, nil)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
	ranUe.RecvdInitialContextSetupResponse = true
	amfUe.PublishUeCtxtInfo(ran.AnType)
	context.StoreContextInDB(amfUe)
}

func HandleInitialContextSetupFailure(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var pDUSessionResourceFailedToSetupList *ngapType.PDUSessionResourceFailedToSetupListCxtFail
	var cause *ngapType.Cause
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	unsuccessfulOutcome := message.UnsuccessfulOutcome
	if unsuccessfulOutcome == nil {
		ran.Log.Errorw("UnsuccessfulOutcome is nil")
		return
	}
	initialContextSetupFailure := unsuccessfulOutcome.Value.InitialContextSetup
	if initialContextSetupFailure == nil {
		ran.Log.Errorw("InitialContextSetupFailure is nil")
		return
	}

	ran.Log.Infow("UE context setup failed at the gNB (Initial Context Setup)", "gnb_name", ran.Name)

	for _, ie := range initialContextSetupFailure.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Warnw("AmfUeNgapID is nil")
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Warnw("Empty IE in the message: RAN UE NGAP ID", "gnb_name", ran.Name)
			}
		case ngapType.ProtocolIEIDPDUSessionResourceFailedToSetupListCxtFail:
			pDUSessionResourceFailedToSetupList = ie.Value.PDUSessionResourceFailedToSetupListCxtFail
			ran.Log.Debugln("decode IE PDUSessionResourceFailedToSetupList")
			if pDUSessionResourceFailedToSetupList == nil {
				ran.Log.Warnw("Empty IE in the message: PDU session resources failed to set up", "gnb_name", ran.Name)
			}
		case ngapType.ProtocolIEIDCause:
			cause = ie.Value.Cause
			ran.Log.Debugln("decode IE Cause")
			if cause == nil {
				ran.Log.Warnw("Cause is nil")
			}
		case ngapType.ProtocolIEIDCriticalityDiagnostics:
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE Criticality Diagnostics")
			if criticalityDiagnostics == nil {
				ran.Log.Warnw("CriticalityDiagnostics is nil")
			}
		}
	}

	printAndGetCause(ran, cause)

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID IE missing from InitialContextSetupFailure")
		return
	}

	ranUe := findRanUeByRanNgapID(ran, rANUENGAPID)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}
	amfUe := ranUe.AmfUe
	if amfUe == nil {
		ran.Log.Errorw("AmfUe is nil")
		return
	}

	if amfUe.T3550 != nil {
		amfUe.T3550.Stop()
		amfUe.T3550 = nil
		amfUe.State[ran.AnType].Set(context.Deregistered)
		amfUe.ClearRegistrationRequestData(ran.AnType)
		context.ReportUeEvent(amfUe, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)
	}
	if pDUSessionResourceFailedToSetupList != nil {
		ranUe.Log.Debugln("Send PDUSessionResourceSetupUnsuccessfulTransfer to SMF")

		for _, item := range pDUSessionResourceFailedToSetupList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := item.PDUSessionResourceSetupUnsuccessfulTransfer
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				// Expected here rather than a fault: the context setup failed, so there
				// is no established session to reconcile and nothing to tell the SMF.
				// Counted under this message so it can be excluded from an alert.
				recordUnknownSmContext(ranUe, "InitialContextSetupFailure", pduSessionID)
				continue
			}
			_, _, _, err := consumer.SendUpdateSmContextN2Info(ctx, amfUe, smContext,
				models.N2SMINFOTYPE_PDU_RES_SETUP_FAIL, transfer)
			if err != nil {
				ranUe.Log.Errorw("SendUpdateSmContextN2Info[PDUSessionResourceSetupUnsuccessfulTransfer] failed", "error", err)
			}

			// if response != nil && response.BinaryDataN2SmInformation != nil {
			// TODO: n2SmInfo send to RAN
			// } else if response == nil {
			// TODO: error handling
			// }
		}
	}
}

func HandleUEContextReleaseRequest(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var pDUSessionResourceList *ngapType.PDUSessionResourceListCxtRelReq
	var cause *ngapType.Cause

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	uEContextReleaseRequest := initiatingMessage.Value.UEContextReleaseRequest
	if uEContextReleaseRequest == nil {
		ran.Log.Errorw("UEContextReleaseRequest is nil")
		return
	}

	ran.Log.Infow("UE context release requested by the gNB", "gnb_name", ran.Name)

	for _, ie := range uEContextReleaseRequest.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDPDUSessionResourceListCxtRelReq:
			pDUSessionResourceList = ie.Value.PDUSessionResourceListCxtRelReq
			ran.Log.Debugln("decode IE Pdu Session Resource List")
		case ngapType.ProtocolIEIDCause:
			cause = ie.Value.Cause
			ran.Log.Debugln("decode IE Cause")
			if cause == nil {
				ran.Log.Warnw("Cause is nil")
			}
		}
	}

	ranUe := findRanUeByAmfNgapID(ran, aMFUENGAPID)
	if ranUe == nil {
		ranUe = findRanUeByRanNgapID(ran, rANUENGAPID)
	}
	if ranUe == nil {
		switch {
		case aMFUENGAPID != nil && rANUENGAPID != nil:
			ran.Log.Errorw("No RanUe Context[AmfUeNgapID]", "amf_ue_ngap_id", aMFUENGAPID.Value, "ran_ue_ngap_id", rANUENGAPID.Value)
		case aMFUENGAPID != nil:
			ran.Log.Errorw("No RanUe Context[AmfUeNgapID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
		case rANUENGAPID != nil:
			ran.Log.Errorw("No RanUe Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		default:
			ran.Log.Errorw("No RanUe Context for UEContextReleaseRequest")
		}
		cause = &ngapType.Cause{
			Present: ngapType.CausePresentRadioNetwork,
			RadioNetwork: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
			},
		}
		ngap_message.SendErrorIndication(ran, nil, nil, cause, nil)
		return
	}

	ranUe.Ran = ran
	ran.Log.Debugf("RanUeNgapID[%d] AmfUeNgapID[%d]", ranUe.RanUeNgapId, ranUe.AmfUeNgapId)

	causeGroup := ngapType.CausePresentRadioNetwork
	causeValue := ngapType.CauseRadioNetworkPresentUnspecified
	if cause != nil {
		causeGroup, causeValue = printAndGetCause(ran, cause)
	}

	amfUe := ranUe.AmfUe
	if amfUe != nil {
		causeAll := context.CauseAll{
			NgapCause: models.NewNgApCause(int32(causeGroup), int32(causeValue)),
		}
		if amfUe.State[ran.AnType].Is(context.Registered) {
			ranUe.Log.Infow("The UE stays registered: only its N2 connection is released")
			if pDUSessionResourceList != nil {
				for _, pduSessionReourceItem := range pDUSessionResourceList.List {
					pduSessionID := int32(pduSessionReourceItem.PDUSessionID.Value)
					smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
					if !ok {
						recordUnknownSmContext(ranUe, "UEContextReleaseRequest", pduSessionID)
						continue
					}
					response, _, _, err := consumer.SendUpdateSmContextDeactivateUpCnxState(ctx, amfUe, smContext, causeAll)
					if err != nil {
						ranUe.Log.Errorw("Send Update SmContextDeactivate UpCnxState failed", "error", err)
					} else if response == nil {
						ranUe.Log.Errorw("Send Update SmContextDeactivate UpCnxState Error")
					}
				}
			} else {
				ranUe.Log.Infow("Pdu Session IDs not received from gNB, Releasing the UE Context with SMF using local context")
				amfUe.SmContextList.Range(func(key, value interface{}) bool {
					smContext := value.(*context.SmContext)
					if !smContext.IsPduSessionActive() {
						ranUe.Log.Infow("Pdu Session is inactive so not sending deactivate to SMF")
						return false
					}
					response, _, _, err := consumer.SendUpdateSmContextDeactivateUpCnxState(ctx, amfUe, smContext, causeAll)
					if err != nil {
						ranUe.Log.Errorw("Send Update SmContextDeactivate UpCnxState failed", "error", err)
					} else if response == nil {
						ranUe.Log.Errorw("Send Update SmContextDeactivate UpCnxState Error")
					}
					return true
				})
			}
		} else {
			ranUe.Log.Infow("The UE is not registered: its context is released")
			amfUe.SmContextList.Range(func(key, value interface{}) bool {
				smContext := value.(*context.SmContext)
				detail, err := consumer.SendReleaseSmContextRequest(amfUe, smContext, &causeAll, "", nil)
				if err != nil {
					ranUe.Log.Errorw("Send ReleaseSmContextRequest failed", "error", err)
				} else if detail != nil {
					ranUe.Log.Errorw("Send ReleaseSmContextRequeste Error", "cause", detail.Cause)
				}
				return true
			})
			ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextReleaseUeContext, causeGroup, causeValue)
			return
		}
	}
	ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextN2NormalRelease, causeGroup, causeValue)
}

func HandleUEContextModificationResponse(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var rRCState *ngapType.RRCState
	var userLocationInformation *ngapType.UserLocationInformation
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	var ranUe *context.RanUe

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	successfulOutcome := message.SuccessfulOutcome
	if successfulOutcome == nil {
		ran.Log.Errorw("SuccessfulOutcome is nil")
		return
	}
	uEContextModificationResponse := successfulOutcome.Value.UEContextModification
	if uEContextModificationResponse == nil {
		ran.Log.Errorw("UEContextModificationResponse is nil")
		return
	}

	ran.Log.Infow("UE context modified at the gNB", "gnb_name", ran.Name)

	for _, ie := range uEContextModificationResponse.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // ignore
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Warnw("AmfUeNgapID is nil")
			}
		case ngapType.ProtocolIEIDRANUENGAPID: // ignore
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Warnw("Empty IE in the message: RAN UE NGAP ID", "gnb_name", ran.Name)
			}
		case ngapType.ProtocolIEIDRRCState: // optional, ignore
			rRCState = ie.Value.RRCState
			ran.Log.Debugln("decode IE RRCState")
		case ngapType.ProtocolIEIDUserLocationInformation: // optional, ignore
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE UserLocationInformation")
		case ngapType.ProtocolIEIDCriticalityDiagnostics: // optional, ignore
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}

	if rANUENGAPID != nil {
		ranUe = ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
		if ranUe == nil {
			ran.Log.Warnw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		}
	}

	if aMFUENGAPID != nil {
		ranUe = context.AMF_Self().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
		if ranUe == nil {
			ran.Log.Warnw("No UE Context[AmfUeNgapID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
			return
		}
	}

	if ranUe != nil {
		ranUe.Ran = ran
		ranUe.Log.Debugf("AmfUeNgapID[%d] RanUeNgapID[%d]", ranUe.AmfUeNgapId, ranUe.RanUeNgapId)

		if rRCState != nil {
			switch rRCState.Value {
			case ngapType.RRCStatePresentInactive:
				ranUe.Log.Debugln("UE RRC State: Inactive")
			case ngapType.RRCStatePresentConnected:
				ranUe.Log.Debugln("UE RRC State: Connected")
			}
		}

		if userLocationInformation != nil {
			ranUe.UpdateLocation(userLocationInformation)
		}
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func HandleUEContextModificationFailure(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var cause *ngapType.Cause
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	var ranUe *context.RanUe

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	unsuccessfulOutcome := message.UnsuccessfulOutcome
	if unsuccessfulOutcome == nil {
		ran.Log.Errorw("UnsuccessfulOutcome is nil")
		return
	}
	uEContextModificationFailure := unsuccessfulOutcome.Value.UEContextModification
	if uEContextModificationFailure == nil {
		ran.Log.Errorw("UEContextModificationFailure is nil")
		return
	}

	ran.Log.Infow("UE context modification failed at the gNB", "gnb_name", ran.Name)

	for _, ie := range uEContextModificationFailure.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // ignore
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Warnw("AmfUeNgapID is nil")
			}
		case ngapType.ProtocolIEIDRANUENGAPID: // ignore
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Warnw("Empty IE in the message: RAN UE NGAP ID", "gnb_name", ran.Name)
			}
		case ngapType.ProtocolIEIDCause: // ignore
			cause = ie.Value.Cause
			ran.Log.Debugln("decode IE Cause")
			if cause == nil {
				ran.Log.Warnw("Cause is nil")
			}
		case ngapType.ProtocolIEIDCriticalityDiagnostics: // optional, ignore
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}

	if rANUENGAPID != nil {
		ranUe = ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
		if ranUe == nil {
			ran.Log.Warnw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		}
	}

	if aMFUENGAPID != nil {
		ranUe = context.AMF_Self().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
		if ranUe == nil {
			ran.Log.Warnw("No UE Context[AmfUeNgapID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
		}
	}

	if ranUe != nil {
		ranUe.Ran = ran
		ran.Log.Debugf("AmfUeNgapID[%d] RanUeNgapID[%d]", ranUe.AmfUeNgapId, ranUe.RanUeNgapId)
	}

	if cause != nil {
		printAndGetCause(ran, cause)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func HandleRRCInactiveTransitionReport(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var rRCState *ngapType.RRCState
	var userLocationInformation *ngapType.UserLocationInformation

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}

	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("Initiating Message is nil")
		return
	}

	rRCInactiveTransitionReport := initiatingMessage.Value.RRCInactiveTransitionReport
	if rRCInactiveTransitionReport == nil {
		ran.Log.Errorw("RRCInactiveTransitionReport is nil")
		return
	}
	ran.Log.Infow("RRC inactive transition reported by the gNB", "gnb_name", ran.Name)

	for i := 0; i < len(rRCInactiveTransitionReport.ProtocolIEs.List); i++ {
		ie := rRCInactiveTransitionReport.ProtocolIEs.List[i]
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // reject
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID: // reject
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRRCState: // ignore
			rRCState = ie.Value.RRCState
			ran.Log.Debugln("decode IE RRCState")
			if rRCState == nil {
				ran.Log.Errorw("RRCState is nil")
				return
			}
		case ngapType.ProtocolIEIDUserLocationInformation: // ignore
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE UserLocationInformation")
			if userLocationInformation == nil {
				ran.Log.Errorw("UserLocationInformation is nil")
				return
			}
		}
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RanUeNgapID is nil")
		return
	}

	ranUe := ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Warnw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
	} else {
		ran.Log.Debugf("RANUENGAPID[%d] AMFUENGAPID[%d]", ranUe.RanUeNgapId, ranUe.AmfUeNgapId)

		if rRCState != nil {
			switch rRCState.Value {
			case ngapType.RRCStatePresentInactive:
				ran.Log.Debugln("UE RRC State: Inactive")
			case ngapType.RRCStatePresentConnected:
				ran.Log.Debugln("UE RRC State: Connected")
			}
		}
		ranUe.UpdateLocation(userLocationInformation)
	}
}

func HandleHandoverNotify(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var userLocationInformation *ngapType.UserLocationInformation

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}

	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("Initiating Message is nil")
		return
	}
	HandoverNotify := initiatingMessage.Value.HandoverNotification
	if HandoverNotify == nil {
		ran.Log.Errorw("HandoverNotify is nil")
		return
	}

	ran.Log.Infow("Handover completed at the target gNB", "gnb_name", ran.Name)

	for i := 0; i < len(HandoverNotify.ProtocolIEs.List); i++ {
		ie := HandoverNotify.ProtocolIEs.List[i]
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AMFUENGAPID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RANUENGAPID is nil")
				return
			}
		case ngapType.ProtocolIEIDUserLocationInformation:
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE userLocationInformation")
			if userLocationInformation == nil {
				ran.Log.Errorw("UserLocationInformation is nil")
				return
			}
		}
	}
	if aMFUENGAPID == nil {
		ran.Log.Errorw("AMFUENGAPID is missing")
		return
	}
	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID is missing")
		return
	}

	targetUe := ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)

	if targetUe == nil {
		ran.Log.Errorw("No RanUe Context[AmfUeNgapID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
		cause := ngapType.Cause{
			Present: ngapType.CausePresentRadioNetwork,
			RadioNetwork: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
			},
		}
		ngap_message.SendErrorIndication(ran, nil, nil, &cause, nil)
		return
	}

	if userLocationInformation != nil {
		targetUe.UpdateLocation(userLocationInformation)
	}
	amfUe := targetUe.AmfUe
	if amfUe == nil {
		ran.Log.Errorw("AmfUe is nil")
		return
	}
	sourceUe := targetUe.SourceUe
	if sourceUe == nil {
		// TODO: Send to S-AMF
		// Desciibed in (23.502 4.9.1.3.3) [conditional] 6a.Namf_Communication_N2InfoNotify.
		ran.Log.Errorw("N2 Handover between AMF has not been implemented yet")
	} else {
		ran.Log.Infow("Handover notification handled", "gnb_name", ran.Name)
		for _, pduSessionid := range targetUe.SuccessPduSessionId {
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionid)
			if !ok {
				recordUnknownSmContext(sourceUe, "HandoverNotify", pduSessionid)
				continue
			}
			_, _, _, err := consumer.SendUpdateSmContextN2HandoverComplete(ctx, amfUe, smContext, "", nil)
			if err != nil {
				ran.Log.Errorw("Send UpdateSmContextN2HandoverComplete failed", "error", err)
			}
		}
		amfUe.AttachRanUe(targetUe)
		context.StoreContextInDB(amfUe)
		ngap_message.SendUEContextReleaseCommand(sourceUe, context.UeContextReleaseHandover, ngapType.CausePresentRadioNetwork,
			ngapType.CauseRadioNetworkPresentSuccessfulHandover)
	}
	targetUe.SentInitialContextSetupRequest = true
	// TODO: The UE initiates Mobility Registration Update procedure as described in clause 4.2.2.2.2.
}

// TS 23.502 4.9.1
func HandlePathSwitchRequest(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var rANUENGAPID *ngapType.RANUENGAPID
	var sourceAMFUENGAPID *ngapType.AMFUENGAPID
	var userLocationInformation *ngapType.UserLocationInformation
	var uESecurityCapabilities *ngapType.UESecurityCapabilities
	var pduSessionResourceToBeSwitchedInDLList *ngapType.PDUSessionResourceToBeSwitchedDLList
	var pduSessionResourceFailedToSetupList *ngapType.PDUSessionResourceFailedToSetupListPSReq

	var ranUe *context.RanUe

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	pathSwitchRequest := initiatingMessage.Value.PathSwitchRequest
	if pathSwitchRequest == nil {
		ran.Log.Errorw("PathSwitchRequest is nil")
		return
	}

	ran.Log.Infow("Path switch requested by the gNB", "gnb_name", ran.Name)

	for _, ie := range pathSwitchRequest.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDRANUENGAPID: // reject
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDSourceAMFUENGAPID: // reject
			sourceAMFUENGAPID = ie.Value.SourceAMFUENGAPID
			ran.Log.Debugln("decode IE SourceAmfUeNgapID")
			if sourceAMFUENGAPID == nil {
				ran.Log.Errorw("SourceAmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDUserLocationInformation: // ignore
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE UserLocationInformation")
		case ngapType.ProtocolIEIDUESecurityCapabilities: // ignore
			uESecurityCapabilities = ie.Value.UESecurityCapabilities
		case ngapType.ProtocolIEIDPDUSessionResourceToBeSwitchedDLList: // reject
			pduSessionResourceToBeSwitchedInDLList = ie.Value.PDUSessionResourceToBeSwitchedDLList
			ran.Log.Debugln("decode IE PDUSessionResourceToBeSwitchedDLList")
			if pduSessionResourceToBeSwitchedInDLList == nil {
				ran.Log.Errorw("PDUSessionResourceToBeSwitchedDLList is nil")
				return
			}
		case ngapType.ProtocolIEIDPDUSessionResourceFailedToSetupListPSReq: // ignore
			pduSessionResourceFailedToSetupList = ie.Value.PDUSessionResourceFailedToSetupListPSReq
			ran.Log.Debugln("decode IE PDUSessionResourceFailedToSetupListPSReq")
		}
	}

	if sourceAMFUENGAPID == nil {
		ran.Log.Errorw("SourceAmfUeNgapID is nil")
		return
	}
	ranUe = context.AMF_Self().RanUeFindByAmfUeNgapID(sourceAMFUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Errorw("Cannot find UE", "source_a_mf_ue_ngap_id", sourceAMFUENGAPID.Value)
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value, nil, nil)
		return
	}

	ranUe.Ran = ran
	ran.Log.Debugf("AmfUeNgapID[%d] RanUeNgapID[%d]", ranUe.AmfUeNgapId, ranUe.RanUeNgapId)

	amfUe := ranUe.AmfUe
	if amfUe == nil {
		ranUe.Log.Errorw("AmfUe is nil")
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value, nil, nil)
		return
	}

	if amfUe.SecurityContextIsValid() {
		// Update NH
		amfUe.UpdateNH()
	} else {
		ranUe.Log.Errorw("No Security Context", "supi", amfUe.GetSupi())
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value, nil, nil)
		return
	}

	if uESecurityCapabilities != nil {
		// UESecurityCapabilities has CRITICALITY ignore in PathSwitchRequest
		// (TS 38.413, PathSwitchRequestIEs). BIT STRING (SIZE(16,...)) must be
		// at least 2 bytes; when the APER extension bit is set the decoder may
		// return fewer bytes. Guard against that to avoid an index panic.
		if len(uESecurityCapabilities.NRencryptionAlgorithms.Value.Bytes) < 2 ||
			len(uESecurityCapabilities.NRintegrityProtectionAlgorithms.Value.Bytes) < 2 {
			ran.Log.Warnw("UESecurityCapabilities bit string too short in PathSwitchRequest; ignoring IE per TS 38.413 PathSwitchRequestIEs criticality IGNORE")
		} else {
			amfUe.UESecurityCapability.SetEA1_128_5G((uESecurityCapabilities.NRencryptionAlgorithms.Value.Bytes[0] & 0x80) >> 7)
			amfUe.UESecurityCapability.SetEA2_128_5G((uESecurityCapabilities.NRencryptionAlgorithms.Value.Bytes[0] & 0x40) >> 6)
			amfUe.UESecurityCapability.SetEA3_128_5G((uESecurityCapabilities.NRencryptionAlgorithms.Value.Bytes[0] & 0x20) >> 5)
			amfUe.UESecurityCapability.SetIA1_128_5G((uESecurityCapabilities.NRintegrityProtectionAlgorithms.Value.Bytes[0] & 0x80) >> 7)
			amfUe.UESecurityCapability.SetIA2_128_5G((uESecurityCapabilities.NRintegrityProtectionAlgorithms.Value.Bytes[0] & 0x40) >> 6)
			amfUe.UESecurityCapability.SetIA3_128_5G((uESecurityCapabilities.NRintegrityProtectionAlgorithms.Value.Bytes[0] & 0x20) >> 5)
			// not support any E-UTRA algorithms
		}
	}

	if rANUENGAPID != nil {
		ranUe.RanUeNgapId = rANUENGAPID.Value
	}

	ranUe.UpdateLocation(userLocationInformation)

	var pduSessionResourceSwitchedList ngapType.PDUSessionResourceSwitchedList
	var pduSessionResourceReleasedListPSAck ngapType.PDUSessionResourceReleasedListPSAck
	var pduSessionResourceReleasedListPSFail ngapType.PDUSessionResourceReleasedListPSFail

	if pduSessionResourceToBeSwitchedInDLList != nil {
		for _, item := range pduSessionResourceToBeSwitchedInDLList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := item.PathSwitchRequestTransfer
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				recordUnknownSmContext(ranUe, "PathSwitchRequest", pduSessionID)
				continue
			}
			response, errResponse, _, err := consumer.SendUpdateSmContextXnHandover(ctx, amfUe, smContext,
				models.N2SMINFOTYPE_PATH_SWITCH_REQ, transfer)
			if err != nil {
				ranUe.Log.Errorw("SendUpdateSmContextXnHandover[PathSwitchRequestTransfer] failed", "error", err)
			}
			if response != nil && response.GetBinaryDataN2SmInformation() != nil {
				pduSessionResourceSwitchedItem := ngapType.PDUSessionResourceSwitchedItem{}
				pduSessionResourceSwitchedItem.PDUSessionID.Value = int64(pduSessionID)
				binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
				if err != nil {
					ranUe.Log.Errorw("ReadAll from response.BinaryDataN2SmInformation failed", "error", err)
				}
				pduSessionResourceSwitchedItem.PathSwitchRequestAcknowledgeTransfer = binaryDataN2SmInformation
				pduSessionResourceSwitchedList.List = append(pduSessionResourceSwitchedList.List, pduSessionResourceSwitchedItem)
			}
			if errResponse != nil && errResponse.GetBinaryDataN2SmInformation() != nil {
				pduSessionResourceReleasedItem := ngapType.PDUSessionResourceReleasedItemPSFail{}
				pduSessionResourceReleasedItem.PDUSessionID.Value = int64(pduSessionID)
				binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN2SmInformation())
				if err != nil {
					ranUe.Log.Errorw("ReadAll from errResponse.BinaryDataN2SmInformation failed", "error", err)
				}
				pduSessionResourceReleasedItem.PathSwitchRequestUnsuccessfulTransfer = binaryDataN2SmInformation
				pduSessionResourceReleasedListPSFail.List = append(pduSessionResourceReleasedListPSFail.List,
					pduSessionResourceReleasedItem)
			}
		}
	}

	if pduSessionResourceFailedToSetupList != nil {
		for _, item := range pduSessionResourceFailedToSetupList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := item.PathSwitchRequestSetupFailedTransfer
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				recordUnknownSmContext(ranUe, "PathSwitchRequest", pduSessionID)
				continue
			}
			response, errResponse, _, err := consumer.SendUpdateSmContextXnHandoverFailed(ctx, amfUe, smContext,
				models.N2SMINFOTYPE_PATH_SWITCH_SETUP_FAIL, transfer)
			if err != nil {
				ranUe.Log.Errorw("SendUpdateSmContextXnHandoverFailed[PathSwitchRequestSetupFailedTransfer] failed", "error", err)
			}
			if response != nil && response.GetBinaryDataN2SmInformation() != nil {
				pduSessionResourceReleasedItem := ngapType.PDUSessionResourceReleasedItemPSAck{}
				pduSessionResourceReleasedItem.PDUSessionID.Value = int64(pduSessionID)
				binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
				if err != nil {
					ranUe.Log.Errorw("ReadAll from response.BinaryDataN2SmInformation failed", "error", err)
				}
				pduSessionResourceReleasedItem.PathSwitchRequestUnsuccessfulTransfer = binaryDataN2SmInformation
				pduSessionResourceReleasedListPSAck.List = append(pduSessionResourceReleasedListPSAck.List,
					pduSessionResourceReleasedItem)
			}
			if errResponse != nil && errResponse.GetBinaryDataN2SmInformation() != nil {
				pduSessionResourceReleasedItem := ngapType.PDUSessionResourceReleasedItemPSFail{}
				pduSessionResourceReleasedItem.PDUSessionID.Value = int64(pduSessionID)
				binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN2SmInformation())
				if err != nil {
					ranUe.Log.Errorw("ReadAll from errResponse.BinaryDataN2SmInformation failed", "error", err)
				}
				pduSessionResourceReleasedItem.PathSwitchRequestUnsuccessfulTransfer = binaryDataN2SmInformation
				pduSessionResourceReleasedListPSFail.List = append(pduSessionResourceReleasedListPSFail.List,
					pduSessionResourceReleasedItem)
			}
		}
	}

	// TS 23.502 4.9.1.2.2 step 7: send ack to Target NG-RAN. If none of the requested PDU Sessions have been switched
	// successfully, the AMF shall send an N2 Path Switch Request Failure message to the Target NG-RAN
	if len(pduSessionResourceSwitchedList.List) > 0 {
		// TODO: set newSecurityContextIndicator to true if there is a new security context
		err := ranUe.SwitchToRan(ran, rANUENGAPID.Value)
		if err != nil {
			ranUe.Log.Errorw("Path switch request failed", "error", err)
			return
		}
		context.StoreContextInDB(amfUe)
		ngap_message.SendPathSwitchRequestAcknowledge(ranUe, pduSessionResourceSwitchedList,
			pduSessionResourceReleasedListPSAck, false, nil, nil, nil)
	} else if len(pduSessionResourceReleasedListPSFail.List) > 0 {
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value,
			&pduSessionResourceReleasedListPSFail, nil)
	} else {
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value, nil, nil)
	}
}

func HandleHandoverRequestAcknowledge(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var pDUSessionResourceAdmittedList *ngapType.PDUSessionResourceAdmittedList
	var pDUSessionResourceFailedToSetupListHOAck *ngapType.PDUSessionResourceFailedToSetupListHOAck
	var targetToSourceTransparentContainer *ngapType.TargetToSourceTransparentContainer
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	successfulOutcome := message.SuccessfulOutcome
	if successfulOutcome == nil {
		ran.Log.Errorw("SuccessfulOutcome is nil")
		return
	}
	handoverRequestAcknowledge := successfulOutcome.Value.HandoverResourceAllocation // reject
	if handoverRequestAcknowledge == nil {
		ran.Log.Errorw("HandoverRequestAcknowledge is nil")
		return
	}

	ran.Log.Infow("Handover accepted by the target gNB", "gnb_name", ran.Name)

	for _, ie := range handoverRequestAcknowledge.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // ignore
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
		case ngapType.ProtocolIEIDRANUENGAPID: // ignore
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
		case ngapType.ProtocolIEIDPDUSessionResourceAdmittedList: // ignore
			pDUSessionResourceAdmittedList = ie.Value.PDUSessionResourceAdmittedList
			ran.Log.Debugln("decode IE PduSessionResourceAdmittedList")
		case ngapType.ProtocolIEIDPDUSessionResourceFailedToSetupListHOAck: // ignore
			pDUSessionResourceFailedToSetupListHOAck = ie.Value.PDUSessionResourceFailedToSetupListHOAck
			ran.Log.Debugln("decode IE PduSessionResourceFailedToSetupListHOAck")
		case ngapType.ProtocolIEIDTargetToSourceTransparentContainer: // reject
			targetToSourceTransparentContainer = ie.Value.TargetToSourceTransparentContainer
			ran.Log.Debugln("decode IE TargetToSourceTransparentContainer")
		case ngapType.ProtocolIEIDCriticalityDiagnostics: // ignore
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}
	if targetToSourceTransparentContainer == nil {
		ran.Log.Errorw("TargetToSourceTransparentContainer is nil")
		item := buildCriticalityDiagnosticsIEItem(
			ngapType.ProtocolIEIDTargetToSourceTransparentContainer)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	}
	if len(iesCriticalityDiagnostics.List) > 0 {
		ran.Log.Errorw("Has missing reject IE(s)")

		procedureCode := ngapType.ProcedureCodeHandoverResourceAllocation
		triggeringMessage := ngapType.TriggeringMessagePresentSuccessfulOutcome
		procedureCriticality := ngapType.CriticalityPresentReject
		criticalityDiagnostics := buildCriticalityDiagnostics(&procedureCode, &triggeringMessage,
			&procedureCriticality, &iesCriticalityDiagnostics)
		ngap_message.SendErrorIndication(ran, nil, nil, nil, &criticalityDiagnostics)
		return
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	if aMFUENGAPID == nil {
		ran.Log.Errorw("AMFUENGAPID is missing")
		return
	}
	targetUe := context.AMF_Self().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
	if targetUe == nil {
		ran.Log.Errorw("No UE Context[AMFUENGAPID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
		return
	}

	if rANUENGAPID != nil {
		targetUe.RanUeNgapId = rANUENGAPID.Value
	}

	targetUe.Ran = ran
	ran.Log.Debugf("Target Ue RanUeNgapID[%d] AmfUeNgapID[%d]", targetUe.RanUeNgapId, targetUe.AmfUeNgapId)

	amfUe := targetUe.AmfUe
	if amfUe == nil {
		targetUe.Log.Errorw("AmfUe is nil")
		return
	}

	var pduSessionResourceHandoverList ngapType.PDUSessionResourceHandoverList
	var pduSessionResourceToReleaseList ngapType.PDUSessionResourceToReleaseListHOCmd

	// describe in 23.502 4.9.1.3.2 step11
	if pDUSessionResourceAdmittedList != nil {
		for _, item := range pDUSessionResourceAdmittedList.List {
			pduSessionID := item.PDUSessionID.Value
			transfer := item.HandoverRequestAcknowledgeTransfer
			pduSessionId := int32(pduSessionID)
			smContext, exist := amfUe.SmContextFindByPDUSessionID(pduSessionId)
			if !exist {
				recordUnknownSmContext(targetUe, "HandoverRequestAcknowledge", pduSessionId)
				continue
			}

			response, errResponse, problemDetails, err := consumer.SendUpdateSmContextN2HandoverPrepared(ctx, amfUe,
				smContext, models.N2SMINFOTYPE_HANDOVER_REQ_ACK, transfer)
			if err != nil {
				targetUe.Log.Errorw("Send HandoverRequestAcknowledgeTransfer failed", "error", err)
			}
			if problemDetails != nil {
				targetUe.Log.Warnw("ProblemDetails[status]", "status", problemDetails.GetStatus(), "cause", problemDetails.GetCause())
			}
			if response != nil && response.GetBinaryDataN2SmInformation() != nil {
				handoverItem := ngapType.PDUSessionResourceHandoverItem{}
				handoverItem.PDUSessionID = item.PDUSessionID
				binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
				if err != nil {
					targetUe.Log.Errorw("ReadAll from response.BinaryDataN2SmInformation failed", "error", err)
				}
				handoverItem.HandoverCommandTransfer = binaryDataN2SmInformation
				pduSessionResourceHandoverList.List = append(pduSessionResourceHandoverList.List, handoverItem)
				targetUe.SuccessPduSessionId = append(targetUe.SuccessPduSessionId, pduSessionId)
			}
			if errResponse != nil && errResponse.GetBinaryDataN2SmInformation() != nil {
				releaseItem := ngapType.PDUSessionResourceToReleaseItemHOCmd{}
				releaseItem.PDUSessionID = item.PDUSessionID
				binaryDataN2SmInformation, err := util.ReadAndCleanupBinaryTempFile(errResponse.GetBinaryDataN2SmInformation())
				if err != nil {
					targetUe.Log.Errorw("ReadAll from errResponse.BinaryDataN2SmInformation failed", "error", err)
				}
				releaseItem.HandoverPreparationUnsuccessfulTransfer = binaryDataN2SmInformation
				pduSessionResourceToReleaseList.List = append(pduSessionResourceToReleaseList.List, releaseItem)
			}
		}
	}

	if pDUSessionResourceFailedToSetupListHOAck != nil {
		for _, item := range pDUSessionResourceFailedToSetupListHOAck.List {
			pduSessionID := item.PDUSessionID.Value
			transfer := item.HandoverResourceAllocationUnsuccessfulTransfer
			pduSessionId := int32(pduSessionID)
			smContext, exist := amfUe.SmContextFindByPDUSessionID(pduSessionId)
			if !exist {
				recordUnknownSmContext(targetUe, "HandoverRequestAcknowledge", pduSessionId)
				continue
			}

			_, _, problemDetails, err := consumer.SendUpdateSmContextN2HandoverPrepared(ctx, amfUe, smContext,
				models.N2SMINFOTYPE_HANDOVER_RES_ALLOC_FAIL, transfer)
			if err != nil {
				targetUe.Log.Errorw("Send HandoverResourceAllocationUnsuccessfulTransfer failed", "error", err)
			}
			if problemDetails != nil {
				targetUe.Log.Warnw("ProblemDetails[status]", "status", problemDetails.Status, "cause", problemDetails.Cause)
			}
		}
	}

	sourceUe := targetUe.SourceUe
	if sourceUe == nil {
		// TODO: Send Namf_Communication_CreateUEContext Response to S-AMF
		ran.Log.Errorw("Handover between different Ue has not been implement yet")
	} else {
		ran.Log.Debugf("source: RanUeNgapID[%d] AmfUeNgapID[%d]", sourceUe.RanUeNgapId, sourceUe.AmfUeNgapId)
		ran.Log.Debugf("target: RanUeNgapID[%d] AmfUeNgapID[%d]", targetUe.RanUeNgapId, targetUe.AmfUeNgapId)
		if len(pduSessionResourceHandoverList.List) == 0 {
			targetUe.Log.Infow("Handover preparation failed: the target gNB or system could not take the UE")
			cause := &ngapType.Cause{
				Present: ngapType.CausePresentRadioNetwork,
				RadioNetwork: &ngapType.CauseRadioNetwork{
					Value: ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem,
				},
			}
			ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, nil)
			return
		}
		ngap_message.SendHandoverCommand(sourceUe, pduSessionResourceHandoverList, pduSessionResourceToReleaseList,
			*targetToSourceTransparentContainer, nil)
	}
}

func HandleHandoverFailure(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var cause *ngapType.Cause
	var targetUe *context.RanUe
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}

	unsuccessfulOutcome := message.UnsuccessfulOutcome // reject
	if unsuccessfulOutcome == nil {
		ran.Log.Errorw("Unsuccessful Message is nil")
		return
	}

	handoverFailure := unsuccessfulOutcome.Value.HandoverResourceAllocation
	if handoverFailure == nil {
		ran.Log.Errorw("HandoverFailure is nil")
		return
	}

	for _, ie := range handoverFailure.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // ignore
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
		case ngapType.ProtocolIEIDCause: // ignore
			cause = ie.Value.Cause
			ran.Log.Debugln("decode IE Cause")
		case ngapType.ProtocolIEIDCriticalityDiagnostics: // ignore
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}

	causePresent := ngapType.CausePresentRadioNetwork
	causeValue := ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem
	if cause != nil {
		causePresent, causeValue = printAndGetCause(ran, cause)
	} else {
		ran.Log.Warnw("Cause IE missing from HandoverFailure; using default")
		cause = &ngapType.Cause{
			Present: causePresent,
			RadioNetwork: &ngapType.CauseRadioNetwork{
				Value: causeValue,
			},
		}
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	if aMFUENGAPID == nil {
		ran.Log.Errorw("AMFUENGAPID IE missing from HandoverFailure")
		return
	}

	targetUe = context.AMF_Self().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)

	if targetUe == nil {
		ran.Log.Errorw("No UE Context[AmfUENGAPID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
		cause := ngapType.Cause{
			Present: ngapType.CausePresentRadioNetwork,
			RadioNetwork: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
			},
		}
		ngap_message.SendErrorIndication(ran, nil, nil, &cause, nil)
		return
	}

	targetUe.Ran = ran
	sourceUe := targetUe.SourceUe
	if sourceUe == nil {
		// TODO: handle N2 Handover between AMF
		ran.Log.Errorw("N2 Handover between AMF has not been implemented yet")
	} else {
		amfUe := targetUe.AmfUe
		if amfUe != nil {
			amfUe.SmContextList.Range(func(key, value interface{}) bool {
				pduSessionID := key.(int32)
				smContext := value.(*context.SmContext)
				causeAll := context.CauseAll{
					NgapCause: models.NewNgApCause(int32(causePresent), int32(causeValue)),
				}
				_, _, _, err := consumer.SendUpdateSmContextN2HandoverCanceled(ctx, amfUe, smContext, causeAll)
				if err != nil {
					ran.Log.Errorw("Send UpdateSmContextN2HandoverCanceled Error", "pdu_session_id", pduSessionID)
				}
				return true
			})
		}
		ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, criticalityDiagnostics)
	}

	ngap_message.SendUEContextReleaseCommand(targetUe, context.UeContextReleaseHandover, causePresent, causeValue)
}

func HandleHandoverRequired(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var handoverType *ngapType.HandoverType
	var cause *ngapType.Cause
	var targetID *ngapType.TargetID
	var pDUSessionResourceListHORqd *ngapType.PDUSessionResourceListHORqd
	var sourceToTargetTransparentContainer *ngapType.SourceToTargetTransparentContainer
	var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}

	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("Initiating Message is nil")
		return
	}
	HandoverRequired := initiatingMessage.Value.HandoverPreparation
	if HandoverRequired == nil {
		ran.Log.Errorw("HandoverRequired is nil")
		return
	}

	ran.Log.Infow("Handover required by the source gNB", "gnb_name", ran.Name)
	for i := 0; i < len(HandoverRequired.ProtocolIEs.List); i++ {
		ie := HandoverRequired.ProtocolIEs.List[i]
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID // reject
			ran.Log.Debugln("decode IE AmfUeNgapID")
		case ngapType.ProtocolIEIDRANUENGAPID: // reject
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
		case ngapType.ProtocolIEIDHandoverType: // reject
			handoverType = ie.Value.HandoverType
			ran.Log.Debugln("decode IE HandoverType")
		case ngapType.ProtocolIEIDCause: // ignore
			cause = ie.Value.Cause
			ran.Log.Debugln("decode IE Cause")
		case ngapType.ProtocolIEIDTargetID: // reject
			targetID = ie.Value.TargetID
			ran.Log.Debugln("decode IE TargetID")
		case ngapType.ProtocolIEIDPDUSessionResourceListHORqd: // reject
			pDUSessionResourceListHORqd = ie.Value.PDUSessionResourceListHORqd
			ran.Log.Debugln("decode IE PDUSessionResourceListHORqd")
		case ngapType.ProtocolIEIDSourceToTargetTransparentContainer: // reject
			sourceToTargetTransparentContainer = ie.Value.SourceToTargetTransparentContainer
			ran.Log.Debugln("decode IE SourceToTargetTransparentContainer")
		}
	}

	if aMFUENGAPID == nil {
		ran.Log.Errorw("AmfUeNgapID is nil")
		item := buildCriticalityDiagnosticsIEItem(ngapType.ProtocolIEIDAMFUENGAPID)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	}
	if rANUENGAPID == nil {
		ran.Log.Errorw("RanUeNgapID is nil")
		item := buildCriticalityDiagnosticsIEItem(ngapType.ProtocolIEIDRANUENGAPID)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	}

	if handoverType == nil {
		ran.Log.Errorw("HandoverType is nil")
		item := buildCriticalityDiagnosticsIEItem(ngapType.ProtocolIEIDHandoverType)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	}
	if targetID == nil {
		ran.Log.Errorw("TargetID is nil")
		item := buildCriticalityDiagnosticsIEItem(ngapType.ProtocolIEIDTargetID)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	}
	if pDUSessionResourceListHORqd == nil {
		ran.Log.Errorw("PDUSessionResourceListHORqd is nil")
		item := buildCriticalityDiagnosticsIEItem(
			ngapType.ProtocolIEIDPDUSessionResourceListHORqd)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	}
	if sourceToTargetTransparentContainer == nil {
		ran.Log.Errorw("SourceToTargetTransparentContainer is nil")
		item := buildCriticalityDiagnosticsIEItem(
			ngapType.ProtocolIEIDSourceToTargetTransparentContainer)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	}

	if len(iesCriticalityDiagnostics.List) > 0 {
		procedureCode := ngapType.ProcedureCodeHandoverPreparation
		triggeringMessage := ngapType.TriggeringMessagePresentInitiatingMessage
		procedureCriticality := ngapType.CriticalityPresentReject
		criticalityDiagnostics := buildCriticalityDiagnostics(&procedureCode, &triggeringMessage,
			&procedureCriticality, &iesCriticalityDiagnostics)
		ngap_message.SendErrorIndication(ran, nil, nil, nil, &criticalityDiagnostics)
		return
	}

	sourceUe := ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if sourceUe == nil {
		ran.Log.Errorw("Cannot find UE", "ran_ue_ngap_id", rANUENGAPID.Value)
		cause := ngapType.Cause{
			Present: ngapType.CausePresentRadioNetwork,
			RadioNetwork: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
			},
		}
		ngap_message.SendErrorIndication(ran, nil, nil, &cause, nil)
		return
	}
	amfUe := sourceUe.AmfUe
	if amfUe == nil {
		ran.Log.Errorw("Cannot find amfUE from sourceUE")
		return
	}

	if targetID.Present != ngapType.TargetIDPresentTargetRANNodeID {
		ran.Log.Errorw("TargetID type is not supported", "present", targetID.Present)
		return
	}
	amfUe.SetOnGoing(sourceUe.Ran.AnType, &context.OnGoingProcedureWithPrio{
		Procedure: context.OnGoingProcedureN2Handover,
	})
	if !amfUe.SecurityContextIsValid() {
		sourceUe.Log.Infow("Handover preparation failed: the UE failed authentication")
		cause = &ngapType.Cause{
			Present: ngapType.CausePresentNas,
			Nas: &ngapType.CauseNas{
				Value: ngapType.CauseNasPresentAuthenticationFailure,
			},
		}
		ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, nil)
		return
	}
	aMFSelf := context.AMF_Self()
	targetRanNodeId, err := ngapConvert.RanIdToModels(targetID.TargetRANNodeID.GlobalRANNodeID)
	if err != nil {
		sourceUe.Log.Errorw("Decode target RAN node ID failed", "error", err)
		cause = &ngapType.Cause{
			Present: ngapType.CausePresentProtocol,
			Protocol: &ngapType.CauseProtocol{
				Value: ngapType.CauseProtocolPresentSemanticError,
			},
		}
		ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, nil)
		return
	}
	targetRan, ok := aMFSelf.AmfRanFindByRanID(targetRanNodeId)
	if !ok {
		// handover between different AMF
		sourceUe.Log.Warnw("Handover refused: the target gNB is not connected to this AMF", "target_ran", fmt.Sprintf("%+v", targetRanNodeId))
		sourceUe.Log.Errorw("Handover between different AMF has not been implemented yet")
		return
		// TODO: Send to T-AMF
		// Described in (23.502 4.9.1.3.2) step 3.Namf_Communication_CreateUEContext Request
	} else {
		// Handover in same AMF
		sourceUe.HandOverType.Value = handoverType.Value
		tai, err := ngapConvert.TaiToModels(targetID.TargetRANNodeID.SelectedTAI)
		if err != nil {
			sourceUe.Log.Errorw("Decode selected TAI failed", "error", err)
			cause = &ngapType.Cause{
				Present: ngapType.CausePresentMisc,
				Misc: &ngapType.CauseMisc{
					Value: ngapType.CauseMiscPresentUnspecified,
				},
			}
			ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, nil)
			return
		}
		ranNodeId := models.NewNullableGlobalRanNodeId(&targetRanNodeId)
		targetId := models.NgRanTargetId{
			RanNodeId: *ranNodeId,
			Tai:       tai,
		}
		var pduSessionReqList ngapType.PDUSessionResourceSetupListHOReq
		for _, pDUSessionResourceHoItem := range pDUSessionResourceListHORqd.List {
			pduSessionId := int32(pDUSessionResourceHoItem.PDUSessionID.Value)
			smContext, exist := amfUe.SmContextFindByPDUSessionID(pduSessionId)
			if !exist {
				recordUnknownSmContext(sourceUe, "HandoverRequired", pduSessionId)
				continue
			}

			response, _, _, err := consumer.SendUpdateSmContextN2HandoverPreparing(ctx, amfUe, smContext,
				models.N2SMINFOTYPE_HANDOVER_REQUIRED, pDUSessionResourceHoItem.HandoverRequiredTransfer, "", &targetId)
			if err != nil {
				sourceUe.Log.Errorw("Consumer.SendUpdateSmContextN2HandoverPreparing failed", "error", err)
			}
			if response == nil {
				sourceUe.Log.Errorw("SendUpdateSmContextN2HandoverPreparing Error", "pdu_session_id", pduSessionId)
				continue
			} else if response.GetBinaryDataN2SmInformation() != nil {
				binaryData, err := util.ReadAndCleanupBinaryTempFile(response.GetBinaryDataN2SmInformation())
				if err != nil {
					sourceUe.Log.Errorw("ReadAll from response.BinaryDataN2SmInformation failed", "error", err)
				}
				ngap_message.AppendPDUSessionResourceSetupListHOReq(&pduSessionReqList, pduSessionId,
					smContext.Snssai(), binaryData)
			}
		}
		if len(pduSessionReqList.List) == 0 {
			sourceUe.Log.Infow("Handover preparation failed: the target gNB or system could not take the UE")
			cause = &ngapType.Cause{
				Present: ngapType.CausePresentRadioNetwork,
				RadioNetwork: &ngapType.CauseRadioNetwork{
					Value: ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem,
				},
			}
			ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, nil)
			return
		}
		// Update NH
		amfUe.UpdateNH()
		ngap_message.SendHandoverRequest(sourceUe, targetRan, *cause, pduSessionReqList,
			*sourceToTargetTransparentContainer, false)
	}
}

func HandleHandoverCancel(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var cause *ngapType.Cause

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}

	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("Initiating Message is nil")
		return
	}
	HandoverCancel := initiatingMessage.Value.HandoverCancel
	if HandoverCancel == nil {
		ran.Log.Errorw("Handover Cancel is nil")
		return
	}

	ran.Log.Infow("Handover cancelled by the source gNB", "gnb_name", ran.Name)
	for i := 0; i < len(HandoverCancel.ProtocolIEs.List); i++ {
		ie := HandoverCancel.ProtocolIEs.List[i]
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AMFUENGAPID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RANUENGAPID is nil")
				return
			}
		case ngapType.ProtocolIEIDCause:
			cause = ie.Value.Cause
			ran.Log.Debugln("decode IE Cause")
			if cause == nil {
				ran.Log.Errorw("Handover cancel failed: cause is nil", "cause", tossilog.Text(cause))
				return
			}
		}
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID IE missing from HandoverCancel")
		return
	}
	if aMFUENGAPID == nil {
		ran.Log.Errorw("AMFUENGAPID IE missing from HandoverCancel")
		return
	}

	sourceUe := findRanUeByRanNgapID(ran, rANUENGAPID)
	if sourceUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		cause := ngapType.Cause{
			Present: ngapType.CausePresentRadioNetwork,
			RadioNetwork: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
			},
		}
		ngap_message.SendErrorIndication(ran, nil, nil, &cause, nil)
		return
	}

	if sourceUe.AmfUeNgapId != aMFUENGAPID.Value {
		ran.Log.Warnw("Conflict AMF_UE_NGAP_ID", "amf_ue_ngap_id", sourceUe.AmfUeNgapId, "amf_ue_ngap_id_2", aMFUENGAPID.Value)
	}
	ran.Log.Debugf("source: RAN_UE_NGAP_ID[%d] AMF_UE_NGAP_ID[%d]", sourceUe.RanUeNgapId, sourceUe.AmfUeNgapId)

	causePresent := ngapType.CausePresentRadioNetwork
	causeValue := ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem
	if cause != nil {
		causePresent, causeValue = printAndGetCause(ran, cause)
	}
	targetUe := sourceUe.TargetUe
	if targetUe == nil {
		// Described in (23.502 4.11.1.2.3) step 2
		// Todo : send to T-AMF invoke Namf_UeContextReleaseRequest(targetUe)
		ran.Log.Errorw("N2 Handover between AMF has not been implemented yet")
	} else {
		ran.Log.Debugf("target: RAN_UE_NGAP_ID[%d] AMF_UE_NGAP_ID[%d]", targetUe.RanUeNgapId, targetUe.AmfUeNgapId)
		amfUe := sourceUe.AmfUe
		if amfUe != nil {
			amfUe.SmContextList.Range(func(key, value interface{}) bool {
				pduSessionID := key.(int32)
				smContext := value.(*context.SmContext)
				causeAll := context.CauseAll{
					NgapCause: models.NewNgApCause(int32(causePresent), int32(causeValue)),
				}
				_, _, _, err := consumer.SendUpdateSmContextN2HandoverCanceled(ctx, amfUe, smContext, causeAll)
				if err != nil {
					sourceUe.Log.Errorw("Send UpdateSmContextN2HandoverCanceled Error", "pdu_session_id", pduSessionID)
				}
				return true
			})
		}
		ngap_message.SendUEContextReleaseCommand(targetUe, context.UeContextReleaseHandover, causePresent, causeValue)
		ngap_message.SendHandoverCancelAcknowledge(sourceUe, nil)
	}
}

func HandleUplinkRanStatusTransfer(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var rANStatusTransferTransparentContainer *ngapType.RANStatusTransferTransparentContainer
	var ranUe *context.RanUe

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage // ignore
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	uplinkRanStatusTransfer := initiatingMessage.Value.UplinkRANStatusTransfer
	if uplinkRanStatusTransfer == nil {
		ran.Log.Errorw("UplinkRanStatusTransfer is nil")
		return
	}

	ran.Log.Infow("Uplink RAN status transfer received", "gnb_name", ran.Name)

	for _, ie := range uplinkRanStatusTransfer.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // reject
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
			}
		case ngapType.ProtocolIEIDRANUENGAPID: // reject
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
			}
		case ngapType.ProtocolIEIDRANStatusTransferTransparentContainer: // reject
			rANStatusTransferTransparentContainer = ie.Value.RANStatusTransferTransparentContainer
			ran.Log.Debugln("decode IE RANStatusTransferTransparentContainer")
			if rANStatusTransferTransparentContainer == nil {
				ran.Log.Errorw("RANStatusTransferTransparentContainer is nil")
			}
		}
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID IE missing from UplinkRanStatusTransfer")
		return
	}

	ranUe = ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}

	ranUe.Log.Debugf("UE Context AmfUeNgapID[%d] RanUeNgapID[%d]", ranUe.AmfUeNgapId, ranUe.RanUeNgapId)

	amfUe := ranUe.AmfUe
	if amfUe == nil {
		ranUe.Log.Errorw("AmfUe is nil")
		return
	}
	// send to T-AMF using N1N2MessageTransfer (R16)

	// Send Downlink RAN Status Transfer
	targetUe := ranUe.TargetUe
	if targetUe != nil {
		logger.NgapLog.Debugw("Target AMF UE NGAP Id", "amf_ue_ngap_id", tossilog.Lazy(targetUe.AmfUeNgapId))
		logger.NgapLog.Debugw("Target RAN UE NGAP Id", "ran_ue_ngap_id", tossilog.Lazy(targetUe.RanUeNgapId))
	}

	if rANStatusTransferTransparentContainer != nil {
		ngap_message.SendDownlinkRanStatusTransfer(targetUe, *rANStatusTransferTransparentContainer)
	} else {
		ran.Log.Errorw("Cannot send downlink RAN status transfer: rANStatusTransferTransparentContainer is nil")
	}
}

func HandleNasNonDeliveryIndication(ctx ctxt.Context, ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var nASPDU *ngapType.NASPDU
	var cause *ngapType.Cause

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	nASNonDeliveryIndication := initiatingMessage.Value.NASNonDeliveryIndication
	if nASNonDeliveryIndication == nil {
		ran.Log.Errorw("NASNonDeliveryIndication is nil")
		return
	}

	ran.Log.Infow("The gNB could not deliver a NAS message to the UE", "gnb_name", ran.Name)

	for _, ie := range nASNonDeliveryIndication.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDNASPDU:
			nASPDU = ie.Value.NASPDU
			if nASPDU == nil {
				ran.Log.Errorw("NasPdu is nil")
				return
			}
		case ngapType.ProtocolIEIDCause:
			cause = ie.Value.Cause
			if cause == nil {
				ran.Log.Errorw("Cause is nil")
				return
			}
		}
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID IE missing from NASNonDeliveryIndication")
		return
	}
	if nASPDU == nil {
		ran.Log.Errorw("NASPDU IE missing from NASNonDeliveryIndication")
		return
	}

	ranUe := findRanUeByRanNgapID(ran, rANUENGAPID)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}

	ran.Log.Debugf("RanUeNgapID[%d] AmfUeNgapID[%d]", ranUe.RanUeNgapId, ranUe.AmfUeNgapId)

	printAndGetCause(ran, cause)

	nas.HandleNAS(ctx, ranUe, ngapType.ProcedureCodeNASNonDeliveryIndication, nASPDU.Value)
}

func HandleRanConfigurationUpdate(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var rANNodeName *ngapType.RANNodeName
	var supportedTAList *ngapType.SupportedTAList
	var pagingDRX *ngapType.PagingDRX

	var cause ngapType.Cause

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}

	sendAcknowledge := false
	// The tracking areas this update replaces, and the identity they were published under, kept
	// so their exported state can be retired once the RAN's lock is released - SetRanStats and
	// the metrics helpers take the read lock, which cannot be acquired from inside the write lock
	// held below.
	var departedTAList []context.SupportedTAI
	var previousName, previousGnbIP string
	shouldSend := func() bool {
		ran.LockRanState()
		defer ran.UnlockRanState()

		previousName = ran.Name
		previousGnbIP = ran.GnbIp

		initiatingMessage := message.InitiatingMessage
		if initiatingMessage == nil {
			ran.Log.Errorw("Initiating Message is nil")
			return false
		}
		rANConfigurationUpdate := initiatingMessage.Value.RANConfigurationUpdate
		if rANConfigurationUpdate == nil {
			ran.Log.Errorw("RAN Configuration is nil")
			return false
		}
		ran.Log.Infow("RAN configuration update received", "gnb_name", ran.Name)
		for i := 0; i < len(rANConfigurationUpdate.ProtocolIEs.List); i++ {
			ie := rANConfigurationUpdate.ProtocolIEs.List[i]
			switch ie.Id.Value {
			case ngapType.ProtocolIEIDRANNodeName:
				rANNodeName = ie.Value.RANNodeName
				if rANNodeName == nil {
					ran.Log.Errorw("RAN Node Name is nil")
					return false
				}
				ran.Log.Debugf("decode IE RANNodeName = [%s]", rANNodeName.Value)
			case ngapType.ProtocolIEIDSupportedTAList:
				supportedTAList = ie.Value.SupportedTAList
				ran.Log.Debugln("decode IE SupportedTAList")
				if supportedTAList == nil {
					ran.Log.Errorw("Supported TA List is nil")
					return false
				}
			case ngapType.ProtocolIEIDDefaultPagingDRX:
				pagingDRX = ie.Value.DefaultPagingDRX
				if pagingDRX == nil {
					ran.Log.Errorw("PagingDRX is nil")
					return false
				}
				ran.Log.Debugf("decode IE PagingDRX = [%d]", pagingDRX.Value)
			}
		}
		if supportedTAList == nil {
			ran.Log.Warnw("RAN configuration update refused: the update lists no tracking area", "gnb_id", ran.GnbId, "gnb_name", ran.Name)
			cause.Present = ngapType.CausePresentMisc
			cause.Misc = &ngapType.CauseMisc{Value: ngapType.CauseMiscPresentUnspecified}
			// Neither ran.Name nor ran.SupportedTAList is touched by this failure, so
			// there is nothing departed to retire: a refused update must leave the RAN's
			// current identity and list, and what they published, exactly as they were.
			return true
		}

		// Built without touching ran.Name or ran.SupportedTAList: whether this update is
		// accepted is decided below from this candidate, and a refused update - RAN
		// Configuration Update Failure - must leave the RAN's current identity and list,
		// and what they published, exactly as they were. TS 38.413 clause 9.2.6.9 has the
		// RAN Node Name IE, when present, replace the value previously provided - same
		// semantics as NG Setup - but only once the update as a whole is accepted; staging
		// it here keeps a rename and a rejected TA list from being applied independently
		// of each other.
		candidateTAList := context.NewSupportedTAIList()

		for i := 0; i < len(supportedTAList.List); i++ {
			supportedTAItem := supportedTAList.List[i]
			tac := hex.EncodeToString(supportedTAItem.TAC.Value)
			// RATInformation is an optional Rel-18 extension on SupportedTAItem
			// (3GPP TS 38.413). When present it classifies this TAC's RAT
			// (e.g. NRLEO/NRMEO/NRGEO/NROTHERSAT) and lets later registration
			// flows assign an orbit-specific ue.RatType. Copy the value out
			// so the long-lived RAN context does not retain the decoded PDU.
			var ratInformation *ngapType.RATInformation
			if supportedTAItem.IEExtensions != nil {
				if found := supportedTAItem.IEExtensions.FindRATInformation(); found != nil {
					ratInformation = &ngapType.RATInformation{Value: found.Value}
				}
			}
			capOfSupportTai := cap(candidateTAList)
			for j := 0; j < len(supportedTAItem.BroadcastPLMNList.List); j++ {
				supportedTAI := context.NewSupportedTAI()
				supportedTAI.Tai.Tac = tac
				supportedTAI.RatInformation = ratInformation
				broadcastPLMNItem := supportedTAItem.BroadcastPLMNList.List[j]
				plmnId, err := ngapConvert.PlmnIdToModels(broadcastPLMNItem.PLMNIdentity)
				if err != nil {
					ran.Log.Errorw("Decode supported TA PLMN failed", "error", err)
					continue
				}
				plmnIdCopy := plmnId
				supportedTAI.Tai.PlmnId = plmnIdCopy
				capOfSNssaiList := cap(supportedTAI.SNssaiList)
				for k := 0; k < len(broadcastPLMNItem.TAISliceSupportList.List); k++ {
					tAISliceSupportItem := broadcastPLMNItem.TAISliceSupportList.List[k]
					if len(supportedTAI.SNssaiList) < capOfSNssaiList {
						snssai, err := ngapConvert.SNssaiToModels(tAISliceSupportItem.SNSSAI)
						if err != nil {
							ran.Log.Errorw("Decode supported TA S-NSSAI failed", "error", err)
							continue
						}
						supportedTAI.SNssaiList = append(supportedTAI.SNssaiList, snssai)
					} else {
						break
					}
				}
				ran.Log.Debugf("PLMN_ID %+v TAC %s", plmnId, tac)
				if len(candidateTAList) < capOfSupportTai {
					candidateTAList = append(candidateTAList, supportedTAI)
				} else {
					break
				}
			}
		}

		if len(candidateTAList) == 0 {
			ran.Log.Warnw("RAN configuration update refused: no usable tracking area in the update", "gnb_id", ran.GnbId, "gnb_name", ran.Name)
			cause.Present = ngapType.CausePresentMisc
			cause.Misc = &ngapType.CauseMisc{
				Value: ngapType.CauseMiscPresentUnspecified,
			}
		} else {
			var found bool
			taiList := make([]models.Tai, len(context.AMF_Self().SupportTaiLists))
			copy(taiList, context.AMF_Self().SupportTaiLists)
			for i := range taiList {
				taiList[i].Tac = util.TACConfigToModels(taiList[i].Tac)
			}
			ran.Log.Infow("Tracking areas this AMF serves", "tai", context.TaisText(taiList))
			for i, tai := range candidateTAList {
				if context.InTaiList(tai.Tai, taiList) {
					found = true
					ran.Log.Debugf("SERVED_TAI_INDEX[%d]", i)
					break
				}
			}
			if !found {
				ran.Log.Warnw("RAN configuration update refused: none of the gNB's tracking areas is served by this AMF", "gnb_id", ran.GnbId, "gnb_name", ran.Name,
					"gnb_tai", gnbTais(candidateTAList), "amf_tai", context.TaisText(taiList), "cause", "unknown-PLMN-or-SNPN")
				cause.Present = ngapType.CausePresentMisc
				cause.Misc = &ngapType.CauseMisc{
					Value: ngapType.CauseMiscPresentUnknownPLMNOrSNPN,
				}
			}
		}

		sendAcknowledge = cause.Present == ngapType.CausePresentNothing

		// TS 38.413 clause 8.7.2.2 says that when the Supported TA List IE is included, the
		// AMF shall overwrite the whole list of supported TAs and the slices of each - but
		// only once it has decided to accept the update. Committing the candidate name and
		// list ahead of that decision would have applied a rename, discarded the current
		// list, and retired their metrics, on an update the AMF went on to refuse.
		if sendAcknowledge {
			if len(ran.SupportedTAList) != 0 {
				departedTAList = make([]context.SupportedTAI, len(ran.SupportedTAList))
				copy(departedTAList, ran.SupportedTAList)
			}
			ran.SupportedTAList = candidateTAList
			if rANNodeName != nil {
				ran.Name = rANNodeName.Value
			}
		}

		return true
	}()
	if !shouldSend {
		return
	}

	// Replacing the list is only half of it: the gauge is written from the list, so a
	// tracking area that has just left it would never be written again and would keep its
	// last sample for ever. Retiring them here, outside the RAN's write lock.
	ran.RetireDepartedTacs(previousName, previousGnbIP, departedTAList)

	if sendAcknowledge {
		// Unlike NG Setup, this procedure has no response that republishes the gauge - and a
		// rename or list change just retired above may have deleted every series this RAN
		// had, old and new identity alike. The gNB sent this because it is still connected,
		// so publish that under whatever identity and list are now current, or the RAN goes
		// unrepresented until an unrelated connect or disconnect happens to touch it.
		ran.SetRanStats(context.RanConnected)
		ran.Log.Infow("RAN configuration update acknowledged", "gnb_name", ran.Name)
		ngap_message.SendRanConfigurationUpdateAcknowledge(ran, nil)
	} else {
		ran.Log.Infow("RAN configuration update acknowledgement failed", "gnb_name", ran.Name)
		ngap_message.SendRanConfigurationUpdateFailure(ran, cause, nil)
	}
}

func HandleUplinkRanConfigurationTransfer(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var sONConfigurationTransferUL *ngapType.SONConfigurationTransfer

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	uplinkRANConfigurationTransfer := initiatingMessage.Value.UplinkRANConfigurationTransfer
	if uplinkRANConfigurationTransfer == nil {
		ran.Log.Errorw("ErrorIndication is nil")
		return
	}

	for _, ie := range uplinkRANConfigurationTransfer.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDSONConfigurationTransferUL: // optional, ignore
			sONConfigurationTransferUL = ie.Value.SONConfigurationTransferUL
			ran.Log.Debugln("decode IE SONConfigurationTransferUL")
			if sONConfigurationTransferUL == nil {
				ran.Log.Warnw("SONConfigurationTransferUL is nil")
			}
		}
	}

	if sONConfigurationTransferUL != nil {
		targetRanNodeID, err := ngapConvert.RanIdToModels(sONConfigurationTransferUL.TargetRANNodeIDSON.GlobalRANNodeID)
		if err != nil {
			ran.Log.Errorw("Decode target RAN node ID failed", "error", err)
			return
		}

		if targetRanNodeID.GNbId.GNBValue != "" {
			ran.Log.Debugf("targerRanID [%s]", targetRanNodeID.GNbId.GNBValue)
		}

		aMFSelf := context.AMF_Self()

		targetRan, ok := aMFSelf.AmfRanFindByRanID(targetRanNodeID)
		if !ok {
			ran.Log.Warnw("TargetRan is nil")
		}

		ngap_message.SendDownlinkRanConfigurationTransfer(targetRan, sONConfigurationTransferUL)
	}
}

func HandleUplinkUEAssociatedNRPPATransport(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var routingID *ngapType.RoutingID
	var nRPPaPDU *ngapType.NRPPaPDU

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	uplinkUEAssociatedNRPPaTransport := initiatingMessage.Value.UplinkUEAssociatedNRPPaTransport
	if uplinkUEAssociatedNRPPaTransport == nil {
		ran.Log.Errorw("UplinkUEAssociatedNRPPaTransport is nil")
		return
	}

	ran.Log.Infow("Uplink UE-associated NRPPa transport received", "gnb_name", ran.Name)

	for _, ie := range uplinkUEAssociatedNRPPaTransport.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // reject
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE aMFUENGAPID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID: // reject
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE rANUENGAPID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRoutingID: // reject
			routingID = ie.Value.RoutingID
			ran.Log.Debugln("decode IE routingID")
			if routingID == nil {
				ran.Log.Errorw("RoutingID is nil")
				return
			}
		case ngapType.ProtocolIEIDNRPPaPDU: // reject
			nRPPaPDU = ie.Value.NRPPaPDU
			ran.Log.Debugln("decode IE nRPPaPDU")
			if nRPPaPDU == nil {
				ran.Log.Errorw("NRPPaPDU is nil")
				return
			}
		}
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RanUeNgapID is nil")
		return
	}

	if routingID == nil {
		ran.Log.Errorw("RoutingID is nil")
		return
	}

	if nRPPaPDU == nil {
		ran.Log.Errorw("NRPPaPDU is nil")
		return
	}

	ranUe := ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}

	ran.Log.Debugf("RanUeNgapId[%d] AmfUeNgapId[%d]", ranUe.RanUeNgapId, ranUe.AmfUeNgapId)

	ranUe.RoutingID = hex.EncodeToString(routingID.Value)

	forwardUplinkUEAssociatedNRPPa(ran, ranUe, routingID.Value, nRPPaPDU.Value)
}

func HandleUplinkNonUEAssociatedNRPPATransport(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var routingID *ngapType.RoutingID
	var nRPPaPDU *ngapType.NRPPaPDU

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("Initiating Message is nil")
		return
	}
	uplinkNonUEAssociatedNRPPATransport := initiatingMessage.Value.UplinkNonUEAssociatedNRPPaTransport
	if uplinkNonUEAssociatedNRPPATransport == nil {
		ran.Log.Errorw("Uplink Non UE Associated NRPPA Transport is nil")
		return
	}

	ran.Log.Infow("Uplink non-UE-associated NRPPa transport received", "gnb_name", ran.Name)

	for i := 0; i < len(uplinkNonUEAssociatedNRPPATransport.ProtocolIEs.List); i++ {
		ie := uplinkNonUEAssociatedNRPPATransport.ProtocolIEs.List[i]
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDRoutingID:
			routingID = ie.Value.RoutingID
			ran.Log.Debugln("decode IE RoutingID")

		case ngapType.ProtocolIEIDNRPPaPDU:
			nRPPaPDU = ie.Value.NRPPaPDU
			ran.Log.Debugln("decode IE NRPPaPDU")
		}
	}

	if routingID == nil {
		ran.Log.Errorw("RoutingID is nil")
		return
	}
	if nRPPaPDU == nil {
		ran.Log.Errorw("NRPPaPDU is nil")
		return
	}
	forwardUplinkNonUEAssociatedNRPPa(ran, routingID.Value, nRPPaPDU.Value) // to the LMF the Routing ID names (TS 23.502 4.13.5.6)
}

func HandleLocationReport(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var userLocationInformation *ngapType.UserLocationInformation
	var uEPresenceInAreaOfInterestList *ngapType.UEPresenceInAreaOfInterestList
	var locationReportingRequestType *ngapType.LocationReportingRequestType

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	locationReport := initiatingMessage.Value.LocationReport
	if locationReport == nil {
		ran.Log.Errorw("LocationReport is nil")
		return
	}

	ran.Log.Infow("Location report received", "gnb_name", ran.Name)
	for _, ie := range locationReport.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // reject
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
			}
		case ngapType.ProtocolIEIDRANUENGAPID: // reject
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
			}
		case ngapType.ProtocolIEIDUserLocationInformation: // ignore
			userLocationInformation = ie.Value.UserLocationInformation
			ran.Log.Debugln("decode IE userLocationInformation")
			if userLocationInformation == nil {
				ran.Log.Warnw("UserLocationInformation is nil")
			}
		case ngapType.ProtocolIEIDUEPresenceInAreaOfInterestList: // optional, ignore
			uEPresenceInAreaOfInterestList = ie.Value.UEPresenceInAreaOfInterestList
			ran.Log.Debugln("decode IE uEPresenceInAreaOfInterestList")
			if uEPresenceInAreaOfInterestList == nil {
				ran.Log.Warnw("UEPresenceInAreaOfInterestList is nil [optional]")
			}
		case ngapType.ProtocolIEIDLocationReportingRequestType: // ignore
			locationReportingRequestType = ie.Value.LocationReportingRequestType
			ran.Log.Debugln("decode IE LocationReportingRequestType")
			if locationReportingRequestType == nil {
				ran.Log.Warnw("LocationReportingRequestType is nil")
			}
		}
	}
	if rANUENGAPID == nil {
		ran.Log.Errorw("RanUeNgapID is missing")
		return
	}
	if userLocationInformation == nil {
		ran.Log.Warnw("UserLocationInformation is missing")
		return
	}
	if locationReportingRequestType == nil {
		ran.Log.Warnw("LocationReportingRequestType is missing")
		return
	}

	ranUe := ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}

	ranUe.UpdateLocation(userLocationInformation)

	ranUe.Log.Debugf("report Area[%d]", locationReportingRequestType.ReportArea.Value)

	switch locationReportingRequestType.EventType.Value {
	case ngapType.EventTypePresentDirect:
		ranUe.Log.Debugln("to report directly")

	case ngapType.EventTypePresentChangeOfServeCell:
		ranUe.Log.Debugln("to report upon change of serving cell")

	case ngapType.EventTypePresentUePresenceInAreaOfInterest:
		ranUe.Log.Debugln("to report UE presence in the area of interest")
		if uEPresenceInAreaOfInterestList == nil {
			ran.Log.Warnw("UEPresenceInAreaOfInterestList is missing")
			return
		}
		for _, uEPresenceInAreaOfInterestItem := range uEPresenceInAreaOfInterestList.List {
			uEPresence := uEPresenceInAreaOfInterestItem.UEPresence.Value
			referenceID := uEPresenceInAreaOfInterestItem.LocationReportingReferenceID.Value

			for _, AOIitem := range locationReportingRequestType.AreaOfInterestList.List {
				if referenceID == AOIitem.LocationReportingReferenceID.Value {
					ran.Log.Debugf("uEPresence[%d], presence AOI ReferenceID[%d]", uEPresence, referenceID)
				}
			}
		}

	case ngapType.EventTypePresentStopChangeOfServeCell:
		ranUe.Log.Debugln("to stop reporting at change of serving cell")
		ngap_message.SendLocationReportingControl(ranUe, nil, 0, locationReportingRequestType.EventType)
		// TODO: Clear location report

	case ngapType.EventTypePresentStopUePresenceInAreaOfInterest:
		ranUe.Log.Debugln("to stop reporting UE presence in the area of interest")
		ranUe.Log.Debugf("ReferenceID To Be Cancelled[%d]",
			locationReportingRequestType.LocationReportingReferenceIDToBeCancelled.Value)
		// TODO: Clear location report

	case ngapType.EventTypePresentCancelLocationReportingForTheUe:
		ranUe.Log.Debugln("to cancel location reporting for the UE")
		// TODO: Clear location report
	}
}

func HandleUERadioCapabilityInfoIndication(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID

	var uERadioCapability *ngapType.UERadioCapability
	var uERadioCapabilityForPaging *ngapType.UERadioCapabilityForPaging

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	uERadioCapabilityInfoIndication := initiatingMessage.Value.UERadioCapabilityInfoIndication
	if uERadioCapabilityInfoIndication == nil {
		ran.Log.Errorw("UERadioCapabilityInfoIndication is nil")
		return
	}

	ran.Log.Infow("UE radio capability information received", "gnb_name", ran.Name)

	for i := 0; i < len(uERadioCapabilityInfoIndication.ProtocolIEs.List); i++ {
		ie := uERadioCapabilityInfoIndication.ProtocolIEs.List[i]
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
				return
			}
		case ngapType.ProtocolIEIDUERadioCapability:
			uERadioCapability = ie.Value.UERadioCapability
			ran.Log.Debugln("decode IE UERadioCapability")
			if uERadioCapability == nil {
				ran.Log.Errorw("UERadioCapability is nil")
				return
			}
		case ngapType.ProtocolIEIDUERadioCapabilityForPaging:
			uERadioCapabilityForPaging = ie.Value.UERadioCapabilityForPaging
			ran.Log.Debugln("decode IE UERadioCapabilityForPaging")
			if uERadioCapabilityForPaging == nil {
				ran.Log.Errorw("UERadioCapabilityForPaging is nil")
				return
			}
		}
	}

	if rANUENGAPID == nil {
		ran.Log.Errorw("RANUENGAPID IE missing from UERadioCapabilityInfoIndication")
		return
	}

	ranUe := findRanUeByRanNgapID(ran, rANUENGAPID)
	if ranUe == nil {
		ran.Log.Errorw("No UE Context[RanUeNgapID]", "ran_ue_ngap_id", rANUENGAPID.Value)
		return
	}
	ran.Log.Debugf("RanUeNgapID[%d] AmfUeNgapID[%d]", ranUe.RanUeNgapId, ranUe.AmfUeNgapId)
	amfUe := ranUe.AmfUe

	if amfUe == nil {
		ranUe.Log.Errorw("AmfUe is nil")
		return
	}
	if uERadioCapability != nil {
		amfUe.UeRadioCapability = hex.EncodeToString(uERadioCapability.Value)
	}
	if uERadioCapabilityForPaging != nil {
		amfUe.UeRadioCapabilityForPaging = &context.UERadioCapabilityForPaging{}
		if uERadioCapabilityForPaging.UERadioCapabilityForPagingOfNR != nil {
			amfUe.UeRadioCapabilityForPaging.NR = hex.EncodeToString(
				uERadioCapabilityForPaging.UERadioCapabilityForPagingOfNR.Value)
		}
		if uERadioCapabilityForPaging.UERadioCapabilityForPagingOfEUTRA != nil {
			amfUe.UeRadioCapabilityForPaging.EUTRA = hex.EncodeToString(
				uERadioCapabilityForPaging.UERadioCapabilityForPagingOfEUTRA.Value)
		}
	}

	// TS 38.413 8.14.1.2/TS 23.502 4.2.8a step5/TS 23.501, clause 5.4.4.1.
	// send its most up to date UE Radio Capability information to the RAN in the N2 REQUEST message.
}

func HandleAMFconfigurationUpdateFailure(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var cause *ngapType.Cause
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics
	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	unsuccessfulOutcome := message.UnsuccessfulOutcome
	if unsuccessfulOutcome == nil {
		ran.Log.Errorw("Unsuccessful Message is nil")
		return
	}

	AMFconfigurationUpdateFailure := unsuccessfulOutcome.Value.AMFConfigurationUpdate
	if AMFconfigurationUpdateFailure == nil {
		ran.Log.Errorw("AMFConfigurationUpdateFailure is nil")
		return
	}

	ran.Log.Infow("AMF configuration update refused by the gNB", "gnb_name", ran.Name)

	for _, ie := range AMFconfigurationUpdateFailure.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDCause:
			cause = ie.Value.Cause
			ran.Log.Debugln("decode IE Cause")
			if cause == nil {
				ran.Log.Errorw("Cause is nil")
				return
			}
		case ngapType.ProtocolIEIDCriticalityDiagnostics:
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}

	//	TODO: Time To Wait

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func HandleAMFconfigurationUpdateAcknowledge(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFTNLAssociationSetupList *ngapType.AMFTNLAssociationSetupList
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics
	var aMFTNLAssociationFailedToSetupList *ngapType.TNLAssociationList
	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	successfulOutcome := message.SuccessfulOutcome
	if successfulOutcome == nil {
		ran.Log.Errorw("SuccessfulOutcome is nil")
		return
	}
	aMFConfigurationUpdateAcknowledge := successfulOutcome.Value.AMFConfigurationUpdate
	if aMFConfigurationUpdateAcknowledge == nil {
		ran.Log.Errorw("AMFConfigurationUpdateAcknowledge is nil")
		return
	}

	ran.Log.Infow("AMF configuration update acknowledged by the gNB", "gnb_name", ran.Name)

	for i := 0; i < len(aMFConfigurationUpdateAcknowledge.ProtocolIEs.List); i++ {
		ie := aMFConfigurationUpdateAcknowledge.ProtocolIEs.List[i]
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFTNLAssociationSetupList:
			aMFTNLAssociationSetupList = ie.Value.AMFTNLAssociationSetupList
			ran.Log.Debugln("decode IE AMFTNLAssociationSetupList")
			if aMFTNLAssociationSetupList == nil {
				ran.Log.Errorw("AMFTNLAssociationSetupList is nil")
				return
			}
		case ngapType.ProtocolIEIDCriticalityDiagnostics:
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE Criticality Diagnostics")

		case ngapType.ProtocolIEIDAMFTNLAssociationFailedToSetupList:
			aMFTNLAssociationFailedToSetupList = ie.Value.AMFTNLAssociationFailedToSetupList
			ran.Log.Debugln("decode IE AMFTNLAssociationFailedToSetupList")
			if aMFTNLAssociationFailedToSetupList == nil {
				ran.Log.Errorw("AMFTNLAssociationFailedToSetupList is nil")
				return
			}
		}
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func HandleErrorIndication(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var cause *ngapType.Cause
	var criticalityDiagnostics *ngapType.CriticalityDiagnostics

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	errorIndication := initiatingMessage.Value.ErrorIndication
	if errorIndication == nil {
		ran.Log.Errorw("ErrorIndication is nil")
		return
	}

	for _, ie := range errorIndication.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
			if aMFUENGAPID == nil {
				ran.Log.Errorw("AmfUeNgapID is nil")
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")
			if rANUENGAPID == nil {
				ran.Log.Errorw("RanUeNgapID is nil")
			}
		case ngapType.ProtocolIEIDCause:
			cause = ie.Value.Cause
			ran.Log.Debugln("decode IE Cause")
		case ngapType.ProtocolIEIDCriticalityDiagnostics:
			criticalityDiagnostics = ie.Value.CriticalityDiagnostics
			ran.Log.Debugln("decode IE CriticalityDiagnostics")
		}
	}

	if cause == nil && criticalityDiagnostics == nil {
		ran.Log.Errorw("[ErrorIndication] both Cause IE and CriticalityDiagnostics IE are nil, should have at least one")
		return
	}

	if cause != nil {
		printAndGetCause(ran, cause)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	recoverPendingMessageAfterStaleUeNgapID(ran, aMFUENGAPID, rANUENGAPID, cause)

	// TODO: handle the remaining causes and criticalityDiagnostics
}

// causeIsUnknownUeNgapID reports whether the gNB is saying it does not recognise the UE
// this message was about -- as opposed to any of the many other things an error
// indication can carry, none of which mean the UE context is stale.
func causeIsUnknownUeNgapID(cause *ngapType.Cause) bool {
	if cause == nil || cause.Present != ngapType.CausePresentRadioNetwork || cause.RadioNetwork == nil {
		return false
	}

	switch cause.RadioNetwork.Value {
	case ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
		ngapType.CauseRadioNetworkPresentInconsistentRemoteUENGAPID:
		return true
	default:
		return false
	}
}

// recoverPendingMessageAfterStaleUeNgapID pages a UE whose gNB has just said it does not
// know the UE-NGAP-ID the AMF addressed it by.
//
// This is the only notice the AMF gets. The procedure that chose to send over N2 rather
// than page did so because this UE looked connected, the write to the gNB succeeded, and
// it answered its caller N1N2_TRANSFER_INITIATED -- so nothing upstream is waiting, and
// nothing will retry. Meanwhile the message the SMF handed over is still held here, and
// the UE stays unreachable until it happens to come back on its own; observed once as
// PDUSessionResourceSetupRequest followed by this indication, with the UE recovering 35 s
// later by its own service request.
//
// No lock on this side could have prevented it: the AMF's view was self-consistent, and
// it was the peer that had released the UE. Repairing the outcome is the remedy, not
// trying to win a race that is not ours to win.
func recoverPendingMessageAfterStaleUeNgapID(
	ran *context.AmfRan,
	amfUeNgapID *ngapType.AMFUENGAPID,
	ranUeNgapID *ngapType.RANUENGAPID,
	cause *ngapType.Cause,
) {
	if !causeIsUnknownUeNgapID(cause) {
		return
	}

	ranUe := findRanUeByAmfNgapID(ran, amfUeNgapID)
	if ranUe == nil {
		ranUe = findRanUeByRanNgapID(ran, ranUeNgapID)
	}

	if ranUe == nil {
		// Both sides agree the UE is not here, which is the one case where there is
		// nothing to repair.
		ran.Log.Infow("Error indication reports an unknown UE-NGAP-ID that this AMF does not hold either")
		return
	}

	// The AMF-assigned id is unique across this AMF, not within one gNB, so the lookup
	// above can land on a UE belonging to a different gNB. Removing that one and paging
	// its subscriber on the word of an unrelated peer is worse than doing nothing.
	if ranUe.Ran != ran {
		ran.Log.Warnw("Error indication names a UE-NGAP-ID held for a different gNB, ignoring it")
		return
	}

	// Capture before removing: Remove clears the link in both directions.
	amfUe := ranUe.AmfUe

	// Remove first. The choice between sending over N2 and paging is made by asking
	// whether this UE has a live connection, and that has to stop answering yes for a
	// gNB that just said it does not know the UE -- otherwise the next transfer repeats
	// this failure, and the paging below would be built for a UE that still looks
	// connected.
	if err := ranUe.Remove(); err != nil {
		ran.Log.Errorw("Could not remove the stale UE context", "error", err)
	}

	if amfUe == nil {
		ran.Log.Infow("Released a stale UE context the gNB no longer knows; it carried no UE")
		return
	}

	pending := amfUe.N1N2Message
	if pending == nil {
		amfUe.GmmLog.Infow("Released a stale UE context the gNB no longer knows; nothing was pending for it")
		return
	}

	anType := ran.AnType
	if onGoing := amfUe.GetOnGoing(anType); onGoing.Procedure == context.OnGoingProcedurePaging {
		amfUe.GmmLog.Infow("Released a stale UE context; a paging procedure is already running for it")
		return
	}

	amfUe.SetOnGoing(anType, &context.OnGoingProcedureWithPrio{
		Procedure: context.OnGoingProcedurePaging,
	})

	pkg, err := ngap_message.BuildPaging(amfUe, nil, anType == models.ACCESSTYPE_NON_3_GPP_ACCESS)
	if err != nil {
		amfUe.GmmLog.Errorw("Build paging after a stale UE-NGAP-ID failed", "error", err)
		// Paging was never sent, so no T3513 will fire to clear the transient state set
		// above; reset it so the UE is not left in an OnGoingProcedurePaging conflict.
		amfUe.N1N2Message = nil
		amfUe.SetOnGoing(anType, &context.OnGoingProcedureWithPrio{
			Procedure: context.OnGoingProcedureNothing,
		})

		return
	}

	amfUe.GmmLog.Infow("GNB does not know this UE; released the stale context and paging for the pending message")
	ngap_message.SendPaging(amfUe, pkg)
}

func HandleCellTrafficTrace(ran *context.AmfRan, message *ngapType.NGAPPDU) {
	var aMFUENGAPID *ngapType.AMFUENGAPID
	var rANUENGAPID *ngapType.RANUENGAPID
	var nGRANTraceID *ngapType.NGRANTraceID
	var nGRANCGI *ngapType.NGRANCGI
	var traceCollectionEntityIPAddress *ngapType.TransportLayerAddress

	var ranUe *context.RanUe

	var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList

	if message == nil {
		ran.Log.Errorw("NGAP Message is nil")
		return
	}
	initiatingMessage := message.InitiatingMessage // ignore
	if initiatingMessage == nil {
		ran.Log.Errorw("InitiatingMessage is nil")
		return
	}
	cellTrafficTrace := initiatingMessage.Value.CellTrafficTrace
	if cellTrafficTrace == nil {
		ran.Log.Errorw("CellTrafficTrace is nil")
		return
	}

	ran.Log.Infow("Cell traffic trace received", "gnb_name", ran.Name)

	for _, ie := range cellTrafficTrace.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID: // reject
			aMFUENGAPID = ie.Value.AMFUENGAPID
			ran.Log.Debugln("decode IE AmfUeNgapID")
		case ngapType.ProtocolIEIDRANUENGAPID: // reject
			rANUENGAPID = ie.Value.RANUENGAPID
			ran.Log.Debugln("decode IE RanUeNgapID")

		case ngapType.ProtocolIEIDNGRANTraceID: // ignore
			nGRANTraceID = ie.Value.NGRANTraceID
			ran.Log.Debugln("decode IE NGRANTraceID")
		case ngapType.ProtocolIEIDNGRANCGI: // ignore
			nGRANCGI = ie.Value.NGRANCGI
			ran.Log.Debugln("decode IE NGRANCGI")
		case ngapType.ProtocolIEIDTraceCollectionEntityIPAddress: // ignore
			traceCollectionEntityIPAddress = ie.Value.TraceCollectionEntityIPAddress
			ran.Log.Debugln("decode IE TraceCollectionEntityIPAddress")
		}
	}
	if aMFUENGAPID == nil {
		ran.Log.Errorw("AmfUeNgapID is nil")
		item := buildCriticalityDiagnosticsIEItem(ngapType.ProtocolIEIDAMFUENGAPID)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	}
	if rANUENGAPID == nil {
		ran.Log.Errorw("RanUeNgapID is nil")
		item := buildCriticalityDiagnosticsIEItem(ngapType.ProtocolIEIDRANUENGAPID)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
	}

	if len(iesCriticalityDiagnostics.List) > 0 {
		procedureCode := ngapType.ProcedureCodeCellTrafficTrace
		triggeringMessage := ngapType.TriggeringMessagePresentInitiatingMessage
		procedureCriticality := ngapType.CriticalityPresentIgnore
		criticalityDiagnostics := buildCriticalityDiagnostics(&procedureCode, &triggeringMessage, &procedureCriticality,
			&iesCriticalityDiagnostics)
		ngap_message.SendErrorIndication(ran, nil, nil, nil, &criticalityDiagnostics)
		return
	}

	if aMFUENGAPID != nil {
		ranUe = context.AMF_Self().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
		if ranUe == nil {
			ran.Log.Errorw("No UE Context[AmfUeNgapID]", "amf_ue_ngap_id", aMFUENGAPID.Value)
			cause := ngapType.Cause{
				Present: ngapType.CausePresentRadioNetwork,
				RadioNetwork: &ngapType.CauseRadioNetwork{
					Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
				},
			}
			ngap_message.SendErrorIndication(ran, nil, nil, &cause, nil)
			return
		}
	}

	ranUe.Ran = ran
	ran.Log.Debugf("UE: AmfUeNgapID[%d], RanUeNgapID[%d]", ranUe.AmfUeNgapId, ranUe.RanUeNgapId)

	if nGRANTraceID == nil || nGRANCGI == nil || traceCollectionEntityIPAddress == nil {
		ran.Log.Errorw("CellTrafficTrace missing NGRANTraceID, NGRANCGI, or TraceCollectionEntityIPAddress IE")
		return
	}
	if len(nGRANTraceID.Value) != 8 {
		ran.Log.Errorw("CellTrafficTrace NGRANTraceID has unexpected length (bytes, want 8)", "n_gran_trace_id_count", len(nGRANTraceID.Value))
		return
	}

	ranUe.Trsr = hex.EncodeToString(nGRANTraceID.Value[6:])

	ranUe.Log.Debugf("TRSR[%s]", ranUe.Trsr)

	switch nGRANCGI.Present {
	case ngapType.NGRANCGIPresentNRCGI:
		plmnID, err := ngapConvert.PlmnIdToModels(nGRANCGI.NRCGI.PLMNIdentity)
		if err != nil {
			ranUe.Log.Errorw("Decode NRCGI PLMN failed", "error", err)
			break
		}
		cellID := ngapConvert.BitStringToHex(&nGRANCGI.NRCGI.NRCellIdentity.Value)
		ranUe.Log.Debugf("NRCGI[plmn: %s, cellID: %s]", plmnID, cellID)
	case ngapType.NGRANCGIPresentEUTRACGI:
		plmnID, err := ngapConvert.PlmnIdToModels(nGRANCGI.EUTRACGI.PLMNIdentity)
		if err != nil {
			ranUe.Log.Errorw("Decode EUTRACGI PLMN failed", "error", err)
			break
		}
		cellID := ngapConvert.BitStringToHex(&nGRANCGI.EUTRACGI.EUTRACellIdentity.Value)
		ranUe.Log.Debugf("EUTRACGI[plmn: %s, cellID: %s]", plmnID, cellID)
	}

	tceIpv4, tceIpv6 := ngapConvert.IPAddressToString(*traceCollectionEntityIPAddress)
	if tceIpv4 != "" {
		ranUe.Log.Debugf("TCE IP Address[v4: %s]", tceIpv4)
	}
	if tceIpv6 != "" {
		ranUe.Log.Debugf("TCE IP Address[v6: %s]", tceIpv6)
	}

	// TODO: TS 32.422 4.2.2.10
	// When AMF receives this new NG signalling message containing the Trace Recording Session Reference (TRSR)
	// and Trace Reference (TR), the AMF shall look up the SUPI/IMEI(SV) of the given call from its database and
	// shall send the SUPI/IMEI(SV) numbers together with the Trace Recording Session Reference and Trace Reference
	// to the Trace Collection Entity.
}

func printAndGetCause(ran *context.AmfRan, cause *ngapType.Cause) (present int, value aper.Enumerated) {
	if cause == nil {
		ran.Log.Errorw("Cause is nil")
		return 0, 0
	}
	present = cause.Present
	switch cause.Present {
	case ngapType.CausePresentRadioNetwork:
		if cause.RadioNetwork == nil {
			ran.Log.Errorw("Cause RadioNetwork is nil")
			return present, 0
		}
		ran.Log.Warnw("Cause RadioNetwork", "radio_network", cause.RadioNetwork.Value)
		value = cause.RadioNetwork.Value
	case ngapType.CausePresentTransport:
		if cause.Transport == nil {
			ran.Log.Errorw("Cause Transport is nil")
			return present, 0
		}
		ran.Log.Warnw("Cause Transport", "transport", cause.Transport.Value)
		value = cause.Transport.Value
	case ngapType.CausePresentProtocol:
		if cause.Protocol == nil {
			ran.Log.Errorw("Cause Protocol is nil")
			return present, 0
		}
		ran.Log.Warnw("Cause Protocol", "protocol", cause.Protocol.Value)
		value = cause.Protocol.Value
	case ngapType.CausePresentNas:
		if cause.Nas == nil {
			ran.Log.Errorw("Cause Nas is nil")
			return present, 0
		}
		ran.Log.Warnw("Cause Nas", "nas", cause.Nas.Value)
		value = cause.Nas.Value
	case ngapType.CausePresentMisc:
		if cause.Misc == nil {
			ran.Log.Errorw("Cause Misc is nil")
			return present, 0
		}
		ran.Log.Warnw("Cause Misc", "misc", cause.Misc.Value)
		value = cause.Misc.Value
	default:
		ran.Log.Errorw("Invalid Cause group", "present", cause.Present)
	}
	return present, value
}

func printCriticalityDiagnostics(ran *context.AmfRan, criticalityDiagnostics *ngapType.CriticalityDiagnostics) {
	ran.Log.Debugln("criticality Diagnostics")

	if criticalityDiagnostics.ProcedureCriticality != nil {
		switch criticalityDiagnostics.ProcedureCriticality.Value {
		case ngapType.CriticalityPresentReject:
			ran.Log.Debugln("procedure Criticality: Reject")
		case ngapType.CriticalityPresentIgnore:
			ran.Log.Debugln("procedure Criticality: Ignore")
		case ngapType.CriticalityPresentNotify:
			ran.Log.Debugln("procedure Criticality: Notify")
		}
	}

	if criticalityDiagnostics.IEsCriticalityDiagnostics != nil {
		for _, ieCriticalityDiagnostics := range criticalityDiagnostics.IEsCriticalityDiagnostics.List {
			ran.Log.Debugf("IE ID: %d", ieCriticalityDiagnostics.IEID.Value)

			switch ieCriticalityDiagnostics.IECriticality.Value {
			case ngapType.CriticalityPresentReject:
				ran.Log.Debugln("criticality Reject")
			case ngapType.CriticalityPresentNotify:
				ran.Log.Debugln("criticality Notify")
			}

			switch ieCriticalityDiagnostics.TypeOfError.Value {
			case ngapType.TypeOfErrorPresentNotUnderstood:
				ran.Log.Debugln("type of error: Not understood")
			case ngapType.TypeOfErrorPresentMissing:
				ran.Log.Debugln("type of error: Missing")
			}
		}
	}
}

func buildCriticalityDiagnostics(
	procedureCode *int64,
	triggeringMessage *aper.Enumerated,
	procedureCriticality *aper.Enumerated,
	iesCriticalityDiagnostics *ngapType.CriticalityDiagnosticsIEList) (
	criticalityDiagnostics ngapType.CriticalityDiagnostics,
) {
	if procedureCode != nil {
		criticalityDiagnostics.ProcedureCode = new(ngapType.ProcedureCode)
		criticalityDiagnostics.ProcedureCode.Value = *procedureCode
	}

	if triggeringMessage != nil {
		criticalityDiagnostics.TriggeringMessage = new(ngapType.TriggeringMessage)
		criticalityDiagnostics.TriggeringMessage.Value = *triggeringMessage
	}

	if procedureCriticality != nil {
		criticalityDiagnostics.ProcedureCriticality = new(ngapType.Criticality)
		criticalityDiagnostics.ProcedureCriticality.Value = *procedureCriticality
	}

	if iesCriticalityDiagnostics != nil {
		criticalityDiagnostics.IEsCriticalityDiagnostics = iesCriticalityDiagnostics
	}

	return criticalityDiagnostics
}

func buildCriticalityDiagnosticsIEItem(ieID int64) (
	item ngapType.CriticalityDiagnosticsIEItem,
) {
	item = ngapType.CriticalityDiagnosticsIEItem{
		IECriticality: ngapType.Criticality{
			Value: ngapType.CriticalityPresentReject,
		},
		IEID: ngapType.ProtocolIEID{
			Value: ieID,
		},
		TypeOfError: ngapType.TypeOfError{
			Value: ngapType.TypeOfErrorPresentMissing,
		},
	}

	return item
}

// pagingDRXText names the gNB's default paging cycle (TS 38.413 9.3.1.90): "32" ... "256" radio frames.
func pagingDRXText(v aper.Enumerated) string {
	switch v {
	case ngapType.PagingDRXPresentV32:
		return "32"
	case ngapType.PagingDRXPresentV64:
		return "64"
	case ngapType.PagingDRXPresentV128:
		return "128"
	case ngapType.PagingDRXPresentV256:
		return "256"
	}
	return fmt.Sprintf("unknown(%d)", v)
}

// gnbTais lists a gNB's tracking areas as PLMN/TAC.
func gnbTais(list []context.SupportedTAI) string {
	tais := make([]models.Tai, 0, len(list))
	for _, t := range list {
		tais = append(tais, t.Tai)
	}
	return context.TaisText(tais)
}

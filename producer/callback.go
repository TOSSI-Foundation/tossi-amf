// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0
//

package producer

import (
	ctxt "context"
	"fmt"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasConvert"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	nrfCache "github.com/TOSSI-Foundation/Tossi-libs/openapi/nrfcache"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/TOSSI-Foundation/tossi-amf/consumer"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	gmm_message "github.com/TOSSI-Foundation/tossi-amf/gmm/message"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/nas"
	ngap_message "github.com/TOSSI-Foundation/tossi-amf/ngap/message"
	"github.com/TOSSI-Foundation/tossi-amf/util"
)

func SmContextHandler(ctx ctxt.Context, s1, s2 string, msg interface{}) (interface{}, string, interface{}, interface{}) {
	switch msg := msg.(type) {
	case models.SmContextStatusNotification:
		var pduSessionID int
		if pduSessionIDTmp, err := strconv.Atoi(s2); err != nil {
			logger.ProducerLog.Warnw("PDU Session ID atoi failed", "error", err)
		} else {
			pduSessionID = pduSessionIDTmp
		}
		r1 := SmContextStatusNotifyProcedure(ctx, s1, int32(pduSessionID), msg)
		return nil, "", anyOrNil(r1), nil
	case models.PolicyUpdate:
		r1 := AmPolicyControlUpdateNotifyUpdateProcedure(s1, msg)
		return nil, "", anyOrNil(r1), nil
	case models.TerminationNotification:
		r1 := AmPolicyControlUpdateNotifyTerminateProcedure(ctx, s1, msg)
		return nil, "", anyOrNil(r1), nil
	}

	return nil, "", nil, nil
}

func HandleSmContextStatusNotify(request *httpwrapper.Request) *httpwrapper.Response {
	var ue *context.AmfUe
	var ok bool
	logger.ProducerLog.Infow("Handle SmContext Status Notify")

	guti := request.Params["guti"]
	pduSessionIDString := request.Params["pduSessionId"]

	amfSelf := context.AMF_Self()
	ue, ok = amfSelf.AmfUeFindByGuti(guti)
	if !ok {
		problemDetails := utils.ProblemDetailsContextNotFound(fmt.Sprintf("Guti[%s] Not Found", guti))
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}

	smContextStatusNotification := request.Body.(models.SmContextStatusNotification)
	sbiMsg := context.SbiMsg{
		UeContextId: guti,
		ReqUri:      pduSessionIDString,
		Msg:         smContextStatusNotification,
		Result:      make(chan context.SbiResponseMsg, 10),
	}
	msg := ue.DispatchSbiMsg(SmContextHandler, sbiMsg)
	// problemDetails := SmContextStatusNotifyProcedure(guti, int32(pduSessionID), smContextStatusNotification)
	if msg.ProblemDetails != nil {
		return httpwrapper.NewResponse(int(msg.ProblemDetails.(*models.ProblemDetails).GetStatus()), nil, msg.ProblemDetails.(*models.ProblemDetails))
	} else {
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	}
}

func SmContextStatusNotifyProcedure(ctx ctxt.Context, guti string, pduSessionID int32,
	smContextStatusNotification models.SmContextStatusNotification,
) *models.ProblemDetails {
	amfSelf := context.AMF_Self()

	ue, ok := amfSelf.AmfUeFindByGuti(guti)
	if !ok {
		problemDetails := utils.ProblemDetailsContextNotFound(fmt.Sprintf("Guti[%s] Not Found", guti))
		return problemDetails
	}

	smContext, ok := ue.SmContextFindByPDUSessionID(pduSessionID)
	if !ok {
		problemDetails := utils.ProblemDetailsContextNotFound(fmt.Sprintf("PDUSessionID[%d] Not Found", pduSessionID))
		return problemDetails
	}

	if smContextStatusNotification.StatusInfo.ResourceStatus == models.RESOURCESTATUS_RELEASED {
		ue.ProducerLog.Debugw("Release PDU Session (Cause)", "pdu_session_id", pduSessionID, "cause", smContextStatusNotification.StatusInfo.Cause)

		if smContext.PduSessionIDDuplicated() {
			ue.ProducerLog.Debugw("Resume establishing PDU Session", "pdu_session_id", pduSessionID)
			smContext.SetDuplicatedPduSessionID(false)
			go func() {
				var (
					snssai    models.Snssai
					dnn       string
					smMessage []byte
				)
				smMessage = smContext.ULNASTransport().GetPayloadContainerContents()
				anType := smContext.AccessType()

				if smContext.ULNASTransport().SNSSAI != nil {
					snssai = nasConvert.SnssaiToModels(smContext.ULNASTransport().SNSSAI)
				} else {
					if allowedNssai := ue.GetAllowedNssai(anType); allowedNssai != nil {
						snssai = allowedNssai[0].AllowedSnssai
					} else {
						ue.GmmLog.Errorw("UE doesn't have allowedNssai")
						return
					}
				}

				if smContext.ULNASTransport().DNN != nil {
					dnn = string(smContext.ULNASTransport().GetDNN())
				} else {
					if ue.SmfSelectionData != nil {
						snssaiStr := util.SnssaiModelsToHex(snssai)
						if snssaiInfo, ok := ue.SmfSelectionData.GetSubscribedSnssaiInfos()[snssaiStr]; ok {
							for _, dnnInfo := range snssaiInfo.DnnInfos {
								if dnnInfo.GetDefaultDnnIndicator() {
									dnn = *dnnInfo.GetDnn().String
								}
							}
						} else {
							// user's subscription context obtained from UDM does not contain the default DNN for the,
							// S-NSSAI, the AMF shall use a locally configured DNN as the DNN
							dnn = "internet"
						}
					}
				}

				newSmContext, cause, err := consumer.SelectSmf(ctx, ue, anType, pduSessionID, snssai, dnn)
				if err != nil {
					logger.CallbackLog.Errorw("SM context status notify procedure failed", "error", err)
					gmm_message.SendDLNASTransport(ue.GetRanUe(anType), anType,
						nasMessage.PayloadContainerTypeN1SMInfo,
						smContext.ULNASTransport().GetPayloadContainerContents(), pduSessionID, cause, nil, 0)
					return
				}

				response, smContextRef, errResponse, problemDetail, err := consumer.SendCreateSmContextRequest(
					ctx, ue, newSmContext, nil, smMessage)
				if response != nil {
					newSmContext.SetSmContextRef(smContextRef)
					newSmContext.SetUserLocation(ue.GetLocation())
					ue.GmmLog.Infow("PDU session context created at the SMF", ue.LogFacts("pdu_session_id", pduSessionID,
						"dnn", newSmContext.Dnn(), "slice", context.SnssaiText(newSmContext.Snssai()), "smf", newSmContext.SmfID())...)
					ue.StoreSmContext(pduSessionID, newSmContext)
					// TODO: handle response(response N2SmInfo to RAN if exists)
				} else if errResponse != nil {
					ue.ProducerLog.Warnw("PDU Session Establishment Request is rejected by SMF[pduSessionId]", "pdu_session_id", pduSessionID)
					var binaryDataN1SmMessage []byte
					if n1File := errResponse.GetBinaryDataN1SmMessage(); n1File != nil {
						data, readErr := util.ReadAndCleanupBinaryTempFile(n1File)
						if readErr != nil {
							ue.ProducerLog.Errorw("Read binaryDataN1SmMessage failed", "error", readErr)
						} else {
							binaryDataN1SmMessage = data
						}
					}
					// The SMF can refuse without attaching a reject, and an empty payload
					// container is not a message the UE can act on.
					if len(binaryDataN1SmMessage) == 0 {
						ue.ProducerLog.Warnw("The SMF's rejection carries no message for the UE", "pdu_session_id", pduSessionID)
					} else {
						gmm_message.SendDLNASTransport(ue.GetRanUe(anType), anType,
							nasMessage.PayloadContainerTypeN1SMInfo, binaryDataN1SmMessage, pduSessionID, 0, nil, 0)
					}
				} else if err != nil {
					ue.ProducerLog.Errorw("Failed to create smContext[pduSessionID] failed", "pdu_session_id", pduSessionID, "error", err)
				} else {
					ue.ProducerLog.Errorw("Failed to create smContext[pduSessionID], Error", "pdu_session_id", pduSessionID, "problem_detail", tossilog.Text(problemDetail))
				}
				smContext.DeleteULNASTransport()
			}()
		} else {
			ue.SmContextList.Delete(pduSessionID)
		}
	} else {
		invalidParam := models.NewInvalidParam("StatusInfo.ResourceStatus")
		invalidParam.SetReason("invalid value")
		problemDetails := utils.ProblemDetailsWithInvalidParams(
			"Invalid message format", http.StatusBadRequest, "",
			[]models.InvalidParam{*invalidParam})
		problemDetails.SetCause(utils.CauseInvalidMsgFormat)
		return problemDetails
	}
	return nil
}

func HandleAmPolicyControlUpdateNotifyUpdate(request *httpwrapper.Request) *httpwrapper.Response {
	var ue *context.AmfUe
	var ok bool
	logger.ProducerLog.Infow("Handle AM Policy Control Update Notify [Policy update notification]")

	polAssoID := request.Params["polAssoId"]
	policyUpdate := request.Body.(models.PolicyUpdate)

	amfSelf := context.AMF_Self()
	ue, ok = amfSelf.AmfUeFindByPolicyAssociationID(polAssoID)
	if !ok {
		problemDetails := utils.ProblemDetailsContextNotFound(fmt.Sprintf("Policy Association ID[%s] Not Found", polAssoID))
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	sbiMsg := context.SbiMsg{
		UeContextId: polAssoID,
		ReqUri:      "",
		Msg:         policyUpdate,
		Result:      make(chan context.SbiResponseMsg, 10),
	}
	msg := ue.DispatchSbiMsg(SmContextHandler, sbiMsg)
	// problemDetails := AmPolicyControlUpdateNotifyUpdateProcedure(polAssoID, policyUpdate)

	if msg.ProblemDetails != nil {
		return httpwrapper.NewResponse(int(msg.ProblemDetails.(*models.ProblemDetails).GetStatus()), nil, msg.ProblemDetails.(*models.ProblemDetails))
	} else {
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	}
}

func AmPolicyControlUpdateNotifyUpdateProcedure(polAssoID string,
	policyUpdate models.PolicyUpdate,
) *models.ProblemDetails {
	amfSelf := context.AMF_Self()

	ue, ok := amfSelf.AmfUeFindByPolicyAssociationID(polAssoID)
	if !ok {
		problemDetails := utils.ProblemDetailsContextNotFound(fmt.Sprintf("Policy Association ID[%s] Not Found", polAssoID))
		return problemDetails
	}

	ue.AmPolicyAssociation.Triggers = policyUpdate.Triggers
	ue.RequestTriggerLocationChange = false

	for _, trigger := range policyUpdate.Triggers {
		if trigger == models.REQUESTTRIGGER_LOC_CH {
			ue.RequestTriggerLocationChange = true
		}
		//if trigger == models.REQUESTTRIGGER_PRA_CH {
		// TODO: Presence Reporting Area handling (TS 23.503 6.1.2.5, TS 23.501 5.6.11)
		//}
	}

	if policyUpdate.ServAreaRes != nil {
		ue.AmPolicyAssociation.ServAreaRes = policyUpdate.ServAreaRes
	}

	if policyUpdate.GetRfsp() != 0 {
		ue.AmPolicyAssociation.Rfsp = policyUpdate.Rfsp
	}

	if ue != nil {
		// use go routine to write response first to ensure the order of the procedure
		go func() {
			// UE is CM-Connected State
			if ue.HasLiveRanConnection(models.ACCESSTYPE__3_GPP_ACCESS) {
				gmm_message.SendConfigurationUpdateCommand(ue, models.ACCESSTYPE__3_GPP_ACCESS, nil)
				// UE is CM-IDLE => paging
			} else {
				message, err := gmm_message.BuildConfigurationUpdateCommand(ue, models.ACCESSTYPE__3_GPP_ACCESS, nil)
				if err != nil {
					logger.GmmLog.Errorw("Build Configuration Update Command Failed", "error", err)
					return
				}

				ue.ConfigurationUpdateMessage = message
				ue.SetOnGoing(models.ACCESSTYPE__3_GPP_ACCESS, &context.OnGoingProcedureWithPrio{
					Procedure: context.OnGoingProcedurePaging,
				})

				pkg, err := ngap_message.BuildPaging(ue, nil, false)
				if err != nil {
					logger.NgapLog.Errorw("Build Paging failed", "error", err)
					return
				}
				ngap_message.SendPaging(ue, pkg)
			}
		}()
	}
	return nil
}

// TS 29.507 4.2.4.3
func HandleAmPolicyControlUpdateNotifyTerminate(request *httpwrapper.Request) *httpwrapper.Response {
	var ue *context.AmfUe
	logger.ProducerLog.Infow("Handle AM Policy Control Update Notify [Request for termination of the policy association]")

	polAssoID := request.Params["polAssoId"]
	terminationNotification := request.Body.(models.TerminationNotification)

	amfSelf := context.AMF_Self()
	ue, ok := amfSelf.AmfUeFindByPolicyAssociationID(polAssoID)
	if !ok {
		problemDetails := utils.ProblemDetailsContextNotFound(fmt.Sprintf("Policy Association ID[%s] Not Found", polAssoID))
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	sbiMsg := context.SbiMsg{
		UeContextId: polAssoID,
		ReqUri:      "",
		Msg:         terminationNotification,
		Result:      make(chan context.SbiResponseMsg, 10),
	}
	msg := ue.DispatchSbiMsg(SmContextHandler, sbiMsg)

	// problemDetails := AmPolicyControlUpdateNotifyTerminateProcedure(polAssoID, terminationNotification)
	if msg.ProblemDetails != nil {
		return httpwrapper.NewResponse(int(msg.ProblemDetails.(*models.ProblemDetails).GetStatus()), nil, msg.ProblemDetails.(*models.ProblemDetails))
	} else {
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	}
}

func AmPolicyControlUpdateNotifyTerminateProcedure(ctx ctxt.Context, polAssoID string,
	terminationNotification models.TerminationNotification,
) *models.ProblemDetails {
	amfSelf := context.AMF_Self()

	ue, ok := amfSelf.AmfUeFindByPolicyAssociationID(polAssoID)
	if !ok {
		problemDetails := utils.ProblemDetailsContextNotFound(fmt.Sprintf("Policy Association ID[%s] Not Found", polAssoID))
		return problemDetails
	}

	logger.CallbackLog.Infow("Cause of AM Policy termination", "cause", tossilog.Text(terminationNotification.Cause))

	// use go routine to write response first to ensure the order of the procedure
	go func() {
		problem, err := consumer.AMPolicyControlDelete(ctx, ue)
		if problem != nil {
			logger.ProducerLog.Errorw("AM Policy Control Delete Failed Problem", "problem", tossilog.Text(problem))
		} else if err != nil {
			logger.ProducerLog.Errorw("AM Policy Control Delete failed", "error", err)
		}
	}()
	return nil
}

// TS 23.502 4.2.2.2.3 Registration with AMF re-allocation
func HandleN1MessageNotify(request *httpwrapper.Request) *httpwrapper.Response {
	logger.ProducerLog.Infow("Handle N1 Message Notify")

	n1MessageNotify := request.Body.(models.N1MessageNotifyRequest)

	problemDetails := N1MessageNotifyProcedure(n1MessageNotify)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	}
}

func N1MessageNotifyProcedure(n1MessageNotify models.N1MessageNotifyRequest) *models.ProblemDetails {
	logger.ProducerLog.Debugw("N1MessageNotify", "n1_message_notify", tossilog.Lazy(n1MessageNotify))

	amfSelf := context.AMF_Self()

	registrationCtxtContainer := n1MessageNotify.JsonData.GetRegistrationCtxtContainer()
	if reflect.DeepEqual(registrationCtxtContainer.GetUeContext(), models.UeContext{}) {
		problemDetails := utils.ProblemDetailsMandatoryIeMissing("Missing IE [UeContext] in RegistrationCtxtContainer")
		return problemDetails
	}

	ran, ok := amfSelf.AmfRanFindByRanID(*registrationCtxtContainer.RanNodeId.Get())
	if !ok {
		problemDetails := utils.ProblemDetailsMandatoryIeIncorrect(fmt.Sprintf("can not find RAN[RanId: %+v]", *registrationCtxtContainer.RanNodeId.Get()))
		return problemDetails
	}

	go func() {
		var amfUe *context.AmfUe
		ueContext := registrationCtxtContainer.UeContext
		if ueContext.GetSupi() != "" {
			amfUe = amfSelf.NewAmfUe(ueContext.GetSupi())
		} else {
			amfUe = amfSelf.NewAmfUe("")
		}
		amfUe.CopyDataFromUeContextModel(ueContext)

		ranUe := ran.RanUeFindByRanUeNgapID(int64(registrationCtxtContainer.AnN2ApId))

		ranUe.Location = registrationCtxtContainer.GetUserLocation()
		// The setter, not a plain assignment: NewAmfUe has already put this UE in the
		// UE pool, so an SBI handler can find it and read Location while this
		// goroutine -- one N1MessageNotifyProcedure spawned -- is writing it.
		amfUe.SetLocation(registrationCtxtContainer.GetUserLocation())
		ranUe.UeContextRequest = registrationCtxtContainer.GetUeContextRequest()
		ranUe.OldAmfName = registrationCtxtContainer.InitialAmfName

		if registrationCtxtContainer.AllowedNssai != nil {
			allowedNssai := registrationCtxtContainer.AllowedNssai
			amfUe.SetAllowedNssai(allowedNssai.AccessType, allowedNssai.AllowedSnssaiList)
		}

		if len(registrationCtxtContainer.ConfiguredNssai) > 0 {
			amfUe.ConfiguredNssai = registrationCtxtContainer.ConfiguredNssai
		}

		amfUe.AttachRanUe(ranUe)

		nasPdu, err := util.ReadAndCleanupBinaryTempFile(n1MessageNotify.GetBinaryDataN1Message())
		if err != nil {
			logger.ProducerLog.Errorw("Read N1 Message Failed", "error", err)
		}
		nas.HandleNAS(ctxt.Background(), ranUe, ngapType.ProcedureCodeInitialUEMessage, nasPdu)
	}()
	return nil
}

func HandleNfSubscriptionStatusNotify(ctx ctxt.Context, request *httpwrapper.Request) *httpwrapper.Response {
	logger.ProducerLog.Debugw("Handle NF Status Notify")

	notificationData := request.Body.(models.NotificationData)

	problemDetails := NfSubscriptionStatusNotifyProcedure(ctx, notificationData)
	if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	}
}

func NfSubscriptionStatusNotifyProcedure(ctx ctxt.Context, notificationData models.NotificationData) *models.ProblemDetails {
	logger.ProducerLog.Debugw("NfSubscriptionStatusNotify", "nf_subscription_status_notify", tossilog.Lazy(notificationData))

	if notificationData.Event == "" || notificationData.NfInstanceUri == "" {
		problemDetails := utils.ProblemDetailsMandatoryIeMissing("Missing IE [Event]/[NfInstanceUri] in NotificationData")
		return problemDetails
	}
	nfInstanceId := notificationData.NfInstanceUri[strings.LastIndex(notificationData.NfInstanceUri, "/")+1:]

	logger.ProducerLog.Infow("NF status notification from the NRF", "event", notificationData.Event)
	// If nrf caching is enabled, go ahead and delete the entry from the cache.
	// This will force the amf to do nf discovery and get the updated nf profile from the nrf.
	if notificationData.Event == models.NOTIFICATIONEVENTTYPE_NF_DEREGISTERED {
		if context.AMF_Self().EnableNrfCaching {
			ok := nrfCache.RemoveNfProfileFromNrfCache(nfInstanceId)
			logger.ProducerLog.Debugw("Nfinstance deleted from cache", "nf_instance", tossilog.Lazy(nfInstanceId), "ok", tossilog.Lazy(ok))
		}
		if subscriptionId, ok := context.AMF_Self().NfStatusSubscriptions.Load(nfInstanceId); ok {
			logger.ConsumerLog.Debugw("SubscriptionId is", "nf_instance", tossilog.Lazy(nfInstanceId), "string", tossilog.Lazy(subscriptionId.(string)))
			problemDetails, err := consumer.SendRemoveSubscription(ctx, subscriptionId.(string))
			if problemDetails != nil {
				logger.ConsumerLog.Errorw("Remove NF Subscription Failed Problem", "problem_details", tossilog.Text(problemDetails))
			} else if err != nil {
				logger.ConsumerLog.Errorw("Remove NF Subscription failed", "error", err)
			} else {
				logger.ConsumerLog.Infow("Remove NF Subscription successful")
				context.AMF_Self().NfStatusSubscriptions.Delete(nfInstanceId)
			}
		} else {
			logger.ProducerLog.Infow("NF instance not known here", "nf_instance", nfInstanceId)
		}
	}

	return nil
}

func HandleDeregistrationNotification(ctx ctxt.Context, request *httpwrapper.Request) *httpwrapper.Response {
	logger.ProducerLog.Infow("Handle Deregistration Notification")
	deregistrationData := request.Body.(models.DeregistrationData)

	switch deregistrationData.DeregReason {
	case "SUBSCRIPTION_WITHDRAWN":
		amfSelf := context.AMF_Self()
		if supi, exists := request.Params["supi"]; exists {
			reqUri := request.URL.RequestURI()
			if ue, ok := amfSelf.AmfUeFindBySupi(supi); ok {
				logger.ProducerLog.Debugw("Amf ue found", "supi", tossilog.Lazy(ue.GetSupi()))
				sbiMsg := context.SbiMsg{
					UeContextId: ue.GetSupi(),
					ReqUri:      reqUri,
					Msg:         nil,
					Result:      make(chan context.SbiResponseMsg, 10),
				}
				msg := ue.DispatchSbiMsg(HandleOAMPurgeUEContextRequest, sbiMsg)
				if msg.ProblemDetails != nil {
					return httpwrapper.NewResponse(int(msg.ProblemDetails.(*models.ProblemDetails).GetStatus()), nil, msg.ProblemDetails.(*models.ProblemDetails))
				} else {
					return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
				}
			} else {
				return httpwrapper.NewResponse(http.StatusNotFound, nil, nil)
			}
		}

	case "":
		problemDetails := utils.ProblemDetailsMandatoryIeMissing("Missing IE [DeregReason] in DeregistrationData")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)

	default:
		problemDetails := utils.ProblemDetailsNotImplemented("Unsupported [DeregReason] in DeregistrationData")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	return nil
}

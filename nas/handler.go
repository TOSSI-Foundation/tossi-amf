// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package nas

import (
	ctxt "context"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"os"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/nas/nas_security"
	"github.com/TOSSI-Foundation/tossi-amf/protos/tossiAmfServer"
)

func HandleNAS(ctx ctxt.Context, ue *context.RanUe, procedureCode int64, nasPdu []byte) {
	amfSelf := context.AMF_Self()

	if ue == nil {
		logger.NasLog.Errorw("RanUe is nil")
		return
	}

	if nasPdu == nil {
		ue.Log.Errorw("NasPdu is nil")
		return
	}

	// Read the association once and work from that pointer for the rest of the
	// function. Re-reading it is what makes this path fatal rather than merely wrong:
	// a release running on another goroutine clears it, and nothing here recovers from
	// a nil dereference.
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		amfUe = nas_security.FetchUeContextWithMobileIdentity(nasPdu)
		ue.SetAmfUe(amfUe)

		if amfUe == nil {
			amfUe = amfSelf.NewAmfUe("")
			ue.SetAmfUe(amfUe)
		} else {
			if amfSelf.EnableSctpLb && amfSelf.EnableDbStore {
				/* checking the guti-ue belongs to this amf instance */
				id, err := amfSelf.Drsm.FindOwnerInt32ID(amfUe.GetTmsi())
				if err != nil {
					logger.NasLog.Errorw("Error checking guti-ue", "error", err)
				}
				if id != nil && id.PodName != os.Getenv("HOSTNAME") {
					rsp := &tossiAmfServer.AmfMessage{}
					rsp.VerboseMsg = "Redirecting Msg From AMF Pod !"
					rsp.Msgtype = tossiAmfServer.MsgType_REDIRECT_MSG
					rsp.AmfId = os.Getenv("HOSTNAME")
					/* TODO for this release setting pod ip to simplify logic in sctplb */
					rsp.RedirectId = id.PodIp
					rsp.GnbId = ue.Ran.GnbId
					rsp.Msg = ue.SctplbMsg
					amfUe.Remove()
					ue.Ran.Amf2RanMsgChan <- rsp
					return
				}
			}
		}

		ue.Log.Infow("Antype from new RanUe", "an_type", tossilog.Text(ue.Ran.AnType))
		// AnType is set in SetRanId function. This is called
		// when we handle NGSetup. In case of sctplb enabled,
		// we dont call this function when AMF restarts. So we
		// need to set the AnType from stored Information.
		if amfSelf.EnableSctpLb {
			ue.Ran.AnType = models.ACCESSTYPE__3_GPP_ACCESS
		}
		amfUe.AttachRanUe(ue)

		amfUe.Mutex.Lock()
		if amfUe.EventChannel == nil {
			amfUe.EventChannel = amfUe.NewEventChannel()
			amfUe.EventChannel.UpdateNasHandler(DispatchMsg)
			go amfUe.EventChannel.Start(ctx)
		}
		amfUe.EventChannel.UpdateNasHandler(DispatchMsg)
		amfUe.Mutex.Unlock()

		nasMsg := context.NasMsg{
			Context:       ctx,
			AnType:        ue.Ran.AnType,
			NasMsg:        nasPdu,
			ProcedureCode: procedureCode,
		}
		amfUe.EventChannel.SubmitMessage(nasMsg)

		return
	}
	if amfSelf.EnableSctpLb {
		ue.Ran.AnType = models.ACCESSTYPE__3_GPP_ACCESS
	}

	msg, err := nas_security.Decode(amfUe, ue.Ran.AnType, nasPdu)
	if err != nil {
		amfUe.NASLog.Errorw("NAS failed", "error", err)
		return
	}
	if err := Dispatch(ctx, amfUe, ue.Ran.AnType, procedureCode, msg); err != nil {
		amfUe.NASLog.Errorw("Handle NAS failed", "error", err)
	}
}

func DispatchMsg(amfUe *context.AmfUe, transInfo context.NasMsg) {
	amfUe.NASLog.Infow("Handle Nas Message")
	msg, err := nas_security.Decode(amfUe, transInfo.AnType, transInfo.NasMsg)
	if err != nil {
		amfUe.NASLog.Errorw("Dispatch msg failed", "error", err)
		return
	}

	if err := Dispatch(transInfo.Context, amfUe, transInfo.AnType, transInfo.ProcedureCode, msg); err != nil {
		amfUe.NASLog.Errorw("Handle NAS failed", "error", err)
	}
}

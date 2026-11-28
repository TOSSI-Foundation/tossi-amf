// Copyright (c) 2026 Intel Corporation
// SPDX-FileCopyrightText: 2022 Open Networking Foundation <info@opennetworking.org>
// SPDX-License-Identifier: Apache-2.0

package oam

import (
	"fmt"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"net/http"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	openapiUtils "github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/gin-gonic/gin"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/producer"
)

func purgeUEContextProblemDetailsResponse(problemDetails any) (int, any) {
	switch details := problemDetails.(type) {
	case *models.ProblemDetails:
		status := details.GetStatus()
		if status == 0 {
			status = http.StatusInternalServerError
		}
		return int(status), details
	case models.ProblemDetails:
		status := details.GetStatus()
		if status == 0 {
			status = http.StatusInternalServerError
		}
		return int(status), details
	default:
		fallback := openapiUtils.ProblemDetailsSystemFailure(
			fmt.Sprintf("unexpected ProblemDetails type %T in purge UE context response", problemDetails),
		)
		return http.StatusInternalServerError, fallback
	}
}

func HTTPPurgeUEContext(c *gin.Context) {
	setCorsHeader(c)

	amfSelf := context.AMF_Self()
	req := httpwrapper.NewRequest(c.Request, nil)
	if supi, exists := c.Params.Get("supi"); exists {
		req.Params["supi"] = supi
		reqUri := req.URL.RequestURI()
		if ue, ok := amfSelf.AmfUeFindBySupi(supi); ok {
			sbiMsg := context.SbiMsg{
				UeContextId: ue.GetSupi(),
				ReqUri:      reqUri,
				Msg:         nil,
				Result:      make(chan context.SbiResponseMsg, 10),
			}
			msg := ue.DispatchSbiMsg(producer.HandleOAMPurgeUEContextRequest, sbiMsg)
			if msg.ProblemDetails != nil {
				status, body := purgeUEContextProblemDetailsResponse(msg.ProblemDetails)
				c.JSON(status, body)
			} else {
				c.JSON(http.StatusOK, nil)
			}
		} else {
			logger.ProducerLog.Errorw("No Ue found by the provided supi")
			c.JSON(http.StatusNotFound, nil)
		}
	}
}

func HTTPAmfInstanceDown(c *gin.Context) {
	setCorsHeader(c)

	nfId, _ := c.Params.Get("nfid")
	logger.ProducerLog.Infow("AMF Instance Down Notification", "nrf", tossilog.Text(nfId))
	req := httpwrapper.NewRequest(c.Request, nil)
	if nfInstanceId, exists := c.Params.Get("nfid"); exists {
		req.Params["nfid"] = nfInstanceId
		self := context.AMF_Self()
		if self.EnableDbStore {
			self.Drsm.DeletePod(nfInstanceId)
		}
		c.JSON(http.StatusOK, nil)
	}
}

// SPDX-FileCopyrightText: 2022 Infosys Limited
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package httpcallback

import (
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"net/http"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/gin-gonic/gin"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/producer"
)

func HTTPDeregistrationNotification(c *gin.Context) {
	var deregistrationData models.DeregistrationData

	requestBody, err := c.GetRawData()
	if err != nil {
		logger.CallbackLog.Errorw("Get Request Body failed", "error", err)
		problemDetail := utils.ProblemDetailsSystemFailure(err.Error())
		c.JSON(http.StatusInternalServerError, problemDetail)
		return
	}

	err = openapi.Decode(&deregistrationData, requestBody, "application/json")
	if err != nil {
		problemDetail := "[Request Body] " + err.Error()
		rsp := utils.ProblemDetailsMalformedRequestSyntax(problemDetail)
		logger.CallbackLog.Errorw("Deregistration notification failed", "problem_detail", tossilog.Text(problemDetail))
		c.JSON(http.StatusBadRequest, rsp)
		return
	}

	req := httpwrapper.NewRequest(c.Request, deregistrationData)
	if supi, exists := c.Params.Get("supi"); exists {
		req.Params["supi"] = supi
	}
	rsp := producer.HandleDeregistrationNotification(c.Request.Context(), req)

	responseBody, err := openapi.SetBody(rsp.Body, "application/json")
	if err != nil {
		logger.CallbackLog.Errorw("Deregistration notification failed", "error", err)
		problemDetails := utils.ProblemDetailsSystemFailure(err.Error())
		c.JSON(http.StatusInternalServerError, problemDetails)
	} else {
		c.Data(rsp.Status, "application/json", responseBody.Bytes())
	}
}

// SPDX-FileCopyrightText: 2025 Canonical Ltd
// SPDX-FileCopyrightText: 2024 Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0
//

package nfregistration

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/nfConfigApi"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"github.com/TOSSI-Foundation/tossi-amf/consumer"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

var (
	keepAliveTimer      *time.Timer
	keepAliveTimerMutex sync.Mutex
	registerCtxMutex    sync.Mutex
	afterFunc           = time.AfterFunc
)

const (
	defaultHeartbeatTimer int32 = 60
	retryTime                   = 10 * time.Second
)

// StartNfRegistrationService starts the registration service. If the new config is empty, the NF
// deregisters from the NRF. Else, it registers to the NRF. It cancels registerCancel to ensure
// that only one registration process runs at the time.
func StartNfRegistrationService(ctx context.Context, accessAndMobilityConfigChan <-chan []nfConfigApi.AccessAndMobility) {
	var registerCancel context.CancelFunc
	var registerCtx context.Context
	logger.NrfRegistrationLog.Infow("NRF registration service started")
	for {
		select {
		case <-ctx.Done():
			if registerCancel != nil {
				registerCancel()
			}
			logger.NrfRegistrationLog.Infow("NRF registration service stopping")
			return
		case newAccessAndMobilityConfig := <-accessAndMobilityConfigChan:
			// Cancel current sync if running
			if registerCancel != nil {
				logger.NrfRegistrationLog.Infow("NRF registration cancelled")
				registerCancel()
			}

			if len(newAccessAndMobilityConfig) == 0 {
				logger.NrfRegistrationLog.Debugw("Access and Mobility config is empty. AMF will deregister")
				DeregisterNF(ctx)
				return
			}
			logger.NrfRegistrationLog.Debugw("AMF will update registration")
			registerCtx, registerCancel = context.WithCancel(context.Background())
			// Create new cancellable context for this registration
			go registerNF(registerCtx, newAccessAndMobilityConfig)
		}
	}
}

// registerNF sends a RegisterNFInstance. If it fails, it keeps retrying, until the context is cancelled by StartNfRegistrationService
var registerNF = func(registerCtx context.Context, newAccessAndMobilityConfig []nfConfigApi.AccessAndMobility) {
	registerCtxMutex.Lock()
	defer registerCtxMutex.Unlock()
	interval := 0 * time.Millisecond
	for {
		select {
		case <-registerCtx.Done():
			logger.NrfRegistrationLog.Infow("NRF registration no longer needed: it was cancelled")
			return
		case <-time.After(interval):
			nfProfile, _, err := consumer.SendRegisterNFInstance(registerCtx, newAccessAndMobilityConfig)
			if err != nil {
				logger.NrfRegistrationLog.Errorw("Registration with the NRF failed, retrying", "retry_in", retryTime.String())
				interval = retryTime
				continue
			}
			logger.NrfRegistrationLog.Infow("Registered with the NRF", "heartbeat_s", nfProfile.GetHeartBeatTimer())
			tossilog.LogReady(logger.AppLog, "AMF", "heartbeat_s", nfProfile.GetHeartBeatTimer())
			startKeepAliveTimer(registerCtx, nfProfile.GetHeartBeatTimer(), newAccessAndMobilityConfig)
			return
		}
	}
}

// heartbeatNF is the callback function, this is called when keepalivetimer elapsed.
// It sends a Update NF instance to the NRF. If it fails, it tries to register again.
// keepAliveTimer is restarted at the end.
func heartbeatNF(registerCtx context.Context, accessAndMobilityConfig []nfConfigApi.AccessAndMobility) {
	keepAliveTimerMutex.Lock()
	if keepAliveTimer == nil {
		keepAliveTimerMutex.Unlock()
		logger.NrfRegistrationLog.Infow("NRF heartbeat stopped")
		return
	}
	keepAliveTimerMutex.Unlock()

	patchItem := []models.PatchItem{
		{
			Op:    models.PATCHOPERATION_REPLACE,
			Path:  "/nfStatus",
			Value: models.NFSTATUS_REGISTERED,
		},
	}
	patchItem = append(patchItem, loadPatch()...)
	nfProfile, problemDetails, err := consumer.SendUpdateNFInstance(patchItem)

	if shouldRegister(problemDetails, err) {
		logger.NrfRegistrationLog.Debugw("NF heartbeat failed. Trying to register again")
		nfProfile, _, err = consumer.SendRegisterNFInstance(registerCtx, accessAndMobilityConfig)
		if err != nil {
			logger.NrfRegistrationLog.Errorw("Registration with the NRF failed", "error", err.Error())
		} else {
			logger.NrfRegistrationLog.Infow("Registered with the NRF", "heartbeat_s", nfProfile.GetHeartBeatTimer())
		}
	} else {
		logger.NrfRegistrationLog.Debugw("AMF update NF instance (heartbeat) succeeded")
	}
	startKeepAliveTimer(registerCtx, nfProfile.GetHeartBeatTimer(), accessAndMobilityConfig)
}

func shouldRegister(problemDetails *models.ProblemDetails, err error) bool {
	if problemDetails != nil {
		logger.NrfRegistrationLog.Warnw("The NRF refused a heartbeat", "problem", fmt.Sprintf("%+v", problemDetails))
		return true
	}
	if err != nil {
		logger.NrfRegistrationLog.Warnw("Heartbeat to the NRF failed", "error", err.Error())
		return true
	}
	return false
}

var DeregisterNF = func(registerCtx context.Context) {
	keepAliveTimerMutex.Lock()
	stopKeepAliveTimer()
	keepAliveTimerMutex.Unlock()
	err := consumer.SendDeregisterNFInstance(registerCtx)
	if err != nil {
		logger.NrfRegistrationLog.Warnw("Deregistration from the NRF failed", "error", err.Error())
		return
	}
	logger.NrfRegistrationLog.Infow("Deregistered from the NRF")
}

func startKeepAliveTimer(registerCtx context.Context, profileHeartbeatTimer int32, accessAndMobilityConfig []nfConfigApi.AccessAndMobility) {
	keepAliveTimerMutex.Lock()
	defer keepAliveTimerMutex.Unlock()
	stopKeepAliveTimer()
	heartbeatTimer := defaultHeartbeatTimer
	if profileHeartbeatTimer > 0 {
		heartbeatTimer = profileHeartbeatTimer
	}
	heartbeatFunction := func() { heartbeatNF(registerCtx, accessAndMobilityConfig) }
	// AfterFunc starts timer and waits for keepAliveTimer to elapse and then calls heartbeatNF function
	keepAliveTimer = afterFunc(time.Duration(heartbeatTimer)*time.Second, heartbeatFunction)
	logger.NrfRegistrationLog.Debugw("Started heartbeat timer sec", "heartbeat_timer", heartbeatTimer)
}

func stopKeepAliveTimer() {
	if keepAliveTimer != nil {
		keepAliveTimer.Stop()
		keepAliveTimer = nil
		logger.NrfRegistrationLog.Debugw("Stopped heartbeat timer")
	}
}

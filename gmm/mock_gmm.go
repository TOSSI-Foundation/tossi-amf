// SPDX-FileCopyrightText: 2022 Open Networking Foundation <info@opennetworking.org>
//
// SPDX-License-Identifier: Apache-2.0
//

package gmm

import (
	ctxt "context"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"

	"github.com/TOSSI-Foundation/Tossi-libs/util/fsm"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

var (
	MockRegisteredCallCount            uint32 = 0
	MockDeregisteredInitiatedCallCount uint32 = 0
	MockContextSetupCallCount          uint32 = 0
	MockDeRegisteredCallCount          uint32 = 0
	MockSecurityModeCallCount          uint32 = 0
	MockAuthenticationCallCount        uint32 = 0
)

var mockCallbacks = fsm.Callbacks{
	context.Deregistered:            MockDeRegistered,
	context.Authentication:          MockAuthentication,
	context.SecurityMode:            MockSecurityMode,
	context.ContextSetup:            MockContextSetup,
	context.Registered:              MockRegistered,
	context.DeregistrationInitiated: MockDeregisteredInitiated,
}

func Mockinit() {
	if f, err := fsm.NewFSM(transitions, mockCallbacks); err != nil {
		logger.GmmLog.Errorw("Initialize Gmm FSM failed", "error", err)
	} else {
		GmmFSM = f
	}
}

func MockDeRegistered(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	logger.GmmLog.Infow("MockDeRegistered")
	MockDeRegisteredCallCount++
}

func MockAuthentication(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	logger.GmmLog.Infow("MockAuthentication")
	MockAuthenticationCallCount++
}

func MockSecurityMode(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	logger.GmmLog.Infow("MockSecurityMode")
	MockSecurityModeCallCount++
}

func MockContextSetup(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	logger.GmmLog.Infow("MockContextSetup")
	MockContextSetupCallCount++
}

func MockRegistered(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	logger.GmmLog.Infow("Mock registered", "event", tossilog.Text(event))
	logger.GmmLog.Infow("MockRegistered")
	MockRegisteredCallCount++
}

func MockDeregisteredInitiated(ctx ctxt.Context, state *fsm.State, event fsm.EventType, args fsm.ArgsType) {
	logger.GmmLog.Infow("MockDeregisteredInitiated")
	MockDeregisteredInitiatedCallCount++

	amfUe := args[ArgAmfUe].(*context.AmfUe)
	amfUe.Remove()
}

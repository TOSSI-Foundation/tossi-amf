// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package gmm

import (
	ctxt "context"
	"slices"
	"sync"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/util/fsm"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"go.uber.org/zap"
)

// Entering Registered or Deregistered is what a REGISTRATION_STATE_REPORT reports
// (TS 29.518 §6.2.6.3.3); both entries have to reach the event hook, and the Registered one
// also offers a CONNECTIVITY_STATE_REPORT for a UE that connected before it had a SUPI.
func TestRegistrationStateChangesReachTheEventHook(t *testing.T) {
	disableKafkaForRelayTest(t)

	var mu sync.Mutex
	var raised []models.AmfEventType
	context.SetUeEventHook(func(_ *context.AmfUe, eventType models.AmfEventType) {
		mu.Lock()
		raised = append(raised, eventType)
		mu.Unlock()
	})
	t.Cleanup(func() { context.SetUeEventHook(nil) })

	accessType := models.ACCESSTYPE__3_GPP_ACCESS
	// What the callbacks touch: ClearRegistrationRequestData reads the RanUe map and replaces the
	// ongoing procedure, logging the one it replaces; DeregistrationAcceptEvent sets ue.State.
	state := fsm.NewState(context.Deregistered)
	ue := &context.AmfUe{
		Supi:   "imsi-001010000009901",
		GmmLog: zap.NewNop().Sugar(),
		RanUe:  make(map[models.AccessType]*context.RanUe),
		OnGoing: map[models.AccessType]*context.OnGoingProcedureWithPrio{
			accessType: {Procedure: context.OnGoingProcedureNothing},
		},
		State: map[models.AccessType]*fsm.State{accessType: state},
	}
	args := fsm.ArgsType{ArgAmfUe: ue, ArgAccessType: accessType}

	steps := []struct {
		from  fsm.StateType
		event fsm.EventType
		want  []models.AmfEventType
	}{
		{context.ContextSetup, ContextSetupSuccessEvent, []models.AmfEventType{
			models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT, models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT,
		}},
		// SetDeregisteredState reports, and so does the Deregistered entry; the notifier sends
		// one report, as the second repeats the state.
		{context.DeregistrationInitiated, DeregistrationAcceptEvent, []models.AmfEventType{
			models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT, models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT,
		}},
	}
	for _, step := range steps {
		mu.Lock()
		raised = nil
		mu.Unlock()
		state.Set(step.from)
		if err := GmmFSM.SendEvent(ctxt.Background(), state, step.event, args); err != nil {
			t.Fatalf("%s from %s: %v", step.event, step.from, err)
		}
		mu.Lock()
		got := slices.Clone(raised)
		mu.Unlock()
		if !slices.Equal(got, step.want) {
			t.Errorf("%s from %s raised %v, want %v", step.event, step.from, got, step.want)
		}
	}
}

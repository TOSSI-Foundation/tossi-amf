// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0

package gmm

import (
	ctxt "context"
	"reflect"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasConvert"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/util/fsm"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"go.uber.org/zap"
)

// idleUeWithSessions is a registered UE in idle mode with SM contexts for the given PDU sessions, on its own TAI.
func idleUeWithSessions(ids ...int32) *context.AmfUe {
	ue := &context.AmfUe{
		GmmLog:                   zap.NewNop().Sugar(),
		NASLog:                   zap.NewNop().Sugar(),
		RanUe:                    make(map[models.AccessType]*context.RanUe),
		OnGoing:                  make(map[models.AccessType]*context.OnGoingProcedureWithPrio),
		State:                    make(map[models.AccessType]*fsm.State),
		SubscriptionDataValid:    true,
		SecurityContextAvailable: true,
		Pei:                      testPei,
	}
	ue.State[models.ACCESSTYPE__3_GPP_ACCESS] = fsm.NewState(context.Registered)
	ue.OnGoing[models.ACCESSTYPE__3_GPP_ACCESS] = &context.OnGoingProcedureWithPrio{Procedure: context.OnGoingProcedureNothing}
	ue.NgKsi.Ksi = 1
	ran := context.NewAmfRanDefault()
	ran.AnType = models.ACCESSTYPE__3_GPP_ACCESS
	tai := models.Tai{PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"}, Tac: "000001"}
	ue.RanUe[models.ACCESSTYPE__3_GPP_ACCESS] = &context.RanUe{AmfUe: ue, Log: zap.NewNop().Sugar(), Ran: ran, Tai: tai}
	ue.Tai = tai
	for _, id := range ids {
		sm := context.NewSmContext(id)
		sm.SetAccessType(models.ACCESSTYPE__3_GPP_ACCESS)
		ue.SmContextList.Store(id, sm)
	}
	return ue
}

// uplinkData is an Uplink data status IE naming the given PDU sessions.
func uplinkData(ids ...int) *nasType.UplinkDataStatus {
	var marked [16]bool
	for _, id := range ids {
		marked[id] = true
	}
	ie := nasType.NewUplinkDataStatus(nasMessage.ServiceRequestUplinkDataStatusType)
	ie.SetLen(2)
	ie.Buffer = nasConvert.PSIToBuf(marked)
	return ie
}

// Live 2026-11-11: a phone woken from idle to place an IMS call (or send an SMS) got a Service Accept with no PDU
// session — no user plane for its INVITE or MESSAGE — and the gNB released it 3 s later. TS 24.501 5.6.1.4.1: the PDU
// sessions in the Uplink data status IE are re-established whatever the service type, signalling included.
func TestServiceRequestReactivatesTheSessionsItsUplinkDataStatusNames(t *testing.T) {
	for _, tc := range []struct {
		name        string
		serviceType uint8
	}{
		{"signalling", nasMessage.ServiceTypeSignalling},
		{"data", nasMessage.ServiceTypeData},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []int32
			original := activateUpCnxState
			t.Cleanup(func() { activateUpCnxState = original })
			activateUpCnxState = func(_ ctxt.Context, _ *context.AmfUe, sm *context.SmContext, _ models.AccessType) (
				*models.UpdateSmContext200Response, *models.UpdateSmContext400Response, *models.ProblemDetails, error,
			) {
				asked = append(asked, sm.PduSessionID())
				return nil, nil, nil, nil // no answer: the session is reported as not re-established
			}

			ue := idleUeWithSessions(1, 2)
			req := nasMessage.NewServiceRequest(0)
			req.SetServiceTypeValue(tc.serviceType)
			req.UplinkDataStatus = uplinkData(2) // the IMS session has an INVITE to send

			handleWithoutGnb(ue, req)

			if !reflect.DeepEqual(asked, []int32{2}) {
				t.Fatalf("SMF asked to re-establish %v, want [2] (the session the Uplink data status names)", asked)
			}
		})
	}
}

// A signalling Service Request without an Uplink data status still wakes no PDU session.
func TestSignallingServiceRequestWithoutUplinkDataWakesNoSession(t *testing.T) {
	original := activateUpCnxState
	t.Cleanup(func() { activateUpCnxState = original })
	activateUpCnxState = func(_ ctxt.Context, _ *context.AmfUe, _ *context.SmContext, _ models.AccessType) (
		*models.UpdateSmContext200Response, *models.UpdateSmContext400Response, *models.ProblemDetails, error,
	) {
		t.Fatal("the SMF was asked to re-establish a session")
		return nil, nil, nil, nil
	}
	ue := idleUeWithSessions(1, 2)
	req := nasMessage.NewServiceRequest(0)
	req.SetServiceTypeValue(nasMessage.ServiceTypeSignalling)
	handleWithoutGnb(ue, req)
}

// handleWithoutGnb runs the Service Request as far as this test UE allows: the SMF is asked first, then the
// InitialContextSetupRequest is built, which needs the UE's security keys and a gNB this test UE has not — that part
// (covered elsewhere) is cut short here.
func handleWithoutGnb(ue *context.AmfUe, req *nasMessage.ServiceRequest) {
	defer func() { _ = recover() }()
	_ = HandleServiceRequest(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, req)
}

func TestServiceRequestLogHelpers(t *testing.T) {
	if got := psis(uplinkData(1, 5).Buffer); !reflect.DeepEqual(got, []int{1, 5}) {
		t.Fatalf("psis = %v, want [1 5]", got)
	}
	if psis(nil) != nil {
		t.Fatal("a missing IE named sessions")
	}
	if serviceTypeName(nasMessage.ServiceTypeSignalling) != "signalling" || serviceTypeName(9) != "type-9" {
		t.Fatal(serviceTypeName(nasMessage.ServiceTypeSignalling), serviceTypeName(9))
	}
	ue := idleUeWithSessions(2, 1)
	if got := ue.SmContextIDs(); !reflect.DeepEqual(got, []int32{1, 2}) {
		t.Fatalf("SmContextIDs = %v", got)
	}
}

// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package gmm

import (
	ctxt "context"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/util/fsm"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"go.uber.org/zap"
)

// A UE paged for a location request answers with a mobile terminated
// Service Request while nothing is pending for it. The AMF must still
// accept it (TS 24.501 clause 5.6.1.4.1), exactly once.
func TestMobileTerminatedServiceRequestWithNothingPendingIsAccepted(t *testing.T) {
	original := sendServiceAccept
	defer func() { sendServiceAccept = original }()
	accepts := 0
	sendServiceAccept = func(*context.AmfUe, models.AccessType, ngapType.PDUSessionResourceSetupListCxtReq,
		ngapType.PDUSessionResourceSetupListSUReq, *[16]bool, *[16]bool, []uint8, []uint8,
	) error {
		accepts++
		return nil
	}

	{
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
		ue.OnGoing[models.ACCESSTYPE__3_GPP_ACCESS] = &context.OnGoingProcedureWithPrio{Procedure: context.OnGoingProcedurePaging}
		ue.NgKsi.Ksi = 1
		ran := context.NewAmfRanDefault()
		ran.AnType = models.ACCESSTYPE__3_GPP_ACCESS
		ue.RanUe[models.ACCESSTYPE__3_GPP_ACCESS] = &context.RanUe{AmfUe: ue, Log: zap.NewNop().Sugar(), Ran: ran}

		serviceRequest := nasMessage.NewServiceRequest(0)
		serviceRequest.SetServiceTypeValue(nasMessage.ServiceTypeMobileTerminatedServices)
		if err := HandleServiceRequest(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, serviceRequest); err != nil {
			t.Fatal(err)
		}
		if accepts != 1 {
			t.Errorf("SERVICE ACCEPT sent %d times, want 1", accepts)
		}
	}
}

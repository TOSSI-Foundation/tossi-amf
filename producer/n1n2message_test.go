// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net/http"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/tossi-amf/context"
)

// An SMSF that labels its binary part with a Content-ID other than binaryDataN1Message gets past the multipart
// decoder with an N1 container and no bytes. That request used to slip through the connected-UE branch, which sends
// only what it has, into the idle one: the UE was paged and the SMSF told to wait. It is refused instead, and
// nothing is stored for a later Service Request to find.
func TestN1N2TransferWithAnEmptyN1ContainerIsRefused(t *testing.T) {
	disableKafkaForTest(t)
	self := context.AMF_Self()

	const supi = "imsi-208930100007532"
	ue := self.NewAmfUe(supi)
	t.Cleanup(func() {
		if _, ok := self.AmfUeFindBySupi(supi); ok {
			ue.Remove()
		}
	})

	request := models.N1N2MessageTransferRequest{
		JsonData: &models.N1N2MessageTransferReqData{
			N1MessageContainer: models.NewN1MessageContainer(models.N1MESSAGECLASS_SMS,
				models.RefToBinaryData{ContentId: "sms"}),
		},
	}

	rsp, location, problemDetails, transferErr := N1N2MessageTransferProcedure(supi, "", request)

	if problemDetails == nil {
		t.Fatalf("N1N2MessageTransferProcedure() = (%+v, %q, nil, %+v), want a problem", rsp, location, transferErr)
	}
	if problemDetails.GetStatus() != http.StatusBadRequest || problemDetails.GetCause() != utils.CauseMandatoryIeMissing {
		t.Fatalf("problem = %d %s, want 400 %s", problemDetails.GetStatus(), problemDetails.GetCause(),
			utils.CauseMandatoryIeMissing)
	}
	if rsp != nil || location != "" || transferErr != nil {
		t.Fatalf("also answered rsp=%+v location=%q transferErr=%+v", rsp, location, transferErr)
	}
	if ue.N1N2Message != nil {
		t.Fatal("the empty message was stored for delivery")
	}
	if procedure := ue.GetOnGoing(models.ACCESSTYPE__3_GPP_ACCESS).Procedure; procedure == context.OnGoingProcedurePaging {
		t.Fatal("the UE was paged")
	}
}

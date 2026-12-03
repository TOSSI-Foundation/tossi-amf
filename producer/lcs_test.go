// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/TOSSI-Foundation/tossi-amf/context"
)

const testLmfID = "5c4e1f4a-0b9e-4b6e-9a43-2a0c1f6d7e11"

func lppCapableUe(supi string) *context.AmfUe {
	ue := &context.AmfUe{Supi: supi}
	ue.Capability5GMM = *nasType.NewCapability5GMM(0x10)
	ue.Capability5GMM.SetLen(1)
	ue.Capability5GMM.SetLPP(1)
	return ue
}

func lppRequest(nfID string) *models.N1N2MessageTransferReqData {
	c := models.N1MessageContainer{
		N1MessageClass:   models.N1MESSAGECLASS_LPP,
		N1MessageContent: models.RefToBinaryData{ContentId: "lpp"},
	}
	if nfID != "" {
		c.SetNfId(nfID)
	}
	return &models.N1N2MessageTransferReqData{N1MessageContainer: &c}
}

func nrppaRequest(nfID string) *models.N1N2MessageTransferReqData {
	ieType := models.NGAPIETYPE_NRPPA_PDU
	return &models.N1N2MessageTransferReqData{N2InfoContainer: &models.N2InfoContainer{
		N2InformationClass: models.N2INFORMATIONCLASS_NRPPA,
		NrppaInfo: &models.NrppaInformation{
			NfId:     nfID,
			NrppaPdu: models.N2InfoContent{NgapIeType: &ieType, NgapData: models.RefToBinaryData{ContentId: "nrppa"}},
		},
	}}
}

func TestCheckLcsTransferLpp(t *testing.T) {
	self := context.AMF_Self()
	ue := lppCapableUe("imsi-001010000000401")
	t.Cleanup(func() { self.RemoveLcsSessionsForUe(ue.Supi) })

	req := lppRequest(testLmfID)
	req.SetLcsCorrelationId("corr-401")
	lcs, problem := checkLcsTransfer(ue, ue.Supi, req)
	if problem != nil || lcs == nil || !lcs.lpp || lcs.nrppa {
		t.Fatalf("lcs %+v problem %+v", lcs, problem)
	}
	if s, ok := self.LcsSessionByCorrelationID("corr-401"); !ok || s.LmfInstanceID != testLmfID || s.Supi != ue.Supi {
		t.Fatalf("session not stored: %+v", s)
	}
}

// TS 29.518 table 6.1.6.2.17-1 (nfId) and clause 5.2.2.3.1.2 (LPP support).
func TestCheckLcsTransferLppRejections(t *testing.T) {
	ue := lppCapableUe("imsi-001010000000402")
	_, problem := checkLcsTransfer(ue, ue.Supi, lppRequest(""))
	if problem == nil || problem.GetStatus() != http.StatusBadRequest {
		t.Fatalf("missing nfId: %+v", problem)
	}

	noLpp := &context.AmfUe{Supi: "imsi-001010000000403"}
	_, problem = checkLcsTransfer(noLpp, noLpp.Supi, lppRequest(testLmfID))
	if problem == nil || problem.GetStatus() != http.StatusForbidden || problem.GetCause() != causeUeWithoutN1LppSupport {
		t.Fatalf("UE without LPP: %+v", problem)
	}
}

func TestCheckLcsTransferNrppa(t *testing.T) {
	self := context.AMF_Self()
	ue := &context.AmfUe{Supi: "imsi-001010000000404"}
	t.Cleanup(func() { self.RemoveLcsSessionsForUe(ue.Supi) })

	req := nrppaRequest(testLmfID)
	lcs, problem := checkLcsTransfer(ue, ue.Supi, req)
	if problem != nil || !lcs.nrppa {
		t.Fatalf("lcs %+v problem %+v", lcs, problem)
	}
	routingID, err := context.RoutingIDFromNfInstanceID(testLmfID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(lcs.routingID, routingID) {
		t.Fatalf("routing id %x", lcs.routingID)
	}
	// No correlation ID in the request: the AMF allocates one and keeps it
	// with the request, and the next transfer of the same LMF reuses it.
	first := req.GetLcsCorrelationId()
	if first == "" || lcs.session.CorrelationID != first {
		t.Fatalf("correlation id %q / %q", first, lcs.session.CorrelationID)
	}
	again, _ := checkLcsTransfer(ue, ue.Supi, nrppaRequest(testLmfID))
	if again.session.CorrelationID != first {
		t.Fatalf("second transfer got correlation %q, want %q", again.session.CorrelationID, first)
	}

	for name, bad := range map[string]*models.N1N2MessageTransferReqData{
		"no nrppaInfo":    {N2InfoContainer: &models.N2InfoContainer{N2InformationClass: models.N2INFORMATIONCLASS_NRPPA}},
		"nfId not a UUID": nrppaRequest("lmf-1"),
	} {
		if _, problem := checkLcsTransfer(ue, ue.Supi, bad); problem == nil || problem.GetStatus() != http.StatusBadRequest {
			t.Errorf("%s: %+v", name, problem)
		}
	}
}

func TestCheckLcsTransferIgnoresOtherClasses(t *testing.T) {
	ue := &context.AmfUe{Supi: "imsi-001010000000405"}
	req := &models.N1N2MessageTransferReqData{N1MessageContainer: &models.N1MessageContainer{
		N1MessageClass: models.N1MESSAGECLASS_SM,
	}}
	if lcs, problem := checkLcsTransfer(ue, ue.Supi, req); lcs != nil || problem != nil {
		t.Fatalf("SM transfer treated as LCS: %+v %+v", lcs, problem)
	}
}

func nonUeTransfer(t *testing.T, nfID string, nodes []models.GlobalRanNodeId, pdu []byte) *httpwrapper.Request {
	t.Helper()
	data := models.NewN2InformationTransferReqDataWithDefaults()
	data.N2Information = *nrppaRequest(nfID).N2InfoContainer
	data.GlobalRanNodeList = nodes
	body := models.NonUeN2MessageTransferRequest{JsonData: data}
	if pdu != nil {
		f, err := os.CreateTemp("", "nrppa")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(pdu); err != nil {
			t.Fatal(err)
		}
		if _, err = f.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		body.BinaryDataN2Information = &f
	}
	req := httpwrapper.NewRequest(httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), body)
	return req
}

func TestNonUeN2MessageTransferSendsToRequestedNodes(t *testing.T) {
	self := context.AMF_Self()
	gnb := models.GlobalRanNodeId{
		PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"},
		GNbId:  &models.GNbId{BitLength: 22, GNBValue: "0000C1"},
	}
	ran := &context.AmfRan{RanId: &gnb, GnbId: "001:01:0000C1"}
	self.AmfRanPool.Store("test-nonue-ran", ran)
	t.Cleanup(func() { self.AmfRanPool.Delete("test-nonue-ran") })

	var sentTo []*context.AmfRan
	var sentRouting, sentPdu []byte
	orig := sendDownlinkNonUEAssociatedNRPPaTransport
	sendDownlinkNonUEAssociatedNRPPaTransport = func(r *context.AmfRan, routingID, pdu []byte) error {
		sentTo, sentRouting, sentPdu = append(sentTo, r), routingID, pdu
		return nil
	}
	t.Cleanup(func() { sendDownlinkNonUEAssociatedNRPPaTransport = orig })

	rsp := HandleNonUeN2MessageTransferRequest(nonUeTransfer(t, testLmfID, []models.GlobalRanNodeId{gnb}, []byte{0x40, 0x01}))
	if rsp.Status != http.StatusOK {
		t.Fatalf("status %d body %+v", rsp.Status, rsp.Body)
	}
	if body := rsp.Body.(*models.N2InformationTransferRspData); body.Result != models.N2INFORMATIONTRANSFERRESULT_N2_INFO_TRANSFER_INITIATED {
		t.Fatalf("result %s", body.Result)
	}
	routingID, err := context.RoutingIDFromNfInstanceID(testLmfID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sentTo) != 1 || sentTo[0] != ran || !bytes.Equal(sentRouting, routingID) || !bytes.Equal(sentPdu, []byte{0x40, 0x01}) {
		t.Fatalf("sent to %v routing %x pdu %x", sentTo, sentRouting, sentPdu)
	}

	other := gnb
	other.GNbId = &models.GNbId{BitLength: 22, GNBValue: "0000FF"}
	if rsp := HandleNonUeN2MessageTransferRequest(nonUeTransfer(t, testLmfID, []models.GlobalRanNodeId{other}, []byte{1})); rsp.Status != http.StatusNotFound {
		t.Fatalf("unknown node: status %d", rsp.Status)
	}
	if rsp := HandleNonUeN2MessageTransferRequest(nonUeTransfer(t, testLmfID, nil, nil)); rsp.Status != http.StatusBadRequest {
		t.Fatalf("missing PDU: status %d", rsp.Status)
	}
}

func TestNonUeN2InfoSubscribeAndUnsubscribe(t *testing.T) {
	data := models.NonUeN2InfoSubscriptionCreateData{
		N2InformationClass:  models.N2INFORMATIONCLASS_NRPPA,
		N2NotifyCallbackUri: "http://lmf/non-ue",
	}
	data.SetNfId(testLmfID)

	rsp := HandleNonUeN2InfoSubscribeRequest(httpwrapper.NewRequest(httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), data))
	if rsp.Status != http.StatusCreated || rsp.Header.Get("Location") == "" {
		t.Fatalf("subscribe: %d %v", rsp.Status, rsp.Header)
	}
	id := rsp.Body.(models.NonUeN2InfoSubscriptionCreatedData).N2NotifySubscriptionId

	del := httpwrapper.NewRequest(httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), nil)
	del.Params["n2NotifySubscriptionId"] = id
	if rsp := HandleNonUeN2InfoUnSubscribeRequest(del); rsp.Status != http.StatusNoContent {
		t.Fatalf("unsubscribe: %d", rsp.Status)
	}
	if rsp := HandleNonUeN2InfoUnSubscribeRequest(del); rsp.Status != http.StatusNotFound {
		t.Fatalf("second unsubscribe: %d", rsp.Status)
	}

	data.NfId = nil
	if rsp := HandleNonUeN2InfoSubscribeRequest(httpwrapper.NewRequest(httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), data)); rsp.Status != http.StatusBadRequest {
		t.Fatalf("subscribe without nfId: %d", rsp.Status)
	}
}

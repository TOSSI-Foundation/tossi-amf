// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"bytes"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
)

const testLmfID = "5c4e1f4a-0b9e-4b6e-9a43-2a0c1f6d7e11"

func TestRoutingIDIsTheSixteenOctetUUID(t *testing.T) {
	routingID, err := RoutingIDFromNfInstanceID(testLmfID)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x5c, 0x4e, 0x1f, 0x4a, 0x0b, 0x9e, 0x4b, 0x6e, 0x9a, 0x43, 0x2a, 0x0c, 0x1f, 0x6d, 0x7e, 0x11}
	if !bytes.Equal(routingID, want) {
		t.Fatalf("routing id = %x, want %x", routingID, want)
	}
	back, err := NfInstanceIDFromRoutingID(routingID)
	if err != nil || back != testLmfID {
		t.Fatalf("decoded %q, %v", back, err)
	}
	if _, err := RoutingIDFromNfInstanceID("lmf-1"); err == nil {
		t.Fatal("non UUID nf instance id accepted")
	}
	if _, err := NfInstanceIDFromRoutingID([]byte{1, 2, 3}); err == nil {
		t.Fatal("3 octet routing id accepted")
	}
}

func TestLcsSessionLookup(t *testing.T) {
	self := AMF_Self()
	supi := "imsi-001010000000101"
	t.Cleanup(func() { self.RemoveLcsSessionsForUe(supi) })

	self.StoreLcsSession("corr-1", testLmfID, "", supi)
	s, ok := self.LcsSessionByCorrelationID("corr-1")
	if !ok || s.LmfInstanceID != testLmfID || s.Supi != supi {
		t.Fatalf("session = %+v, %v", s, ok)
	}
	if _, found := self.LcsSessionByCorrelationID("corr-unknown"); found {
		t.Fatal("unknown correlation id found")
	}

	self.StoreLcsSession("corr-2", testLmfID, "", supi)
	self.LcsSessionByCorrelationID("corr-2") // most recent use
	s, ok = self.LcsSessionForUeAndLmf(supi, testLmfID)
	if !ok || s.CorrelationID != "corr-2" {
		t.Fatalf("most recent session = %+v, %v", s, ok)
	}
	if _, ok := self.LcsSessionForUeAndLmf(supi, "00000000-0000-4000-8000-000000000000"); ok {
		t.Fatal("session found for another LMF")
	}

	self.RemoveLcsSessionsForUe(supi)
	if _, ok := self.LcsSessionByCorrelationID("corr-1"); ok {
		t.Fatal("session survived removal")
	}
}

// TS 29.518 clause 6.1.3.5.2: the ueContextId may be the LCS correlation ID.
func TestUeContextIDMayBeCorrelationID(t *testing.T) {
	self := AMF_Self()
	supi := "imsi-001010000000102"
	// Stored directly: NewAmfUe needs a served GUAMI configured.
	ue := &AmfUe{Supi: supi}
	self.UePool.Store(supi, ue)
	t.Cleanup(func() {
		self.RemoveLcsSessionsForUe(supi)
		self.UePool.Delete(supi)
	})
	self.StoreLcsSession("corr-ctx", testLmfID, "", supi)

	found, ok := self.AmfUeFindByUeContextID("corr-ctx")
	if !ok || found != ue {
		t.Fatalf("ueContextId by correlation: %v, %v", found, ok)
	}
	if _, ok := self.AmfUeFindByUeContextID("corr-none"); ok {
		t.Fatal("unknown ueContextId resolved")
	}
}

func TestNonUeN2Subscriptions(t *testing.T) {
	self := AMF_Self()
	gnb := models.GlobalRanNodeId{
		PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"},
		GNbId:  &models.GNbId{BitLength: 22, GNBValue: "00000A"},
	}
	other := models.GlobalRanNodeId{
		PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"},
		GNbId:  &models.GNbId{BitLength: 22, GNBValue: "00000B"},
	}

	data := models.NonUeN2InfoSubscriptionCreateData{
		N2InformationClass:  models.N2INFORMATIONCLASS_NRPPA,
		N2NotifyCallbackUri: "http://lmf/notify",
		GlobalRanNodeList:   []models.GlobalRanNodeId{gnb},
	}
	data.SetNfId(testLmfID)
	id := self.AddNonUeN2Subscription(data)
	t.Cleanup(func() { self.RemoveNonUeN2Subscription(id) })

	lower := gnb
	lower.GNbId = &models.GNbId{BitLength: 22, GNBValue: "00000a"}
	if got, _, ok := self.FindNonUeN2Subscription(models.N2INFORMATIONCLASS_NRPPA, testLmfID, &lower); !ok || got != id {
		t.Fatalf("subscription for the listed gNB not found (%q, %v)", got, ok)
	}
	if _, _, ok := self.FindNonUeN2Subscription(models.N2INFORMATIONCLASS_NRPPA, testLmfID, &other); ok {
		t.Fatal("subscription matched a gNB outside its list")
	}
	if _, _, ok := self.FindNonUeN2Subscription(models.N2INFORMATIONCLASS_PWS, testLmfID, &gnb); ok {
		t.Fatal("subscription matched another N2 class")
	}
	if !self.RemoveNonUeN2Subscription(id) || self.RemoveNonUeN2Subscription(id) {
		t.Fatal("remove must succeed once")
	}
}

func TestNgRanNodesDeduplicatesAndFilters(t *testing.T) {
	self := AMF_Self()
	a := &AmfRan{RanId: &models.GlobalRanNodeId{
		PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"},
		GNbId:  &models.GNbId{BitLength: 22, GNBValue: "0000A1"},
	}}
	b := &AmfRan{RanId: &models.GlobalRanNodeId{
		PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"},
		GNbId:  &models.GNbId{BitLength: 22, GNBValue: "0000B2"},
	}}
	n3iwf := "0001"
	c := &AmfRan{RanId: &models.GlobalRanNodeId{PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"}, N3IwfId: &n3iwf}}
	self.AmfRanPool.Store("test-a-conn", a)
	self.AmfRanPool.Store("test-a-id", a)
	self.AmfRanPool.Store("test-b", b)
	self.AmfRanPool.Store("test-c", c)
	t.Cleanup(func() {
		for _, k := range []string{"test-a-conn", "test-a-id", "test-b", "test-c"} {
			self.AmfRanPool.Delete(k)
		}
	})

	if got := self.NgRanNodes(nil); len(got) != 2 {
		t.Fatalf("all NG-RAN nodes = %d, want 2 (one per gNB, no N3IWF)", len(got))
	}
	got := self.NgRanNodes([]models.GlobalRanNodeId{*b.RanId})
	if len(got) != 1 || got[0] != b {
		t.Fatalf("filtered nodes = %v", got)
	}
}

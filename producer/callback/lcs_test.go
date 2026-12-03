// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package callback

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	amf_context "github.com/TOSSI-Foundation/tossi-amf/context"
)

const testLmfID = "5c4e1f4a-0b9e-4b6e-9a43-2a0c1f6d7e11"

type received struct {
	path     string
	json     map[string]any
	binaries map[string][]byte // Content-ID -> body
	types    map[string]string // Content-ID -> Content-Type
}

// lmfServer records every multipart notification it receives.
func lmfServer(t *testing.T) (*httptest.Server, chan received) {
	t.Helper()
	got := make(chan received, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "multipart/related" {
			t.Errorf("content type %q", r.Header.Get("Content-Type"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		rec := received{path: r.URL.Path, binaries: map[string][]byte{}, types: map[string]string{}}
		reader := multipart.NewReader(r.Body, params["boundary"])
		for {
			part, err := reader.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Errorf("multipart: %v", err)
				return
			}
			body, err := io.ReadAll(part)
			if err != nil {
				t.Errorf("read part: %v", err)
				return
			}
			if part.Header.Get("Content-Type") == "application/json" {
				if err := json.Unmarshal(body, &rec.json); err != nil {
					t.Errorf("JSON part: %v", err)
				}
				continue
			}
			id := strings.Trim(part.Header.Get("Content-ID"), "<>")
			rec.binaries[id] = body
			rec.types[id] = part.Header.Get("Content-Type")
		}
		got <- rec
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

func stubNotifyURIs(t *testing.T, uri string) {
	origN1, origN2 := lmfN1NotifyURI, lmfN2NotifyURI
	lmfN1NotifyURI = func(_ context.Context, id, _ string, class models.N1MessageClass) (string, error) {
		if id != testLmfID || class != models.N1MESSAGECLASS_LPP {
			t.Errorf("N1 URI asked for %s %s", id, class)
		}
		return uri + "/n1", nil
	}
	lmfN2NotifyURI = func(_ context.Context, id, _ string, class models.N2InformationClass) (string, error) {
		if id != testLmfID || class != models.N2INFORMATIONCLASS_NRPPA {
			t.Errorf("N2 URI asked for %s %s", id, class)
		}
		return uri + "/n2", nil
	}
	t.Cleanup(func() { lmfN1NotifyURI, lmfN2NotifyURI = origN1, origN2 })
}

func wait(t *testing.T, got chan received) received {
	t.Helper()
	select {
	case r := <-got:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("no notification received")
	}
	return received{}
}

func field(m map[string]any, path ...string) any {
	var v any = m
	for _, p := range path {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[p]
	}
	return v
}

var testGnb = models.GlobalRanNodeId{
	PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"},
	GNbId:  &models.GNbId{BitLength: 22, GNBValue: "000001"},
}

// TS 29.518 clause 5.2.2.3.5.3: N1 Uplink Positioning Message plus LCS
// correlation ID, to the LMF default N1 notification URI.
func TestLppN1MessageNotifyWireFormat(t *testing.T) {
	srv, got := lmfServer(t)
	stubNotifyURIs(t, srv.URL)
	ue := &amf_context.AmfUe{Supi: "imsi-001010000000301"}
	session := &amf_context.LcsSession{CorrelationID: "corr-n1", LmfInstanceID: testLmfID, Supi: ue.Supi}

	SendLppN1MessageNotify(ue, session, []byte{0x92, 0x01})
	r := wait(t, got)

	if r.path != "/n1" {
		t.Fatalf("posted to %s", r.path)
	}
	if field(r.json, "lcsCorrelationId") != "corr-n1" || field(r.json, "n1MessageContainer", "n1MessageClass") != "LPP" {
		t.Fatalf("json = %v", r.json)
	}
	ref, _ := field(r.json, "n1MessageContainer", "n1MessageContent", "contentId").(string)
	if !bytes.Equal(r.binaries[ref], []byte{0x92, 0x01}) || r.types[ref] != "application/vnd.3gpp.5gnas" {
		t.Fatalf("contentId %q does not reference the LPP part (%v)", ref, r.binaries)
	}
}

// TS 29.518 clause 5.2.2.3.6.3: N2 information of type NRPPa plus LCS
// correlation ID.
func TestNrppaN2InfoNotifyWireFormat(t *testing.T) {
	srv, got := lmfServer(t)
	stubNotifyURIs(t, srv.URL)
	ue := &amf_context.AmfUe{Supi: "imsi-001010000000302"}
	session := &amf_context.LcsSession{CorrelationID: "corr-n2", LmfInstanceID: testLmfID, Supi: ue.Supi}

	SendNrppaN2InfoNotify(ue, session, &testGnb, []byte{0x00, 0x04})
	r := wait(t, got)

	if r.path != "/n2" || field(r.json, "lcsCorrelationId") != "corr-n2" {
		t.Fatalf("path %s json %v", r.path, r.json)
	}
	if field(r.json, "n2InfoContainer", "n2InformationClass") != "NRPPa" ||
		field(r.json, "n2InfoContainer", "nrppaInfo", "nfId") != testLmfID ||
		field(r.json, "n2InfoContainer", "nrppaInfo", "nrppaPdu", "ngapIeType") != "NRPPA_PDU" {
		t.Fatalf("n2InfoContainer = %v", field(r.json, "n2InfoContainer"))
	}
	if field(r.json, "ranNodeId", "gNbId", "gNBValue") != "000001" {
		t.Fatalf("ranNodeId = %v", field(r.json, "ranNodeId"))
	}
	ref, _ := field(r.json, "n2InfoContainer", "nrppaInfo", "nrppaPdu", "ngapData", "contentId").(string)
	if !bytes.Equal(r.binaries[ref], []byte{0x00, 0x04}) || r.types[ref] != "application/vnd.3gpp.ngap" {
		t.Fatalf("contentId %q does not reference the NRPPa part", ref)
	}
}

// TS 29.518 clause 5.2.2.4.4.2, with an explicit NonUeN2InfoSubscribe.
func TestNonUeNrppaNotifyUsesExplicitSubscription(t *testing.T) {
	srv, got := lmfServer(t)
	stubNotifyURIs(t, "http://must-not-be-used")
	data := models.NonUeN2InfoSubscriptionCreateData{
		N2InformationClass:  models.N2INFORMATIONCLASS_NRPPA,
		N2NotifyCallbackUri: srv.URL + "/sub",
	}
	data.SetNfId(testLmfID)
	id := amf_context.AMF_Self().AddNonUeN2Subscription(data)
	t.Cleanup(func() { amf_context.AMF_Self().RemoveNonUeN2Subscription(id) })

	SendNrppaNonUeN2InfoNotify(testLmfID, &testGnb, []byte{0x40, 0x07})
	r := wait(t, got)

	if r.path != "/sub" || field(r.json, "n2NotifySubscriptionId") != id {
		t.Fatalf("path %s json %v", r.path, r.json)
	}
	ref, _ := field(r.json, "n2InfoContainer", "nrppaInfo", "nrppaPdu", "ngapData", "contentId").(string)
	if !bytes.Equal(r.binaries[ref], []byte{0x40, 0x07}) {
		t.Fatalf("contentId %q does not reference the NRPPa part", ref)
	}
}

func TestSerialQueueKeepsOrderPerKey(t *testing.T) {
	q := newSerialQueue(64, 50*time.Millisecond)
	var (
		mu    sync.Mutex
		order []int
		wg    sync.WaitGroup
	)
	for i := range 50 {
		wg.Add(1)
		if !q.run("k", func() {
			defer wg.Done()
			mu.Lock()
			order = append(order, i)
			mu.Unlock()
		}) {
			t.Fatal("queue refused a job")
		}
	}
	wg.Wait()
	for i, v := range order {
		if v != i {
			t.Fatalf("job %d ran at position %d", v, i)
		}
	}
	// The worker leaves once idle and a new one starts for later jobs.
	time.Sleep(120 * time.Millisecond)
	done := make(chan struct{})
	q.run("k", func() { close(done) })
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("job after idle exit did not run")
	}
}

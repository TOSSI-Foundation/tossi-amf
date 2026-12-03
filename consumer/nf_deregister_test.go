// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	amf_context "github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/factory"
)

// fakeNRF serves GET and DELETE for one NF instance. owner is the
// NfInstanceName it reports; an empty owner means the instance is unknown.
func fakeNRF(t *testing.T, nfID, owner string) (deletes *int) {
	t.Helper()
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/nf-instances/"+nfID) {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if owner == "" {
				http.NotFound(w, r)
				return
			}
			p := models.NFProfile{NfInstanceId: nfID, NfType: models.NFTYPE_AMF, NfStatus: models.NFSTATUS_REGISTERED}
			p.SetNfInstanceName(owner)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(p)
		case http.MethodDelete:
			n++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)

	self := amf_context.AMF_Self()
	oldURI, oldID, oldName := self.NrfUri, self.NfId, localInstanceName
	t.Cleanup(func() { self.NrfUri, self.NfId, localInstanceName = oldURI, oldID, oldName })
	self.NrfUri, self.NfId = srv.URL, nfID
	localInstanceName = func() string { return "amf-pod-old" }
	return &n
}

// TB-002: during a rolling update the old AMF pod must not delete the
// registration the new pod just made under the same stable NF id.
func TestSendDeregisterNFInstance(t *testing.T) {
	const nfID = "8f028760-dd91-5b19-8181-b45e2f446da6"

	t.Run("registration owned by the new pod is kept", func(t *testing.T) {
		deletes := fakeNRF(t, nfID, "amf-pod-new")
		if err := SendDeregisterNFInstance(context.Background()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if *deletes != 0 {
			t.Errorf("sent %d DELETE requests, want 0", *deletes)
		}
	})

	t.Run("own registration is deleted", func(t *testing.T) {
		deletes := fakeNRF(t, nfID, "amf-pod-old")
		if err := SendDeregisterNFInstance(context.Background()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if *deletes != 1 {
			t.Errorf("sent %d DELETE requests, want 1", *deletes)
		}
	})

	t.Run("unknown owner still deregisters", func(t *testing.T) {
		deletes := fakeNRF(t, nfID, "")
		if err := SendDeregisterNFInstance(context.Background()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if *deletes != 1 {
			t.Errorf("sent %d DELETE requests, want 1", *deletes)
		}
	})
}

func TestGetNfProfileSetsInstanceName(t *testing.T) {
	originalConfig := factory.AmfConfig
	factory.AmfConfig = factory.Config{Configuration: &factory.Configuration{AmfId: testAmfID}}
	oldName := localInstanceName
	t.Cleanup(func() { factory.AmfConfig, localInstanceName = originalConfig, oldName })
	localInstanceName = func() string { return "amf-7ff5bdfcdc-xkzhf" }

	amfCtx := &amf_context.AMFContext{
		NfId:         testNfInstanceID,
		RegisterIPv4: nfName,
		UriScheme:    models.URISCHEME_HTTP,
		SBIPort:      29518,
		NfService:    make(map[models.ServiceName]models.NFService),
	}
	amfCtx.InitNFService([]string{string(models.SERVICENAME_NAMF_COMM)}, "1.0.0")

	profile, err := getNfProfile(amfCtx, makeAccessAndMobilityConfig())
	if err != nil {
		t.Fatalf("getNfProfile() error = %v", err)
	}
	if got := profile.GetNfInstanceName(); got != "amf-7ff5bdfcdc-xkzhf" {
		t.Errorf("nfInstanceName = %q, want the pod name", got)
	}
}

// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/google/uuid"
	amfContext "github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/factory"
)

const (
	smsTestAmfNfID = "8f028760-dd91-5b19-8181-b45e2f446da6"
	smsTestGpsi    = "msisdn-919876543210"
	smsTestPei     = "imeisv-3534900698733201"
	smsContextPath = "/nsmsf-sms/v2/ue-contexts/" + testSupi
)

// smsTestUe is a registered UE the SMSF calls can describe, with the AMF identified as the SMSF expects: amfId is
// the NF instance UUID, the 6-hex AMF identifier is in the GUAMI.
func smsTestUe(t *testing.T) *amfContext.AmfUe {
	t.Helper()

	self := amfContext.AMF_Self()
	originalNfID := self.NfId
	originalGuamis := append([]models.Guami(nil), self.ServedGuamiList...)
	t.Cleanup(func() {
		self.NfId = originalNfID
		self.ServedGuamiList = originalGuamis
	})
	self.NfId = smsTestAmfNfID
	self.ServedGuamiList = []models.Guami{{PlmnId: models.PlmnIdNid{Mcc: "001", Mnc: "01"}, AmfId: testAmfID}}

	ue := &amfContext.AmfUe{
		ServingAMF: self,
		Supi:       testSupi,
		Gpsi:       smsTestGpsi,
		Pei:        smsTestPei,
		TimeZone:   utcTimeZone,
	}
	ue.Location.SetNrLocation(models.NrLocation{
		Tai:  models.Tai{PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"}, Tac: "000001"},
		Ncgi: models.Ncgi{PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"}, NrCellId: "000000010"},
	})
	return ue
}

func TestActivateSms(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		wantErr bool
	}{
		{"created", http.StatusCreated, false},
		{"updated", http.StatusNoContent, false},
		{"forbidden", http.StatusForbidden, true},
		{"server error", http.StatusInternalServerError, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var method, path, contentType string
			var body ueSmsContextData
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				method, path, contentType = r.Method, r.URL.Path, r.Header.Get("Content-Type")
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode the activate body: %v", err)
				}
				if tc.status >= http.StatusBadRequest {
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(`{"status":403,"cause":"SERVICE_NOT_ALLOWED"}`))
					return
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			ue := smsTestUe(t)
			err := ActivateSms(context.Background(), srv.URL, ue, models.ACCESSTYPE__3_GPP_ACCESS)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ActivateSms() error = %v, want error %v", err, tc.wantErr)
			}

			if method != http.MethodPut || path != smsContextPath || contentType != "application/json" {
				t.Fatalf("request = %s %s (%s), want PUT %s (application/json)", method, path, contentType, smsContextPath)
			}
			if body.Supi != testSupi || body.AmfId != smsTestAmfNfID || body.AccessType != models.ACCESSTYPE__3_GPP_ACCESS {
				t.Fatalf("body supi=%q amfId=%q accessType=%q", body.Supi, body.AmfId, body.AccessType)
			}
			if len(body.Guamis) != 1 || body.Guamis[0].AmfId != testAmfID || body.Guamis[0].PlmnId.Mcc != "001" {
				t.Fatalf("body guamis = %+v, want the served GUAMI with amfId %s", body.Guamis, testAmfID)
			}
			if body.Gpsi != smsTestGpsi || body.Pei != smsTestPei || body.UeTimeZone != utcTimeZone {
				t.Fatalf("body gpsi=%q pei=%q ueTimeZone=%q", body.Gpsi, body.Pei, body.UeTimeZone)
			}
			if body.UeLocation == nil || body.UeLocation.NrLocation == nil {
				t.Fatal("body has no NR location")
			}
		})
	}
}

// Activate sits on the registration path: an SMSF that does not answer must fail it, not hold it.
func TestActivateSmsTimesOut(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := ActivateSms(ctx, srv.URL, smsTestUe(t), models.ACCESSTYPE__3_GPP_ACCESS)
	if err == nil {
		t.Fatal("ActivateSms() succeeded against an SMSF that never answered")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ActivateSms() error = %v, want a deadline", err)
	}
	if elapsed := time.Since(start); elapsed > SmsfActivateTimeout {
		t.Fatalf("ActivateSms() took %v", elapsed)
	}
}

// The client error names the URL, and the URL names the SUPI: what the caller logs must not.
func TestSmsfErrorsDoNotCarryTheSupi(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close() // nothing listens any more

	err := ActivateSms(context.Background(), srv.URL, smsTestUe(t), models.ACCESSTYPE__3_GPP_ACCESS)
	if err == nil {
		t.Fatal("ActivateSms() succeeded with no SMSF")
	}
	if bytes.Contains([]byte(err.Error()), []byte(testSupi)) {
		t.Fatalf("error %q carries the SUPI", err)
	}
}

func TestDeactivateSms(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		wantErr bool
	}{
		{"deleted", http.StatusNoContent, false},
		{"already gone", http.StatusNotFound, false},
		{"server error", http.StatusInternalServerError, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var method, path string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				method, path = r.Method, r.URL.Path
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			err := DeactivateSms(context.Background(), srv.URL+"/", testSupi)
			if (err != nil) != tc.wantErr {
				t.Fatalf("DeactivateSms() error = %v, want error %v", err, tc.wantErr)
			}
			if method != http.MethodDelete || path != smsContextPath {
				t.Fatalf("request = %s %s, want DELETE %s", method, path, smsContextPath)
			}
		})
	}
}

type uplinkSmsPart struct {
	contentType, contentID string
	data                   []byte
}

func TestSendUplinkSms(t *testing.T) {
	// A CP-DATA carrying an RP-DATA (ms->n); the AMF passes it on without reading it.
	cpData := []byte{0x09, 0x01, 0x07, 0x00, 0x01, 0x00, 0x02, 0x91, 0x10, 0x00}

	var path, mediaType, rootType string
	var raw []byte
	var parts []uplinkSmsPart
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		var params map[string]string
		var err error
		mediaType, params, err = mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			t.Errorf("parse content type: %v", err)
		}
		rootType = params["type"]
		raw, _ = io.ReadAll(r.Body)
		reader := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
		for {
			part, partErr := reader.NextPart()
			if partErr == io.EOF {
				break
			}
			if partErr != nil {
				t.Errorf("read part: %v", partErr)
				break
			}
			data, _ := io.ReadAll(part)
			parts = append(parts, uplinkSmsPart{part.Header.Get("Content-Type"), part.Header.Get("Content-ID"), data})
		}

		var record smsRecordData
		if len(parts) > 0 {
			_ = json.Unmarshal(parts[0].data, &record)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(smsRecordDeliveryData{
			SmsRecordId: record.SmsRecordId, DeliveryStatus: "SMS_DELIVERY_SMSF_ACCEPTED",
		})
	}))
	defer srv.Close()

	ue := smsTestUe(t)
	if err := SendUplinkSms(context.Background(), srv.URL, ue, models.ACCESSTYPE__3_GPP_ACCESS, cpData); err != nil {
		t.Fatalf("SendUplinkSms() error = %v", err)
	}

	if path != smsContextPath+"/sendsms" {
		t.Fatalf("path = %s, want %s/sendsms", path, smsContextPath)
	}
	if mediaType != "multipart/related" || rootType != "application/json" {
		t.Fatalf("content type = %s type=%q, want multipart/related type=application/json", mediaType, rootType)
	}
	if len(parts) != 2 {
		t.Fatalf("got %d parts, want the JSON then the CP message", len(parts))
	}
	if parts[0].contentType != "application/json" || parts[0].contentID != smsJSONPartID {
		t.Fatalf("first part = %s %q, want application/json %q", parts[0].contentType, parts[0].contentID, smsJSONPartID)
	}
	if parts[1].contentType != "application/vnd.3gpp.sms" || parts[1].contentID != smsBinaryPartID {
		t.Fatalf("second part = %s %q, want application/vnd.3gpp.sms %q", parts[1].contentType, parts[1].contentID,
			smsBinaryPartID)
	}
	if !bytes.Contains(raw, []byte("Content-ID: "+smsJSONPartID+"\r\n")) {
		t.Fatal("the Content-ID header is not spelled as the specs spell it")
	}
	if !bytes.Equal(parts[1].data, cpData) {
		t.Fatalf("CP message = % x, want % x", parts[1].data, cpData)
	}

	var record smsRecordData
	if err := json.Unmarshal(parts[0].data, &record); err != nil {
		t.Fatalf("decode SmsRecordData: %v", err)
	}
	if record.SmsPayload.ContentId != parts[1].contentID {
		t.Fatalf("smsPayload.contentId = %q, want the binary part's Content-ID %q", record.SmsPayload.ContentId,
			parts[1].contentID)
	}
	if _, err := uuid.Parse(record.SmsRecordId); err != nil {
		t.Fatalf("smsRecordId %q is not a UUID: %v", record.SmsRecordId, err)
	}
	if record.AccessType != models.ACCESSTYPE__3_GPP_ACCESS || record.Gpsi != smsTestGpsi || record.Pei != smsTestPei {
		t.Fatalf("record accessType=%q gpsi=%q pei=%q", record.AccessType, record.Gpsi, record.Pei)
	}

	// Each message is a new record.
	first := record.SmsRecordId
	parts = nil
	if err := SendUplinkSms(context.Background(), srv.URL, ue, models.ACCESSTYPE__3_GPP_ACCESS, cpData); err != nil {
		t.Fatalf("second SendUplinkSms() error = %v", err)
	}
	if err := json.Unmarshal(parts[0].data, &record); err != nil || record.SmsRecordId == first {
		t.Fatalf("second smsRecordId = %q (err %v), want a new one", record.SmsRecordId, err)
	}
}

func TestSendUplinkSmsWithoutAContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"status":404,"cause":"CONTEXT_NOT_FOUND"}`))
	}))
	defer srv.Close()

	err := SendUplinkSms(context.Background(), srv.URL, smsTestUe(t), models.ACCESSTYPE__3_GPP_ACCESS, []byte{0x09, 0x04})
	if !errors.Is(err, ErrSmsContextNotFound) {
		t.Fatalf("SendUplinkSms() error = %v, want ErrSmsContextNotFound", err)
	}
}

const smsfSearchResult = `{"validityPeriod":300,"nfInstances":[{"nfInstanceId":"smsf-1","nfType":"SMSF",
"nfStatus":"REGISTERED","nfServices":[{"serviceInstanceId":"nsmsf-sms","serviceName":"nsmsf-sms",
"versions":[{"apiVersionInUri":"v2","apiFullVersion":"2.0.0"}],"scheme":"http","nfServiceStatus":"REGISTERED",
"apiPrefix":"http://smsf.test:29540"}]}]}`

// fakeSmsfNRF answers SMSF discovery with result and counts the searches; anything else (the status subscription
// the AMF makes for a discovered NF) is refused, which the AMF only logs.
func fakeSmsfNRF(t *testing.T, result string) (uri string, searches *atomic.Int32) {
	t.Helper()

	searches = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/nnrf-disc/v1/nf-instances" {
			http.NotFound(w, r)
			return
		}
		searches.Add(1)
		q := r.URL.Query()
		if q.Get("target-nf-type") != "SMSF" || q.Get("requester-nf-type") != "AMF" ||
			q.Get("service-names") != "nsmsf-sms" || q.Get("supi") != "" {
			t.Errorf("SMSF search query = %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(result))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, searches
}

// resetSmsfSelection starts each case with no remembered miss, a clock the case can move, and the given smsfUri.
func resetSmsfSelection(t *testing.T, configured string) *time.Time {
	t.Helper()

	clock := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	originalNow, originalConfig := now, factory.AmfConfig.Configuration
	now = func() time.Time { return clock }
	smsfMissUntil = time.Time{}
	factory.AmfConfig.Configuration = &factory.Configuration{SmsfUri: configured}
	t.Cleanup(func() {
		now, factory.AmfConfig.Configuration = originalNow, originalConfig
		smsfMissUntil = time.Time{}
	})
	return &clock
}

func TestSelectSmsf(t *testing.T) {
	t.Run("the NRF has one", func(t *testing.T) {
		resetSmsfSelection(t, "http://configured.test:29540")
		nrf, searches := fakeSmsfNRF(t, smsfSearchResult)

		id, uri, err := SelectSmsf(context.Background(), nrf)
		if err != nil || id != "smsf-1" || uri != "http://smsf.test:29540" {
			t.Fatalf("SelectSmsf() = %q, %q, %v; want the NRF's SMSF", id, uri, err)
		}
		if searches.Load() != 1 {
			t.Fatalf("%d NRF searches, want 1", searches.Load())
		}
	})

	t.Run("the NRF has none: the configured one", func(t *testing.T) {
		clock := resetSmsfSelection(t, "http://configured.test:29540")
		nrf, searches := fakeSmsfNRF(t, `{"validityPeriod":300,"nfInstances":[]}`)

		for range 2 {
			id, uri, err := SelectSmsf(context.Background(), nrf)
			if err != nil || id != "" || uri != "http://configured.test:29540" {
				t.Fatalf("SelectSmsf() = %q, %q, %v; want the configured SMSF", id, uri, err)
			}
		}
		if searches.Load() != 1 {
			t.Fatalf("%d NRF searches, want 1: the miss is remembered", searches.Load())
		}

		*clock = clock.Add(smsfMissTTL + time.Second)
		if _, _, err := SelectSmsf(context.Background(), nrf); err != nil {
			t.Fatalf("SelectSmsf() after the miss expired: %v", err)
		}
		if searches.Load() != 2 {
			t.Fatalf("%d NRF searches, want 2: the miss has expired", searches.Load())
		}
	})

	t.Run("neither", func(t *testing.T) {
		resetSmsfSelection(t, "")
		nrf, searches := fakeSmsfNRF(t, `{"validityPeriod":300,"nfInstances":[]}`)

		for range 2 {
			if _, _, err := SelectSmsf(context.Background(), nrf); !errors.Is(err, ErrNoSmsf) {
				t.Fatalf("SelectSmsf() error = %v, want ErrNoSmsf", err)
			}
		}
		if searches.Load() != 1 {
			t.Fatalf("%d NRF searches, want 1: the miss is remembered", searches.Load())
		}
	})

	t.Run("the NRF fails: the configured one", func(t *testing.T) {
		resetSmsfSelection(t, "http://configured.test:29540")
		nrf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer nrf.Close()

		_, uri, err := SelectSmsf(context.Background(), nrf.URL)
		if err != nil || uri != "http://configured.test:29540" {
			t.Fatalf("SelectSmsf() = %q, %v; want the configured SMSF", uri, err)
		}
	})
}

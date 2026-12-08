// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package message

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// withSupportedSlices makes slices the AMF's PLMN support list for the test.
func withSupportedSlices(t *testing.T, slices ...models.Snssai) {
	t.Helper()
	self := context.AMF_Self()
	saved := self.PlmnSupportList
	self.PlmnSupportList = []models.PlmnSnssai{{SNssaiList: slices}}
	t.Cleanup(func() { self.PlmnSupportList = saved })
}

// registrationRequest is a Registration Request of the given type whose Requested NSSAI holds
// the S-NSSAI contents given (TS 24.501 9.11.2.8, without the length octet).
func registrationRequest(registrationType uint8, snssais ...[]byte) *nasMessage.RegistrationRequest {
	req := nasMessage.NewRegistrationRequest(0)
	req.SetRegistrationType5GS(registrationType)
	if len(snssais) > 0 {
		var value []byte
		for _, s := range snssais {
			value = append(value, byte(len(s)))
			value = append(value, s...)
		}
		req.RequestedNSSAI = nasType.NewRequestedNSSAI(nasMessage.RegistrationRequestRequestedNSSAIType)
		req.RequestedNSSAI.SetLen(uint8(len(value)))
		req.RequestedNSSAI.SetSNSSAIValue(value)
	}
	return req
}

// TestRequestedSnssaiLabels: an S-NSSAI the AMF supports is labelled with its value, any other
// with "other", so a UE cannot add label values.
func TestRequestedSnssaiLabels(t *testing.T) {
	sd := "010203"
	withSupportedSlices(t, models.Snssai{Sst: 1, Sd: &sd}, models.Snssai{Sst: 2})

	req := registrationRequest(nasMessage.RegistrationType5GSInitialRegistration,
		[]byte{1, 0x01, 0x02, 0x03}, []byte{9}, []byte{2}, []byte{1, 0xde, 0xad, 0x01})
	got := RequestedSnssaiLabels(req)
	want := []string{"1-010203", "other", "2", "other"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("labels = %v, want %v", got, want)
	}
	if got := RequestedSnssaiLabels(registrationRequest(nasMessage.RegistrationType5GSInitialRegistration)); got != nil {
		t.Errorf("no Requested NSSAI: labels = %v, want none", got)
	}
	if got := RequestedSnssaiLabels(nil); got != nil {
		t.Errorf("no request: labels = %v, want none", got)
	}
}

// outcomeCount reads one amf_registration_outcomes_total series from the default registry.
func outcomeCount(t *testing.T, labels string) float64 {
	t.Helper()
	recorder := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	prefix := "amf_registration_outcomes_total{" + labels + "} "
	for _, line := range strings.Split(recorder.Body.String(), "\n") {
		if strings.HasPrefix(line, prefix) {
			v, err := strconv.ParseFloat(strings.TrimPrefix(line, prefix), 64)
			if err != nil {
				t.Fatal(err)
			}
			return v
		}
	}
	return 0
}

// TestBuildRegistrationRejectCounts: building a Registration Reject counts one reject with its
// 5GMM cause and the requested S-NSSAI.
func TestBuildRegistrationRejectCounts(t *testing.T) {
	withSupportedSlices(t, models.Snssai{Sst: 1})
	ue := new(context.AmfUe)
	ue.SetRegistrationType5GS(nasMessage.RegistrationType5GSMobilityRegistrationUpdating)
	ue.RegistrationRequest = registrationRequest(nasMessage.RegistrationType5GSMobilityRegistrationUpdating, []byte{1})

	series := `cause="Tracking area not allowed (12)",registration_type="mobility_updating",result="reject",snssai="1"`
	before := outcomeCount(t, series)
	if _, err := BuildRegistrationReject(ue, nasMessage.Cause5GMMTrackingAreaNotAllowed, ""); err != nil {
		t.Fatal(err)
	}
	if got := outcomeCount(t, series) - before; got != 1 {
		t.Errorf("rejects counted = %v, want 1", got)
	}
}

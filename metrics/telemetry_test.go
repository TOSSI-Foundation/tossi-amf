// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func TestRegistrationTypeLabel(t *testing.T) {
	for value, want := range map[uint8]string{
		nasMessage.RegistrationType5GSInitialRegistration:          "initial",
		nasMessage.RegistrationType5GSMobilityRegistrationUpdating: "mobility_updating",
		nasMessage.RegistrationType5GSPeriodicRegistrationUpdating: "periodic_updating",
		nasMessage.RegistrationType5GSEmergencyRegistration:        "emergency",
		nasMessage.RegistrationType5GSReserved:                     "initial", // unused values: initial (TS 24.501 9.11.3.7)
		0:                                                          "initial",
	} {
		if got := RegistrationTypeLabel(value); got != want {
			t.Errorf("RegistrationTypeLabel(%d) = %q, want %q", value, got, want)
		}
	}
}

func TestCause5GMMLabel(t *testing.T) {
	if got := Cause5GMMLabel(nasMessage.Cause5GMMTrackingAreaNotAllowed); got != "Tracking area not allowed (12)" {
		t.Errorf("cause 12 = %q", got)
	}
	if got := Cause5GMMLabel(nasMessage.Cause5GMM5GSServicesNotAllowed); got != "5GS services not allowed (7)" {
		t.Errorf("cause 7 = %q", got)
	}
	if got := Cause5GMMLabel(200); got != "Unknown (200)" {
		t.Errorf("cause 200 = %q", got)
	}
}

func TestSnssaiLabel(t *testing.T) {
	for _, c := range []struct {
		sst  int32
		sd   string
		want string
	}{
		{1, "", "1"},
		{1, "010203", "1-010203"},
		{1, "0A0B0C", "1-0a0b0c"},
		{255, "ffffff", "255-ffffff"},
		{256, "", "other"},
		{-1, "", "other"},
		{1, "01020", "other"},
		{1, "imsi-1", "other"},
	} {
		if got := SnssaiLabel(c.sst, c.sd); got != c.want {
			t.Errorf("SnssaiLabel(%d, %q) = %q, want %q", c.sst, c.sd, got, c.want)
		}
	}
}

// scrape returns the text exposition of the collectors, as /metrics would serve it.
func scrape(t *testing.T, collectors ...prometheus.Collector) string {
	t.Helper()
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(collectors...)
	recorder := httptest.NewRecorder()
	promhttp.HandlerFor(registry, promhttp.HandlerOpts{}).ServeHTTP(recorder,
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	return recorder.Body.String()
}

// series counts the samples of a metric in an exposition.
func series(exposition, name string) int {
	n := 0
	for _, line := range strings.Split(exposition, "\n") {
		if strings.HasPrefix(line, name+"{") || strings.HasPrefix(line, name+" ") {
			n++
		}
	}
	return n
}

// TestRegistrationCounters: one registration adds one to each distinct S-NSSAI, and "unknown"
// when it names none.
func TestRegistrationCounters(t *testing.T) {
	amfStats.registrations.Reset()
	amfStats.registrationEnds.Reset()

	IncrementRegistrationAttempts(nasMessage.RegistrationType5GSInitialRegistration, []string{"1-010203", "2", "1-010203"})
	IncrementRegistrationAttempts(nasMessage.RegistrationType5GSPeriodicRegistrationUpdating, nil)
	IncrementRegistrationAccept(nasMessage.RegistrationType5GSInitialRegistration, []string{"1-010203", "2"})
	IncrementRegistrationReject(nasMessage.RegistrationType5GSMobilityRegistrationUpdating,
		nasMessage.Cause5GMMTrackingAreaNotAllowed, []string{"other"})

	got := scrape(t, amfStats.registrations, amfStats.registrationEnds)
	for _, line := range []string{
		`amf_registration_attempts_total{registration_type="initial",snssai="1-010203"} 1`,
		`amf_registration_attempts_total{registration_type="initial",snssai="2"} 1`,
		`amf_registration_attempts_total{registration_type="periodic_updating",snssai="unknown"} 1`,
		`amf_registration_outcomes_total{cause="none",registration_type="initial",result="accept",snssai="1-010203"} 1`,
		`amf_registration_outcomes_total{cause="none",registration_type="initial",result="accept",snssai="2"} 1`,
		`amf_registration_outcomes_total{cause="Tracking area not allowed (12)",registration_type="mobility_updating",result="reject",snssai="other"} 1`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %s in\n%s", line, got)
		}
	}
	if n := series(got, "amf_registration_attempts_total"); n != 3 {
		t.Errorf("%d attempt series, want 3", n)
	}
	if n := series(got, "amf_registration_outcomes_total"); n != 3 {
		t.Errorf("%d outcome series, want 3", n)
	}
}

// TestRegisteredUesCollector: the gauge is read from the source at each scrape, and absent
// without one.
func TestRegisteredUesCollector(t *testing.T) {
	t.Cleanup(func() { SetRegisteredUesSource(nil) })
	if n := series(scrape(t, amfStats.registeredUes), "amf_registered_ues"); n != 0 {
		t.Errorf("%d series without a source, want 0", n)
	}

	counts := map[string]int{"1-010203": 2, "2": 0}
	SetRegisteredUesSource(func() map[string]int { return counts })
	got := scrape(t, amfStats.registeredUes)
	for _, line := range []string{
		"# TYPE amf_registered_ues gauge",
		`amf_registered_ues{snssai="1-010203"} 2`,
		`amf_registered_ues{snssai="2"} 0`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %s in\n%s", line, got)
		}
	}

	counts["1-010203"] = 1
	if got := scrape(t, amfStats.registeredUes); !strings.Contains(got, `amf_registered_ues{snssai="1-010203"} 1`+"\n") {
		t.Errorf("after a change:\n%s", got)
	}
}

// TestNgapResultLabel: the result label of ngap_messages_total carries the outcome.
func TestNgapResultLabel(t *testing.T) {
	amfStats.ngapMsg.Reset()
	IncrementNgapMsgStats("amf1", "InitialContextSetup", "in", NgapResultFailure, "")
	IncrementNgapMsgStats("amf1", "NGSetup", "out", NgapResultSuccess, "")
	got := scrape(t, amfStats.ngapMsg)
	for _, line := range []string{
		`ngap_messages_total{amf_id="amf1",direction="in",msg_type="InitialContextSetup",reason="",result="failure"} 1`,
		`ngap_messages_total{amf_id="amf1",direction="out",msg_type="NGSetup",reason="",result="success"} 1`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %s in\n%s", line, got)
		}
	}
}

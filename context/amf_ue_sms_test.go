// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"encoding/json"
	"testing"

	"github.com/bytedance/sonic"
)

// A new registration asks the SMSF again, so ClearRegistrationData must not leave the last one's "SMS allowed".
func TestClearRegistrationDataResetsSmsOverNas(t *testing.T) {
	ue := &AmfUe{}
	ue.init()
	ue.SmsfId = "smsf-1"
	ue.SmsfUri = "http://smsf.test:29540"
	ue.SmsAllowed = true

	ue.ClearRegistrationData()

	if ue.SmsfId != "" || ue.SmsfUri != "" || ue.SmsAllowed {
		t.Fatalf("after ClearRegistrationData: smsfId=%q smsfUri=%q smsAllowed=%v, want all cleared",
			ue.SmsfId, ue.SmsfUri, ue.SmsAllowed)
	}
}

// A context restored from the database must still know its SMSF: the next uplink SMS goes there.
func TestMarshalledContextCarriesTheSmsf(t *testing.T) {
	ue := &AmfUe{}
	ue.init()
	ue.Supi = testSupi
	ue.SmsfId = "smsf-1"
	ue.SmsfUri = "http://smsf.test:29540"
	ue.SmsAllowed = true
	ue.NoteSmsUnavailable("no SMSF")

	b, err := sonic.Marshal(ue)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var doc map[string]any
	if err = json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if doc["smsfId"] != "smsf-1" || doc["smsfUri"] != "http://smsf.test:29540" || doc["smsAllowed"] != true {
		t.Fatalf("stored smsfId=%v smsfUri=%v smsAllowed=%v", doc["smsfId"], doc["smsfUri"], doc["smsAllowed"])
	}
	if _, ok := doc["smsNoteReason"]; ok {
		t.Fatal("the log-once note is memory only and must not be stored")
	}
}

// The "log once" rule: a reason is reported the first time only, a different reason is reported again, and clearing
// it lets the same failure be reported the next time it happens.
func TestNoteSmsUnavailableReportsEachReasonOnce(t *testing.T) {
	ue := &AmfUe{}

	steps := []struct {
		reason string
		want   bool
	}{
		{"no SMSF", true},
		{"no SMSF", false},
		{"activate failed", true},
		{"", false},
		{"activate failed", true},
	}
	for i, s := range steps {
		if got := ue.NoteSmsUnavailable(s.reason); got != s.want {
			t.Fatalf("step %d NoteSmsUnavailable(%q) = %v, want %v", i, s.reason, got, s.want)
		}
	}
}

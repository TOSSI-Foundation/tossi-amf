// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
)

func TestLogTexts(t *testing.T) {
	sd := "01020A"
	plmn := models.PlmnId{Mcc: "001", Mnc: "01"}
	list := []SupportedTAI{
		{Tai: models.Tai{PlmnId: plmn, Tac: "000001"}, SNssaiList: []models.Snssai{{Sst: 1, Sd: &sd}, {Sst: 2}}},
		{Tai: models.Tai{PlmnId: plmn, Tac: "000002"}, SNssaiList: []models.Snssai{{Sst: 1, Sd: &sd}}},
	}
	for _, c := range []struct{ got, want string }{
		{SupportedPlmnsText(list), "001-01"},
		{SupportedTacsText(list), "000001,000002"},
		{SupportedSlicesText(list), "1-01020a,2"},
		{TaisText([]models.Tai{list[0].Tai, list[1].Tai, list[0].Tai}), "001-01/000001,001-01/000002"},
		{SupportedTacsText(nil), "-"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}

func TestMaskID(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", "-"},
		{"1234", "***"},
		{"12345", "***2345"},
		{"imsi-001010000000001", "***0001"},
		{"msisdn-919876543210", "***3210"},
	} {
		if got := MaskID(c.in); got != c.want {
			t.Errorf("MaskID(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

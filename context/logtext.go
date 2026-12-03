// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"fmt"
	"strings"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
)

// The values TossiCore log lines show for the AMF's network identities: short, readable, each value once.

// PlmnText writes a PLMN as "001-01".
func PlmnText(p models.PlmnId) string {
	return p.Mcc + "-" + p.Mnc
}

// SnssaiText writes a slice as "1-010203" (SST-SD), or "1" when it has no SD.
func SnssaiText(s models.Snssai) string {
	if s.Sd == nil || *s.Sd == "" {
		return fmt.Sprint(s.Sst)
	}
	return fmt.Sprintf("%d-%s", s.Sst, strings.ToLower(*s.Sd))
}

// joinOnce joins the values in their first order, each once; "-" when there are none.
func joinOnce(values []string) string {
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

// TaisText lists tracking areas as "001-01/000001,001-01/000002" (PLMN/TAC).
func TaisText(tais []models.Tai) string {
	var v []string
	for _, t := range tais {
		v = append(v, PlmnText(t.PlmnId)+"/"+strings.ToLower(t.Tac))
	}
	return joinOnce(v)
}

// SupportedPlmnsText, SupportedTacsText and SupportedSlicesText list the PLMNs ("001-01"), tracking area codes
// ("000001") and slices ("1-010203") of a gNB's supported tracking areas, each once.
func SupportedPlmnsText(list []SupportedTAI) string {
	var v []string
	for _, t := range list {
		v = append(v, PlmnText(t.Tai.PlmnId))
	}
	return joinOnce(v)
}

func SupportedTacsText(list []SupportedTAI) string {
	var v []string
	for _, t := range list {
		v = append(v, strings.ToLower(t.Tai.Tac))
	}
	return joinOnce(v)
}

func SupportedSlicesText(list []SupportedTAI) string {
	var v []string
	for _, t := range list {
		for _, s := range t.SNssaiList {
			v = append(v, SnssaiText(s))
		}
	}
	return joinOnce(v)
}

// MaskID shows an identity (SUPI, GPSI, MSISDN) as "***" and its last 4 characters, the most an SMS log line may
// carry: "-" when there is none, "***" alone when it is too short to show any of it.
func MaskID(s string) string {
	switch {
	case s == "":
		return "-"
	case len(s) <= 4:
		return "***"
	}
	return "***" + s[len(s)-4:]
}

// LogFacts returns what TossiCore lines say about a UE, followed by more: its SUPI (its SUCI while the SUPI is not
// known yet), GUTI and tracking area. The identity is read through IdentitySnapshot, never the raw fields.
func (ue *AmfUe) LogFacts(more ...interface{}) []interface{} {
	id := ue.IdentitySnapshot()
	f := make([]interface{}, 0, 6+len(more))
	switch {
	case id.Supi != "":
		f = append(f, "supi", id.Supi)
	case ue.Suci != "":
		f = append(f, "suci", ue.Suci)
	}
	if id.Guti != "" {
		f = append(f, "guti", id.Guti)
	}
	if ue.Tai.Tac != "" {
		f = append(f, "tai", PlmnText(ue.Tai.PlmnId)+"/"+strings.ToLower(ue.Tai.Tac))
	}
	return append(f, more...)
}

// GnbName names the gNB a UE reaches the AMF through on an access ("-" when it has none).
func (ue *AmfUe) GnbName(anType models.AccessType) string {
	r := ue.RanUe[anType]
	if r == nil || r.Ran == nil {
		return "-"
	}
	if r.Ran.Name != "" {
		return r.Ran.Name
	}
	return r.Ran.GnbId
}

// AllowedSlicesText lists the slices a UE is allowed on an access ("1-010203,2").
func (ue *AmfUe) AllowedSlicesText(anType models.AccessType) string {
	var v []string
	for _, s := range ue.AllowedNssai[anType] {
		v = append(v, SnssaiText(s.AllowedSnssai))
	}
	return joinOnce(v)
}

// RegistrationAreaText lists a UE's registration area on an access as PLMN/TAC.
func (ue *AmfUe) RegistrationAreaText(anType models.AccessType) string {
	return TaisText(ue.RegistrationArea[anType])
}

// CipheringText and IntegrityText name the NAS security algorithms in use: "NEA2", "NIA2".
func (ue *AmfUe) CipheringText() string { return fmt.Sprintf("NEA%d", ue.CipheringAlg) }

func (ue *AmfUe) IntegrityText() string { return fmt.Sprintf("NIA%d", ue.IntegrityAlg) }

// RegistrationTypeText names a 5GS registration type (TS 24.501 9.11.3.7).
func RegistrationTypeText(t uint8) string {
	switch t {
	case nasMessage.RegistrationType5GSInitialRegistration:
		return "initial"
	case nasMessage.RegistrationType5GSMobilityRegistrationUpdating:
		return "mobility-update"
	case nasMessage.RegistrationType5GSPeriodicRegistrationUpdating:
		return "periodic-update"
	case nasMessage.RegistrationType5GSEmergencyRegistration:
		return "emergency"
	}
	return fmt.Sprintf("unknown(%d)", t)
}

// PayloadTypeText names a NAS payload container type (TS 24.501 9.11.3.40).
func PayloadTypeText(t uint8) string {
	names := map[uint8]string{1: "N1-SM", 2: "SMS", 3: "LPP", 4: "SOR", 5: "UE-policy", 6: "UE-parameters-update",
		7: "location-services", 8: "CIoT-data", 15: "multiple"}
	if n, ok := names[t]; ok {
		return n
	}
	return fmt.Sprintf("unknown(%d)", t)
}

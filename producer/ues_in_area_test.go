// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net/http"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
)

// Synthetic slices: the one subscribed to and another.
var (
	sliceA = models.Snssai{Sst: 1, Sd: strPtr("010203")}
	sliceB = models.Snssai{Sst: 1, Sd: strPtr("0a0b0c")}
)

func strPtr(s string) *string { return &s }

// sliceUe is a pooled UE whose 3GPP Allowed NSSAI is slices.
func sliceUe(t *testing.T, supi string, slices ...models.Snssai) *context.AmfUe {
	t.Helper()
	ue := pooledUe(t, supi)
	for _, s := range slices {
		ue.AllowedNssai[models.ACCESSTYPE__3_GPP_ACCESS] = append(ue.AllowedNssai[models.ACCESSTYPE__3_GPP_ACCESS],
			models.AllowedSnssai{AllowedSnssai: s})
	}
	return ue
}

// uesInAreaSubscription is an any-UE UES_IN_AREA_REPORT subscription for the area of slice, with
// an immediate report.
func uesInAreaSubscription(sink *notifySink, corr string, areas ...models.AmfEventArea) models.AmfEventSubscription {
	event := models.AmfEvent{Type: models.AMFEVENTTYPE_UES_IN_AREA_REPORT, AreaList: areas}
	event.SetImmediateFlag(true)
	s := models.AmfEventSubscription{
		EventList:           []models.AmfEvent{event},
		EventNotifyUri:      sink.srv.URL + "/nnwdaf-callback/v1/amf-events/" + corr,
		NotifyCorrelationId: corr,
		NfId:                consumerNfID,
		Options:             models.NewAmfEventMode(models.AMFEVENTTRIGGER_CONTINUOUS),
	}
	s.SetAnyUE(true)
	return s
}

// checkCount: one UES_IN_AREA_REPORT with numberOfUes want, the subscribed area, and no UE identity
// (TS 29.518 Table 6.2.6.2.5-1 NOTE 1).
func checkCount(t *testing.T, what string, reports []models.AmfEventReport, want int32) {
	t.Helper()
	if len(reports) != 1 {
		t.Fatalf("%s: %d reports, want 1: %+v", what, len(reports), reports)
	}
	r := reports[0]
	if r.Type != models.AMFEVENTTYPE_UES_IN_AREA_REPORT || r.NumberOfUes == nil || *r.NumberOfUes != want {
		t.Errorf("%s: %s numberOfUes %v, want %d", what, r.Type, r.NumberOfUes, want)
	}
	if r.Supi != nil || r.Gpsi != nil || r.Pei != nil || len(r.UeIdExt) > 0 {
		t.Errorf("%s: a UE identity in the report: %+v", what, r)
	}
	if !r.GetAnyUe() || len(r.AreaList) != 1 || r.AreaList[0].SNssai == nil || r.AreaList[0].SNssai.GetSd() != "010203" {
		t.Errorf("%s: anyUe %t areaList %+v, want the subscribed S-NSSAI area", what, r.GetAnyUe(), r.AreaList)
	}
}

// TestUesInAreaPerSlice: the number of UEs registered with an S-NSSAI in their Allowed NSSAI, in
// the immediate report and then on every change of that number; changes of UEs of another slice,
// and changes that keep the number, are not reported.
func TestUesInAreaPerSlice(t *testing.T) {
	sink := newNotifySink(t)
	ue1 := sliceUe(t, "imsi-001010000099001", sliceA)
	ue2 := sliceUe(t, "imsi-001010000099002", sliceB)
	setRegistered(ue1, true)
	setRegistered(ue2, true)

	created, problem := CreateAMFEventSubscriptionProcedure(models.AmfCreateEventSubscription{
		Subscription: uesInAreaSubscription(sink, "corr-uia-1", models.AmfEventArea{SNssai: &sliceA}),
	})
	if problem != nil {
		t.Fatalf("create: %+v", problem)
	}
	t.Cleanup(func() { _ = DeleteAMFEventSubscriptionProcedure(created.GetSubscriptionId()) })
	checkCount(t, "immediate report", created.ReportList, 1)

	ue3 := sliceUe(t, "imsi-001010000099003", sliceA, sliceB)
	setRegistered(ue3, true)
	checkCount(t, "a second UE of the slice registers", sink.next(t).ReportList, 2)

	setRegistered(ue2, false) // another slice: no change of the number
	setRegistered(ue1, true)  // registered again: no change either
	setRegistered(ue1, false)
	checkCount(t, "a UE of the slice deregisters", sink.next(t).ReportList, 1)
	if got := sink.count(); got != 2 {
		t.Errorf("%d notifications, want 2 (only changes of the number)", got)
	}
}

// TestUesInAreaRequestChecked: UES_IN_AREA_REPORT is served for any UE and one S-NSSAI area; other
// requests are refused with 400 MANDATORY_IE_INCORRECT.
func TestUesInAreaRequestChecked(t *testing.T) {
	sink := newNotifySink(t)
	tai := models.AmfEventArea{PresenceInfo: &models.PresenceInfo{}}
	for name, s := range map[string]models.AmfEventSubscription{
		"no area":          uesInAreaSubscription(sink, "corr-uia-2"),
		"area not a slice": uesInAreaSubscription(sink, "corr-uia-3", tai),
		"two areas":        uesInAreaSubscription(sink, "corr-uia-4", models.AmfEventArea{SNssai: &sliceA}, models.AmfEventArea{SNssai: &sliceB}),
		"one UE": func() models.AmfEventSubscription {
			s := uesInAreaSubscription(sink, "corr-uia-5", models.AmfEventArea{SNssai: &sliceA})
			s.AnyUE = nil
			s.SetSupi("imsi-001010000099001")
			return s
		}(),
	} {
		created, problem := CreateAMFEventSubscriptionProcedure(models.AmfCreateEventSubscription{Subscription: s})
		if problem == nil {
			_ = DeleteAMFEventSubscriptionProcedure(created.GetSubscriptionId())
			t.Errorf("%s: accepted", name)
			continue
		}
		if problem.GetStatus() != http.StatusBadRequest || problem.GetCause() != "MANDATORY_IE_INCORRECT" {
			t.Errorf("%s: %d %s, want 400 MANDATORY_IE_INCORRECT", name, problem.GetStatus(), problem.GetCause())
		}
	}
}

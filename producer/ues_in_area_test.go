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

// TestUesInAreaRequestChecked: UES_IN_AREA_REPORT is served for any UE and one S-NSSAI or tracking
// area list area; other
// requests are refused with 400 MANDATORY_IE_INCORRECT.
func TestUesInAreaRequestChecked(t *testing.T) {
	sink := newNotifySink(t)
	tai := models.AmfEventArea{PresenceInfo: &models.PresenceInfo{}}
	for name, s := range map[string]models.AmfEventSubscription{
		"no area":             uesInAreaSubscription(sink, "corr-uia-2"),
		"empty presence info": uesInAreaSubscription(sink, "corr-uia-3", tai),
		"two areas":           uesInAreaSubscription(sink, "corr-uia-4", models.AmfEventArea{SNssai: &sliceA}, models.AmfEventArea{SNssai: &sliceB}),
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

// Synthetic tracking areas: the one subscribed to and another.
var (
	taiA = models.Tai{PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"}, Tac: "00000a"}
	taiB = models.Tai{PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"}, Tac: "000002"}
)

// taUe is a pooled UE last seen in tai.
func taUe(t *testing.T, supi string, tai models.Tai) *context.AmfUe {
	t.Helper()
	ue := pooledUe(t, supi)
	ue.SetTai(tai)
	return ue
}

func taArea(tais ...models.Tai) models.AmfEventArea {
	return models.AmfEventArea{PresenceInfo: &models.PresenceInfo{TrackingAreaList: tais}}
}

// checkTaCount: one UES_IN_AREA_REPORT with numberOfUes want for the subscribed tracking area
// list, and no UE identity.
func checkTaCount(t *testing.T, what string, reports []models.AmfEventReport, want int32) {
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
	if !r.GetAnyUe() || len(r.AreaList) != 1 || r.AreaList[0].PresenceInfo == nil ||
		len(r.AreaList[0].PresenceInfo.TrackingAreaList) != 1 || r.AreaList[0].PresenceInfo.TrackingAreaList[0].Tac != taiA.Tac {
		t.Errorf("%s: anyUe %t areaList %+v, want the subscribed tracking area list", what, r.GetAnyUe(), r.AreaList)
	}
}

// TestUesInAreaPerTrackingArea: the number of UEs registered on 3GPP access and last seen in a
// TAI of the list, in the immediate report and on every change: a registration in the area, a UE
// seen in another TA at a connectivity change, a deregistration. UEs elsewhere do not count.
func TestUesInAreaPerTrackingArea(t *testing.T) {
	sink := newNotifySink(t)
	ue1 := taUe(t, "imsi-001010000099101", taiA)
	ue2 := taUe(t, "imsi-001010000099102", taiB)
	setRegistered(ue1, true)
	setRegistered(ue2, true)

	created, problem := CreateAMFEventSubscriptionProcedure(models.AmfCreateEventSubscription{
		Subscription: uesInAreaSubscription(sink, "corr-uia-ta-1", taArea(taiA)),
	})
	if problem != nil {
		t.Fatalf("create: %+v", problem)
	}
	t.Cleanup(func() { _ = DeleteAMFEventSubscriptionProcedure(created.GetSubscriptionId()) })
	checkTaCount(t, "immediate report", created.ReportList, 1)

	// TAC case does not matter.
	ue3 := taUe(t, "imsi-001010000099103", models.Tai{PlmnId: taiA.PlmnId, Tac: "00000A"})
	setRegistered(ue3, true)
	checkTaCount(t, "a second UE registers in the area", sink.next(t).ReportList, 2)

	ue1.SetTai(taiB)
	context.ReportUeEvent(ue1, models.AMFEVENTTYPE_CONNECTIVITY_STATE_REPORT)
	checkTaCount(t, "a UE is seen in another TA", sink.next(t).ReportList, 1)

	setRegistered(ue2, false) // elsewhere: no change
	setRegistered(ue3, false)
	checkTaCount(t, "a UE of the area deregisters", sink.next(t).ReportList, 0)
	if got := sink.count(); got != 3 {
		t.Errorf("%d notifications, want 3 (only changes of the number)", got)
	}
}

// TestUesInAreaTrackingAreaChecked: a tracking area list must be the area's only content and
// hold valid TAIs.
func TestUesInAreaTrackingAreaChecked(t *testing.T) {
	sink := newNotifySink(t)
	pra := taArea(taiA)
	pra.PresenceInfo.SetPraId("1")
	cells := taArea(taiA)
	cells.PresenceInfo.NcgiList = []models.Ncgi{{PlmnId: taiA.PlmnId, NrCellId: "000000001"}}
	both := taArea(taiA)
	both.SNssai = &sliceA
	for name, area := range map[string]models.AmfEventArea{
		"praId":          pra,
		"cells":          cells,
		"slice and TAs":  both,
		"bad TAC":        taArea(models.Tai{PlmnId: taiA.PlmnId, Tac: "00001"}),
		"bad MCC":        taArea(models.Tai{PlmnId: models.PlmnId{Mcc: "01", Mnc: "01"}, Tac: "000001"}),
		"empty TAI list": taArea(),
	} {
		created, problem := CreateAMFEventSubscriptionProcedure(models.AmfCreateEventSubscription{
			Subscription: uesInAreaSubscription(sink, "corr-uia-ta-x", area),
		})
		if problem == nil {
			_ = DeleteAMFEventSubscriptionProcedure(created.GetSubscriptionId())
			t.Errorf("%s: accepted", name)
			continue
		}
		if problem.GetStatus() != http.StatusBadRequest || problem.GetCause() != "MANDATORY_IE_INCORRECT" {
			t.Errorf("%s: %d %s", name, problem.GetStatus(), problem.GetCause())
		}
	}
}

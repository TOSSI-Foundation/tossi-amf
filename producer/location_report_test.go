// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/ngap/aper"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapConvert"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
)

// The test PLMN 001-01; the SUPIs are made at run time (synthetic, never committed).
var locPlmn = models.PlmnId{Mcc: "001", Mnc: "01"}

func syntheticSupi() string { return fmt.Sprintf("imsi-00101%010d", rand.Int64N(1e10)) }

// nrULI is the NGAP User Location Information of an NR cell (36-bit NR cell identity, hex).
func nrULI(tac []byte, cellHex string) *ngapType.UserLocationInformation {
	plmn := ngapConvert.PlmnIdToNgap(locPlmn)
	return &ngapType.UserLocationInformation{
		Present: ngapType.UserLocationInformationPresentUserLocationInformationNR,
		UserLocationInformationNR: &ngapType.UserLocationInformationNR{
			NRCGI: ngapType.NRCGI{PLMNIdentity: plmn, NRCellIdentity: ngapType.NRCellIdentity{Value: ngapConvert.HexToBitString(cellHex, 36)}},
			TAI:   ngapType.TAI{PLMNIdentity: plmn, TAC: ngapType.TAC{Value: aper.OctetString(tac)}},
		},
	}
}

// locationRanUe is the live 3GPP RanUe of a pooled UE.
func locationRanUe(t *testing.T, id int64) *context.RanUe {
	t.Helper()
	ue := pooledUe(t, syntheticSupi())
	ranUe := liveRanUe(t, id)
	ue.AttachRanUe(ranUe)
	return ranUe
}

func subscribeLocation(t *testing.T, sink *notifySink, corr string, filters ...models.LocationFilter) {
	t.Helper()
	event := models.AmfEvent{Type: models.AMFEVENTTYPE_LOCATION_REPORT, LocationFilterList: filters}
	subscription := models.AmfEventSubscription{
		EventList:           []models.AmfEvent{event},
		EventNotifyUri:      sink.srv.URL + "/nnwdaf-callback/v1/amf-events/" + corr,
		NotifyCorrelationId: corr,
		NfId:                consumerNfID,
		Options:             models.NewAmfEventMode(models.AMFEVENTTRIGGER_CONTINUOUS),
	}
	subscription.SetAnyUE(true)
	created, problem := CreateAMFEventSubscriptionProcedure(models.AmfCreateEventSubscription{Subscription: subscription})
	if problem != nil {
		t.Fatalf("creating the subscription: %+v", problem)
	}
	id := created.GetSubscriptionId()
	t.Cleanup(func() { _ = DeleteAMFEventSubscriptionProcedure(id) })
}

// locationOf is the single report of a notification, checked to carry the minimal location: the
// NR TAI and NCGI and nothing else.
func locationOf(t *testing.T, n models.AmfEventNotification) (tac, cell string) {
	t.Helper()
	if len(n.ReportList) != 1 || n.ReportList[0].Type != models.AMFEVENTTYPE_LOCATION_REPORT {
		t.Fatalf("report list %+v", n.ReportList)
	}
	loc := n.ReportList[0].Location
	if loc == nil || loc.NrLocation == nil {
		t.Fatalf("report without an NR location: %+v", n.ReportList[0])
	}
	b, err := json.Marshal(loc)
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{
		"ueLocationTimestamp", "ageOfLocationInformation", "geographicalInformation",
		"geodeticInformation", "n3gaLocation", "eutraLocation",
	} {
		if strings.Contains(string(b), extra) {
			t.Errorf("location carries %s: %s", extra, b)
		}
	}
	// The generated model always writes these two; they must stay at their empty values.
	if nr := loc.NrLocation; nr.GlobalGnbId.IsSet() && nr.GlobalGnbId.Get() != nil || nr.GetIgnoreNcgi() {
		t.Errorf("location carries the gNB ID or ignoreNcgi: %s", b)
	}
	return loc.NrLocation.Tai.Tac, loc.NrLocation.Ncgi.NrCellId
}

// TestLocationReportOnChange: without a filter, the first location is reported, an unchanged one
// is not, and a change of cell or of tracking area is.
func TestLocationReportOnChange(t *testing.T) {
	sink := newNotifySink(t)
	subscribeLocation(t, sink, "corr-loc-1")
	ranUe := locationRanUe(t, 7101)

	ranUe.UpdateLocation(nrULI([]byte{0, 0, 1}, "000000010"))
	if tac, cell := locationOf(t, sink.next(t)); tac != "000001" || cell != "000000010" {
		t.Errorf("first location %s/%s", tac, cell)
	}
	ranUe.UpdateLocation(nrULI([]byte{0, 0, 1}, "000000010"))
	sink.quiet(t, 1)
	ranUe.UpdateLocation(nrULI([]byte{0, 0, 1}, "000000020"))
	if _, cell := locationOf(t, sink.next(t)); cell != "000000020" {
		t.Errorf("cell change reported %s", cell)
	}
	ranUe.UpdateLocation(nrULI([]byte{0, 0, 2}, "000000020"))
	if tac, _ := locationOf(t, sink.next(t)); tac != "000002" {
		t.Errorf("TA change reported %s", tac)
	}
	sink.quiet(t, 3)
}

// TestLocationReportFilters: TAI reports tracking-area changes only, CELL_ID cell changes.
func TestLocationReportFilters(t *testing.T) {
	taiSink, cellSink := newNotifySink(t), newNotifySink(t)
	subscribeLocation(t, taiSink, "corr-loc-tai", models.LOCATIONFILTER_TAI)
	subscribeLocation(t, cellSink, "corr-loc-cell", models.LOCATIONFILTER_CELL_ID)
	ranUe := locationRanUe(t, 7102)

	ranUe.UpdateLocation(nrULI([]byte{0, 0, 1}, "000000010"))
	taiSink.next(t)
	cellSink.next(t)
	ranUe.UpdateLocation(nrULI([]byte{0, 0, 1}, "000000020")) // new cell, same TA
	cellSink.next(t)
	taiSink.quiet(t, 1)
	cellSink.quiet(t, 2)
}

// TestLocationReportFilterRefused: a filter the AMF does not report changes of is refused
// (400 OPTIONAL_IE_INCORRECT), not ignored.
func TestLocationReportFilterRefused(t *testing.T) {
	sink := newNotifySink(t)
	event := models.AmfEvent{Type: models.AMFEVENTTYPE_LOCATION_REPORT, LocationFilterList: []models.LocationFilter{models.LOCATIONFILTER_UE_IP}}
	subscription := models.AmfEventSubscription{
		EventList: []models.AmfEvent{event}, EventNotifyUri: sink.srv.URL + "/x", NotifyCorrelationId: "corr-loc-bad", NfId: consumerNfID,
	}
	subscription.SetAnyUE(true)
	_, problem := CreateAMFEventSubscriptionProcedure(models.AmfCreateEventSubscription{Subscription: subscription})
	if problem == nil || problem.GetStatus() != http.StatusBadRequest || problem.GetCause() != causeOptionalIeIncorrect {
		t.Fatalf("UE_IP filter: %+v, want 400 %s", problem, causeOptionalIeIncorrect)
	}
}

// TestLocationReportIgnoresNon3GPP: an N3IWF (non-3GPP) location, which holds the UE's IP
// address, is never reported.
func TestLocationReportIgnoresNon3GPP(t *testing.T) {
	if _, ok := minimalLocation(models.UserLocation{N3gaLocation: models.NewN3gaLocation()}); ok {
		t.Error("a non-3GPP location is reportable")
	}
	if _, ok := context.CellLocationOf(models.UserLocation{N3gaLocation: models.NewN3gaLocation()}); ok {
		t.Error("a non-3GPP location is a cell location")
	}
}

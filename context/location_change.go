// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package context

import "github.com/TOSSI-Foundation/Tossi-libs/openapi/models"

// CellLocation is the 3GPP-access location a LOCATION_REPORT carries and compares: the TAI and
// the cell (NCGI for NR, ECGI for E-UTRA), nothing else (TS 29.518 §5.3.2.4.1: "Updated Location
// ... when AMF becomes aware of a location change ... with the granularity as requested"). The
// non-3GPP location (UE IP address, port) is never part of it.
type CellLocation struct {
	Tai  string // "<mcc><mnc>-<tac>"
	Cell string // "<mcc><mnc>-<cell id>"
}

// CellLocationOf returns the TAI and cell of loc's NR or E-UTRA location; ok false without one.
func CellLocationOf(loc models.UserLocation) (CellLocation, bool) {
	plmn := func(p models.PlmnId) string { return p.Mcc + p.Mnc }
	switch {
	case loc.NrLocation != nil:
		nr := loc.NrLocation
		return CellLocation{
			Tai:  plmn(nr.Tai.PlmnId) + "-" + nr.Tai.Tac,
			Cell: plmn(nr.Ncgi.PlmnId) + "-" + nr.Ncgi.NrCellId,
		}, nr.Tai.Tac != "" && nr.Ncgi.NrCellId != ""
	case loc.EutraLocation != nil:
		eu := loc.EutraLocation
		return CellLocation{
			Tai:  plmn(eu.Tai.PlmnId) + "-" + eu.Tai.Tac,
			Cell: plmn(eu.Ecgi.PlmnId) + "-" + eu.Ecgi.EutraCellId,
		}, eu.Tai.Tac != "" && eu.Ecgi.EutraCellId != ""
	}
	return CellLocation{}, false
}

// reportLocationChange raises LOCATION_REPORT for ue when its 3GPP TAI or cell differs from
// before (the UE's location before an UpdateLocation). The caller holds no lock of ue.
func reportLocationChange(ue *AmfUe, before models.UserLocation) {
	if ue == nil {
		return
	}
	now, ok := CellLocationOf(ue.GetLocation())
	if !ok {
		return
	}
	if was, known := CellLocationOf(before); known && was == now {
		return
	}
	ReportUeEvent(ue, models.AMFEVENTTYPE_LOCATION_REPORT)
}

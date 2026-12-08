// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"net/http"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/tossi-amf/context"
)

// LOCATION_REPORT on change (TS 29.518 §5.3.2.4.1, 3GPP access): after the first report, a
// report is sent when the AMF becomes aware of a change of the UE's location "with the
// granularity as requested", the event's locationFilterList: TAI (a change of tracking area),
// CELL_ID (a change of cell), both, or, without a filter, either. Other filters are refused at
// subscription (400), not ignored.
//
// The report carries the location the comparison is made on and nothing more: nrLocation (or
// eutraLocation) with its mandatory tai and ncgi (ecgi) (TS 29.571), without timestamps,
// geographical or geodetic information, the gNB ID or any non-3GPP location (data minimisation:
// the NWDAF uses the TAI and the cell only).

// causeOptionalIeIncorrect is the TS 29.500 Table 5.2.7.2-1 cause (not among the openapi utils
// constants).
const causeOptionalIeIncorrect = "OPTIONAL_IE_INCORRECT"

// supportedLocationFilters are the LocationFilter values this AMF reports changes of.
var supportedLocationFilters = map[models.LocationFilter]bool{
	models.LOCATIONFILTER_TAI:     true,
	models.LOCATIONFILTER_CELL_ID: true,
}

// locationFilterProblem refuses a LOCATION_REPORT event with a filter that is not supported.
func locationFilterProblem(subscription models.AmfEventSubscription) *models.ProblemDetails {
	for i, event := range subscription.EventList {
		if event.Type != models.AMFEVENTTYPE_LOCATION_REPORT {
			continue
		}
		for j, f := range event.LocationFilterList {
			if !supportedLocationFilters[f] {
				return utils.ProblemDetailsWithCause("Optional IE incorrect", http.StatusBadRequest,
					fmt.Sprintf("eventList[%d].locationFilterList[%d]: %s is not supported (TAI and CELL_ID are)", i, j, f),
					causeOptionalIeIncorrect)
			}
		}
	}
	return nil
}

// minimalLocation is the location a LOCATION_REPORT carries: the TAI and cell of the 3GPP access;
// ok false without one.
func minimalLocation(loc models.UserLocation) (models.UserLocation, bool) {
	if _, ok := context.CellLocationOf(loc); !ok {
		return models.UserLocation{}, false
	}
	var out models.UserLocation
	switch {
	case loc.NrLocation != nil:
		out.NrLocation = models.NewNrLocation(loc.NrLocation.Tai, loc.NrLocation.Ncgi)
	case loc.EutraLocation != nil:
		out.EutraLocation = models.NewEutraLocation(loc.EutraLocation.Tai, loc.EutraLocation.Ecgi)
	}
	return out, true
}

// locationState is what a LOCATION_REPORT says, at the granularity filters ask for: the part
// compared with what was last sent to the subscription for the UE.
func locationState(loc models.UserLocation, filters []models.LocationFilter) (string, bool) {
	cl, ok := context.CellLocationOf(loc)
	if !ok {
		return "", false
	}
	tai, cell := len(filters) == 0, len(filters) == 0
	for _, f := range filters {
		switch f {
		case models.LOCATIONFILTER_TAI:
			tai = true
		case models.LOCATIONFILTER_CELL_ID:
			cell = true
		}
	}
	state := "loc"
	if tai {
		state += "|tai=" + cl.Tai
	}
	if cell {
		state += "|cell=" + cl.Cell
	}
	return state, true
}

// locationFilters returns the locationFilterList of the subscription's LOCATION_REPORT event.
func locationFilters(events []models.AmfEvent) []models.LocationFilter {
	for _, e := range events {
		if e.Type == models.AMFEVENTTYPE_LOCATION_REPORT {
			return e.LocationFilterList
		}
	}
	return nil
}

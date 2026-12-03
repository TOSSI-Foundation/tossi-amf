// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	ctxt "context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/util/fsm"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/TOSSI-Foundation/tossi-amf/consumer"
	"github.com/TOSSI-Foundation/tossi-amf/context"
)

func registeredUe(t *testing.T, supi string) *context.AmfUe {
	t.Helper()
	self := context.AMF_Self()
	ue := self.NewAmfUe(supi)
	ue.State[models.ACCESSTYPE__3_GPP_ACCESS] = fsm.NewState(context.Registered)
	ue.SetLocation(models.UserLocation{NrLocation: &models.NrLocation{
		Tai:  models.Tai{PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"}, Tac: "000001"},
		Ncgi: models.Ncgi{PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"}, NrCellId: "000000010"},
	}})
	t.Cleanup(func() {
		self.RemoveLcsSessionsForUe(supi)
		ue.Remove()
	})
	return ue
}

func posRequest(t *testing.T, ueContextID string, body models.RequestPosInfo) *httpwrapper.Request {
	t.Helper()
	req := httpwrapper.NewRequest(httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), body)
	req.Params["ueContextId"] = ueContextID
	return req
}

func stubPositioning(t *testing.T, lmf *consumer.SelectedLmf, lmfErr error,
	determine func(ctxt.Context, *consumer.SelectedLmf, models.InputData) (*models.LocationDataExt, error),
) {
	origSelect, origDetermine, origPage := selectLmf, determineLocation, pageUe
	selectLmf = func(ctxt.Context, string) (*consumer.SelectedLmf, error) { return lmf, lmfErr }
	if determine != nil {
		determineLocation = determine
	}
	pageUe = func(ctxt.Context, *context.AmfUe) error { return nil }
	t.Cleanup(func() { selectLmf, determineLocation, pageUe = origSelect, origDetermine, origPage })
}

// TS 23.273 clause 6.1.2 steps 6 to 9 and TS 29.572 InputData, checked on
// the wire against a fake LMF.
func TestProvidePositioningInfoCallsDetermineLocation(t *testing.T) {
	ue := registeredUe(t, "imsi-001010000000601")

	var input map[string]any
	lmfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nlmf-loc/v1/determine-location" {
			t.Errorf("LMF called on %s", r.URL.Path)
		}
		body, err := io.ReadAll(r.Body)
		if err == nil {
			err = json.Unmarshal(body, &input)
		}
		if err != nil {
			t.Errorf("DetermineLocation body: %v", err)
			return
		}
		// The correlation ID must name a live session while the LMF works.
		if _, ok := context.AMF_Self().LcsSessionByCorrelationID(input["correlationID"].(string)); !ok {
			t.Error("no LCS session during DetermineLocation")
		}
		w.Header().Set("Content-Type", "application/json")
		_, err = w.Write([]byte(`{"locationEstimate":{"shape":"POINT_UNCERTAINTY_CIRCLE",` +
			`"point":{"lat":12.97,"lon":77.59},"uncertainty":300},` +
			`"positioningDataList":[{"method":"CELLID","mode":"CONVENTIONAL","usage":"SUCCESS_RESULTS_USED_TO_GENERATE_LOCATION"}]}`))
		if err != nil {
			t.Errorf("write answer: %v", err)
		}
	}))
	t.Cleanup(lmfSrv.Close)
	stubPositioning(t, &consumer.SelectedLmf{InstanceID: testLmfID, ApiRoot: lmfSrv.URL}, nil, nil)

	rsp := HandleProvidePositioningInfoRequest(posRequest(t, ue.Supi, models.RequestPosInfo{
		LcsClientType: models.EXTERNALCLIENTTYPE_VALUE_ADDED_SERVICES,
		LcsLocation:   models.LOCATIONTYPE_CURRENT_OR_LAST_KNOWN_LOCATION,
	}))
	if rsp.Status != http.StatusOK {
		t.Fatalf("status %d detail %s", rsp.Status, rsp.Body.(*models.ProblemDetails).GetDetail())
	}

	if input["supi"] != ue.Supi || input["externalClientType"] != "VALUE_ADDED_SERVICES" ||
		input["amfId"] != context.AMF_Self().NfId || input["correlationID"] == "" {
		t.Fatalf("InputData = %v", input)
	}
	if ncgi, _ := input["ncgi"].(map[string]any); ncgi["nrCellId"] != "000000010" {
		t.Fatalf("serving cell not sent: %v", input["ncgi"])
	}
	if states, _ := input["ueConnectivityStates"].(map[string]any); states["connectivitystate"] != "IDLE" {
		t.Fatalf("ueConnectivityStates = %v", input["ueConnectivityStates"])
	}

	body := rsp.Body.(*models.ProvidePosInfoExt)
	if body.LocationEstimate == nil || body.LocationEstimate.PointUncertaintyCircle == nil ||
		body.GetServingLMFIdentification() != testLmfID || len(body.PositioningDataList) != 1 {
		t.Fatalf("answer = %+v", body)
	}
	if _, ok := context.AMF_Self().LcsSessionByCorrelationID(input["correlationID"].(string)); ok {
		t.Fatal("LCS session kept after the request ended")
	}
}

func TestProvidePositioningInfoErrors(t *testing.T) {
	ue := registeredUe(t, "imsi-001010000000602")
	current := models.RequestPosInfo{
		LcsClientType: models.EXTERNALCLIENTTYPE_VALUE_ADDED_SERVICES,
		LcsLocation:   models.LOCATIONTYPE_CURRENT_OR_LAST_KNOWN_LOCATION,
	}

	cases := []struct {
		name       string
		ueContext  string
		req        models.RequestPosInfo
		lmfErr     error
		determine  error
		wantStatus int
		wantCause  string
	}{
		{"unknown UE", "imsi-001019999999999", current, nil, nil, http.StatusForbidden, causeUserUnknown},
		{"requested LMF unknown", ue.Supi, current, lmfNotAvailable(t), nil, http.StatusForbidden, causeRequestedLmfNotAvailable},
		{
			"LMF denies", ue.Supi, current, nil,
			&consumer.LmfError{Status: 403, Problem: problemWithCause(causePositioningDenied)},
			http.StatusForbidden, causePositioningDenied,
		},
		{
			"LMF fails", ue.Supi, current, nil,
			&consumer.LmfError{Status: 500, Problem: problemWithCause("UNSPECIFIED")},
			http.StatusInternalServerError, causePositioningFailed,
		},
		{"LMF late", ue.Supi, current, nil, ctxt.DeadlineExceeded, http.StatusGatewayTimeout, causePeerNotResponding},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			determineErr := c.determine
			stubPositioning(t, &consumer.SelectedLmf{InstanceID: testLmfID, ApiRoot: "http://lmf"}, c.lmfErr,
				func(ctxt.Context, *consumer.SelectedLmf, models.InputData) (*models.LocationDataExt, error) {
					return nil, determineErr
				})
			rsp := HandleProvidePositioningInfoRequest(posRequest(t, c.ueContext, c.req))
			problem, _ := rsp.Body.(*models.ProblemDetails)
			if rsp.Status != c.wantStatus || problem == nil || problem.GetCause() != c.wantCause {
				t.Fatalf("got %d %+v, want %d %s", rsp.Status, problem, c.wantStatus, c.wantCause)
			}
		})
	}

	deferred := current
	deferred.LcsLocation = models.LOCATIONTYPE_DEFERRED_LOCATION
	if rsp := HandleProvidePositioningInfoRequest(posRequest(t, ue.Supi, deferred)); rsp.Status != http.StatusNotImplemented {
		t.Fatalf("deferred location: %d", rsp.Status)
	}
}

func problemWithCause(cause string) *models.ProblemDetails {
	p := models.ProblemDetails{}
	p.SetCause(cause)
	return &p
}

// lmfNotAvailable returns the error SelectLmf gives for an unknown LMF ID.
func lmfNotAvailable(t *testing.T) error {
	t.Helper()
	_, err := consumer.SelectLmfFrom(&models.SearchResult{}, "lmf-x")
	if !consumer.IsRequestedLmfNotAvailable(err) {
		t.Fatalf("SelectLmfFrom error %v", err)
	}
	return err
}

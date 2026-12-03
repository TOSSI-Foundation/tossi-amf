// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	ctxt "context"
	"errors"
	"net/http"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/utils"
	"github.com/TOSSI-Foundation/Tossi-libs/util/httpwrapper"
	"github.com/TOSSI-Foundation/tossi-amf/consumer"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	ngap_message "github.com/TOSSI-Foundation/tossi-amf/ngap/message"
)

// Application errors of TS 29.518 table 6.4.7.3-1.
const (
	causeUserUnknown              = "USER_UNKNOWN"
	causeDetachedUser             = "DETACHED_USER"
	causePositioningDenied        = "POSITIONING_DENIED"
	causePositioningFailed        = "POSITIONING_FAILED"
	causeRequestedLmfNotAvailable = "REQUESTED_LMF_NOT_AVAILABLE"
	causeUnreachableUser          = "UNREACHABLE_USER"
	causePeerNotResponding        = "PEER_NOT_RESPONDING"
)

// pagingWait bounds how long a CURRENT_LOCATION request waits for an idle UE
// to answer paging before the LMF is asked.
const pagingWait = 10 * time.Second

// Function variables so tests can replace the network side.
var (
	selectLmf         = consumer.SelectLmf
	determineLocation = consumer.DetermineLocation
	pageUe            = pageForLocation
)

func positioningError(status int, cause, detail string) *httpwrapper.Response {
	problem := utils.ProblemDetailsWithCause(http.StatusText(status), status, detail, cause)
	return httpwrapper.NewResponse(status, nil, problem)
}

// HandleProvidePositioningInfoRequest serves Namf_Location_ProvidePositioningInfo
// for an immediate location request (TS 29.518 clause 5.5.2.2, TS 23.273
// clause 6.1.2 steps 4 to 9).
//
// It runs on the SBI goroutine, not on the UE event channel: the LMF calls
// back into this AMF (N1N2MessageTransfer) while DetermineLocation is open,
// and those calls are queued on the UE event channel.
func HandleProvidePositioningInfoRequest(request *httpwrapper.Request) *httpwrapper.Response {
	req := request.Body.(models.RequestPosInfo)
	ueContextID := request.Params["ueContextId"]
	logger.ProducerLog.Infow("Provide positioning info", "ue", context.MaskID(ueContextID), "lcs_location", req.LcsLocation)

	switch req.LcsLocation {
	case models.LOCATIONTYPE_CURRENT_LOCATION, models.LOCATIONTYPE_CURRENT_OR_LAST_KNOWN_LOCATION:
	default:
		problem := utils.ProblemDetailsWithCause("Not implemented", http.StatusNotImplemented,
			"lcsLocation "+string(req.LcsLocation)+" is not supported by this AMF", utils.CauseNotImplemented)
		return httpwrapper.NewResponse(http.StatusNotImplemented, nil, problem)
	}
	if req.LdrType != nil {
		problem := utils.ProblemDetailsWithCause("Not implemented", http.StatusNotImplemented,
			"deferred location is not supported by this AMF", utils.CauseNotImplemented)
		return httpwrapper.NewResponse(http.StatusNotImplemented, nil, problem)
	}

	amfSelf := context.AMF_Self()
	ue, ok := amfSelf.AmfUeFindByUeContextID(ueContextID)
	if !ok {
		return positioningError(http.StatusForbidden, causeUserUnknown, "UE context not found")
	}
	if ue.State[models.ACCESSTYPE__3_GPP_ACCESS] == nil || !ue.State[models.ACCESSTYPE__3_GPP_ACCESS].Is(context.Registered) {
		return positioningError(http.StatusForbidden, causeDetachedUser, "UE is not registered over 3GPP access")
	}

	timeout := locationResponseTimeout(&req)
	ctx, cancel := ctxt.WithTimeout(ctxt.Background(), timeout)
	defer cancel()

	// TS 23.273 clause 6.1.2 step 4: an idle UE is paged for its current
	// location; the last known cell is enough otherwise.
	if req.LcsLocation == models.LOCATIONTYPE_CURRENT_LOCATION && !ue.HasLiveRanConnection(models.ACCESSTYPE__3_GPP_ACCESS) {
		if err := pageUe(ctx, ue); err != nil {
			return positioningError(http.StatusGatewayTimeout, causeUnreachableUser, err.Error())
		}
	}

	lmf, err := selectLmf(ctx, req.GetLmfId())
	if err != nil {
		if consumer.IsRequestedLmfNotAvailable(err) {
			return positioningError(http.StatusForbidden, causeRequestedLmfNotAvailable, err.Error())
		}
		return positioningError(http.StatusInternalServerError, causePositioningFailed, err.Error())
	}

	correlationID := amfSelf.AllocateLcsCorrelationID()
	amfSelf.StoreLcsSession(correlationID, lmf.InstanceID, lmf.ServiceInstanceID, ue.Supi)
	defer amfSelf.RemoveLcsSession(correlationID)

	input := buildInputData(ue, &req, correlationID)
	logger.ProducerLog.Infow("Determine location sent to the LMF", "supi", context.MaskID(ue.Supi), "lmf", lmf.InstanceID, "correlation_id", correlationID)
	location, err := determineLocation(ctx, lmf, input)
	if err != nil {
		return lmfFailure(ctx, err)
	}
	rsp := providePosInfo(location)
	rsp.SetServingLMFIdentification(lmf.InstanceID)
	return httpwrapper.NewResponse(http.StatusOK, nil, rsp)
}

// locationResponseTimeout maps the requested response time (TS 23.273 clause
// 4.1b, TS 29.572 ResponseTime) to the wait for the LMF answer.
func locationResponseTimeout(req *models.RequestPosInfo) time.Duration {
	if req.MaxRespTime != nil && *req.MaxRespTime > 0 {
		return time.Duration(*req.MaxRespTime) * time.Second
	}
	if req.LcsQoS != nil {
		switch req.LcsQoS.GetResponseTime() {
		case models.RESPONSETIME_NO_DELAY:
			return 10 * time.Second
		case models.RESPONSETIME_LOW_DELAY:
			return 20 * time.Second
		}
	}
	return 60 * time.Second
}

// buildInputData is the DetermineLocation request of TS 29.572 clause
// 6.1.6.2.2 for a 5GC-MT-LR.
func buildInputData(ue *context.AmfUe, req *models.RequestPosInfo, correlationID string) models.InputData {
	amfSelf := context.AMF_Self()
	input := models.InputData{
		LocationQoS:              req.LcsQoS,
		Priority:                 req.Priority,
		VelocityRequested:        req.VelocityRequested,
		LcsServiceType:           req.LcsServiceType,
		ScheduledLocTime:         req.ScheduledLocTime,
		ReliableLocReq:           req.ReliableLocReq,
		UeUnawareInd:             req.UeUnawareInd,
		IntermediateLocationInd:  req.IntermediateLocationInd,
		MaxRespTime:              req.MaxRespTime,
		LpHapType:                req.LpHapType,
		ReportingInd:             req.ReportingInd,
		IntegrityRequirements:    req.IntegrityRequirements,
		MappedQoSEps:             req.MappedQoSEps,
		CoordinateID:             req.CoordinateID,
		RequestedRangingSlResult: req.RequestedRangingSlResult,
		RelatedUEs:               req.RelatedUEs,
	}
	input.SetExternalClientType(req.LcsClientType)
	input.SetCorrelationID(correlationID)
	input.SetAmfId(amfSelf.NfId)
	if ue.Supi != "" {
		input.SetSupi(ue.Supi)
	}
	if ue.Pei != "" {
		input.SetPei(ue.Pei)
	}
	if gpsi := req.GetGpsi(); gpsi != "" {
		input.SetGpsi(gpsi)
	} else if ue.Gpsi != "" {
		input.SetGpsi(ue.Gpsi)
	}
	if req.LcsSupportedGADShapes != nil {
		input.SupportedGADShapes = append(input.SupportedGADShapes, *req.LcsSupportedGADShapes)
	}
	input.SupportedGADShapes = append(input.SupportedGADShapes, req.AdditionalLcsSuppGADShapes...)

	// Serving cell (TS 23.273 clause 6.1.2 step 6).
	if location := ue.GetLocation(); location.NrLocation != nil {
		ncgi := location.NrLocation.Ncgi
		input.SetNcgi(ncgi)
	} else if location.EutraLocation != nil {
		input.SetEcgi(location.EutraLocation.Ecgi)
	}

	lppSupport := ue.Capability5GMM.GetLen() > 0 && ue.Capability5GMM.GetLPP() == 1
	input.SetUeLcsCap(models.UeLcsCapability{LppSupport: &lppSupport})

	state := models.CMSTATE_IDLE
	if ue.HasLiveRanConnection(models.ACCESSTYPE__3_GPP_ACCESS) {
		state = models.CMSTATE_CONNECTED
	}
	input.SetUeConnectivityStates(models.UeConnectivityState{
		AccessType:        models.ACCESSTYPE__3_GPP_ACCESS,
		Connectivitystate: &state,
	})
	return input
}

// providePosInfo copies the LMF result into the ProvidePositioningInfo answer
// (TS 29.518 table 6.4.6.2.3-1).
func providePosInfo(l *models.LocationDataExt) *models.ProvidePosInfoExt {
	estimate := l.LocationEstimate
	rsp := &models.ProvidePosInfoExt{
		LocationEstimate:            &estimate,
		AccuracyFulfilmentIndicator: l.AccuracyFulfilmentIndicator,
		AgeOfLocationEstimate:       l.AgeOfLocationEstimate,
		TimestampOfLocationEstimate: l.TimestampOfLocationEstimate,
		VelocityEstimate:            l.VelocityEstimate,
		PositioningDataList:         l.PositioningDataList,
		GnssPositioningDataList:     l.GnssPositioningDataList,
		Ecgi:                        l.Ecgi,
		Ncgi:                        l.Ncgi,
		CivicAddress:                l.CivicAddress,
		BarometricPressure:          l.BarometricPressure,
		Altitude:                    l.Altitude,
		AchievedQos:                 l.AchievedQos,
		HaGnssMetrics:               l.HaGnssMetrics,
		IndoorOutdoorInd:            l.IndoorOutdoorInd,
		LosNlosMeasureInd:           l.LosNlosMeasureInd,
		DistanceDirection:           l.DistanceDirection,
		Var2dRelativeLocation:       l.Var2dRelativeLocation,
		Var3dRelativeLocation:       l.Var3dRelativeLocation,
		RelativeVelocity:            l.RelativeVelocity,
	}
	return rsp
}

// lmfFailure maps a DetermineLocation failure to the errors allowed by TS
// 29.518 table 6.4.3.2.4.2.2-2.
func lmfFailure(ctx ctxt.Context, err error) *httpwrapper.Response {
	if errors.Is(err, ctxt.DeadlineExceeded) || ctx.Err() != nil {
		return positioningError(http.StatusGatewayTimeout, causePeerNotResponding, "LMF did not answer in time")
	}
	var lmfErr *consumer.LmfError
	if errors.As(err, &lmfErr) {
		switch lmfErr.Problem.GetCause() {
		case causePositioningDenied:
			return positioningError(http.StatusForbidden, causePositioningDenied, lmfErr.Problem.GetDetail())
		case causeUnreachableUser, "UE_NOT_REACHABLE":
			return positioningError(http.StatusGatewayTimeout, causeUnreachableUser, lmfErr.Problem.GetDetail())
		}
	}
	return positioningError(http.StatusInternalServerError, causePositioningFailed, err.Error())
}

// pageForLocation pages an idle UE and waits for its Service Request
// (TS 23.502 clause 4.2.3.3 with no pending N1N2 message, the UE gets a
// Service Accept). The UE is not marked as being paged, so N1N2 transfers
// from the LMF are not refused with 409 while it answers.
func pageForLocation(ctx ctxt.Context, ue *context.AmfUe) error {
	pkg, err := ngap_message.BuildPaging(ue, nil, false)
	if err != nil {
		return err
	}
	ngap_message.SendPaging(ue, pkg)

	wait, cancel := ctxt.WithTimeout(ctx, pagingWait)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-wait.Done():
			return errors.New("UE did not answer paging")
		case <-tick.C:
			if ue.HasLiveRanConnection(models.ACCESSTYPE__3_GPP_ACCESS) {
				return nil
			}
		}
	}
}

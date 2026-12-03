// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/Nlmf_Location"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/Nnrf_NFDiscovery"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	amf_context "github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/util"
)

// lmfProfileTTL bounds how long a discovered LMF profile is reused before the
// NRF is asked again.
const lmfProfileTTL = time.Minute

type cachedLmfProfile struct {
	profile models.NFProfileDiscovery
	expiry  time.Time
}

var lmfProfiles sync.Map // LMF NF instance ID -> cachedLmfProfile

// searchNFInstances is the NRF discovery call; a variable so tests can stub it.
var searchNFInstances = SendSearchNFInstances

// LmfProfile returns the NF profile of an LMF instance from the NRF.
func LmfProfile(ctx context.Context, lmfInstanceID string) (models.NFProfileDiscovery, error) {
	if cached, ok := lmfProfiles.Load(lmfInstanceID); ok && time.Now().Before(cached.(cachedLmfProfile).expiry) {
		return cached.(cachedLmfProfile).profile, nil
	}
	result, err := searchNFInstances(ctx, amf_context.AMF_Self().NrfUri, models.NFTYPE_LMF, models.NFTYPE_AMF,
		func(r Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) Nnrf_NFDiscovery.ApiSearchNFInstancesRequest {
			return r.TargetNfInstanceId(lmfInstanceID)
		})
	if err != nil {
		return models.NFProfileDiscovery{}, fmt.Errorf("discover LMF %s: %w", lmfInstanceID, err)
	}
	for _, profile := range result.NfInstances {
		if profile.NfInstanceId == lmfInstanceID {
			lmfProfiles.Store(lmfInstanceID, cachedLmfProfile{profile: profile, expiry: time.Now().Add(lmfProfileTTL)})
			return profile, nil
		}
	}
	return models.NFProfileDiscovery{}, fmt.Errorf("LMF %s not registered in NRF", lmfInstanceID)
}

// ForgetLmfProfile drops a cached profile, e.g. after a failed notification.
func ForgetLmfProfile(lmfInstanceID string) { lmfProfiles.Delete(lmfInstanceID) }

// LmfN1NotifyURI returns the callback URI of the LMF default notification
// subscription for N1 messages of the given class (TS 29.518 clause
// 5.2.2.3.5.3, TS 29.510 table 6.2.6.2.3-1).
func LmfN1NotifyURI(ctx context.Context, lmfInstanceID, serviceInstanceID string, class models.N1MessageClass) (string, error) {
	return lmfNotifyURI(ctx, lmfInstanceID, serviceInstanceID, func(s models.DefaultNotificationSubscription) bool {
		return s.NotificationType == models.NOTIFICATIONTYPE_N1_MESSAGES && s.GetN1MessageClass() == class
	})
}

// LmfN2NotifyURI returns the callback URI of the LMF default notification
// subscription for N2 information of the given class (TS 29.518 clauses
// 5.2.2.3.6.3 and 5.2.2.4.4.2).
func LmfN2NotifyURI(ctx context.Context, lmfInstanceID, serviceInstanceID string, class models.N2InformationClass) (string, error) {
	return lmfNotifyURI(ctx, lmfInstanceID, serviceInstanceID, func(s models.DefaultNotificationSubscription) bool {
		return s.NotificationType == models.NOTIFICATIONTYPE_N2_INFORMATION && s.GetN2InformationClass() == class
	})
}

func lmfNotifyURI(ctx context.Context, lmfInstanceID, serviceInstanceID string,
	match func(models.DefaultNotificationSubscription) bool,
) (string, error) {
	profile, err := LmfProfile(ctx, lmfInstanceID)
	if err != nil {
		return "", err
	}
	// A service instance named in the request is searched first, then the
	// subscriptions of the NF profile and of every service.
	for _, service := range profile.NfServices {
		if serviceInstanceID != "" && service.ServiceInstanceId == serviceInstanceID {
			if uri := findSubscription(service.DefaultNotificationSubscriptions, match); uri != "" {
				return uri, nil
			}
		}
	}
	if uri := findSubscription(profile.DefaultNotificationSubscriptions, match); uri != "" {
		return uri, nil
	}
	for _, service := range profile.NfServices {
		if uri := findSubscription(service.DefaultNotificationSubscriptions, match); uri != "" {
			return uri, nil
		}
	}
	return "", fmt.Errorf("LMF %s has no matching default notification subscription", lmfInstanceID)
}

func findSubscription(list []models.DefaultNotificationSubscription, match func(models.DefaultNotificationSubscription) bool) string {
	for _, s := range list {
		if match(s) && s.CallbackUri != "" {
			return s.CallbackUri
		}
	}
	return ""
}

// errRequestedLmfNotAvailable is returned when the LMF ID asked for by the
// GMLC matches no registered LMF (TS 29.518 clause 5.5.2.2.1).
var errRequestedLmfNotAvailable = errors.New("requested LMF not available")

// IsRequestedLmfNotAvailable reports whether err comes from SelectLmf not
// finding the LMF ID given in the request.
func IsRequestedLmfNotAvailable(err error) bool { return errors.Is(err, errRequestedLmfNotAvailable) }

// SelectedLmf is the LMF chosen for one location request.
type SelectedLmf struct {
	InstanceID        string
	ServiceInstanceID string
	ApiRoot           string
}

// SelectLmf discovers an LMF through the NRF (TS 23.273 clause 5.1). When
// lmfID is set, only the LMF with that LMF identification or NF instance ID
// is accepted. Otherwise the registered LMF with the best (lowest) priority
// that offers nlmf-loc is used.
func SelectLmf(ctx context.Context, lmfID string) (*SelectedLmf, error) {
	result, err := searchNFInstances(ctx, amf_context.AMF_Self().NrfUri, models.NFTYPE_LMF, models.NFTYPE_AMF, nil)
	if err != nil {
		return nil, fmt.Errorf("discover LMF: %w", err)
	}
	return SelectLmfFrom(result, lmfID)
}

// SelectLmfFrom picks the LMF from a discovery result, as SelectLmf does.
func SelectLmfFrom(result *models.SearchResult, lmfID string) (*SelectedLmf, error) {
	var (
		best         *SelectedLmf
		bestPriority int32
	)
	for _, profile := range result.NfInstances {
		if lmfID != "" && profile.NfInstanceId != lmfID && (profile.LmfInfo == nil || profile.LmfInfo.GetLmfId() != lmfID) {
			continue
		}
		apiRoot := util.SearchNFServiceUri(profile, models.SERVICENAME_NLMF_LOC, models.NFSERVICESTATUS_REGISTERED)
		if apiRoot == "" {
			continue
		}
		priority := profile.GetPriority()
		if best != nil && priority >= bestPriority {
			continue
		}
		best, bestPriority = &SelectedLmf{InstanceID: profile.NfInstanceId, ApiRoot: apiRoot}, priority
		for _, service := range profile.NfServices {
			if service.ServiceName == models.SERVICENAME_NLMF_LOC {
				best.ServiceInstanceID = service.ServiceInstanceId
				break
			}
		}
		lmfProfiles.Store(profile.NfInstanceId, cachedLmfProfile{profile: profile, expiry: time.Now().Add(lmfProfileTTL)})
	}
	if best == nil {
		if lmfID != "" {
			return nil, fmt.Errorf("LMF %s: %w", lmfID, errRequestedLmfNotAvailable)
		}
		return nil, errors.New("no LMF offering nlmf-loc is registered")
	}
	return best, nil
}

// LmfError is a ProblemDetails answer of the LMF.
type LmfError struct {
	Status  int
	Problem *models.ProblemDetails
}

func (e *LmfError) Error() string {
	return fmt.Sprintf("LMF answered %d %s", e.Status, e.Problem.GetCause())
}

// DetermineLocation invokes Nlmf_Location_DetermineLocation (TS 29.572
// clause 5.2.2.2). The caller bounds the wait through ctx.
func DetermineLocation(ctx context.Context, lmf *SelectedLmf, input models.InputData) (*models.LocationDataExt, error) {
	configuration := Nlmf_Location.NewConfiguration()
	serverConfig := &configuration.Servers[0]
	if apiRootVar, ok := serverConfig.Variables["apiRoot"]; ok {
		apiRootVar.DefaultValue = lmf.ApiRoot
		serverConfig.Variables["apiRoot"] = apiRootVar
	}
	client := Nlmf_Location.NewAPIClient(configuration)

	result, rsp, err := client.DetermineLocationAPI.DetermineLocation(ctx).InputData(input).Execute()
	defer func() {
		if rsp != nil && rsp.Body != nil {
			_ = rsp.Body.Close()
		}
	}()
	if err == nil {
		return result, nil
	}
	if apiErr, ok := openapi.AsGenericOpenAPIError(err); ok && rsp != nil {
		switch problem := apiErr.Model().(type) {
		case models.ProblemDetails:
			return nil, &LmfError{Status: rsp.StatusCode, Problem: &problem}
		case *models.ProblemDetails:
			return nil, &LmfError{Status: rsp.StatusCode, Problem: problem}
		}
		if rsp.StatusCode < 300 {
			return nil, fmt.Errorf("LMF answer unreadable: %w", err)
		}
		problem := models.ProblemDetails{}
		problem.SetStatus(int32(rsp.StatusCode))
		return nil, &LmfError{Status: rsp.StatusCode, Problem: &problem}
	}
	return nil, err
}

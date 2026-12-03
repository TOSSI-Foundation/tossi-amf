// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"context"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
)

const testLmfID = "5c4e1f4a-0b9e-4b6e-9a43-2a0c1f6d7e11"

func lmfProfile(id, lmfID string, priority int32, port int32) models.NFProfileDiscovery {
	ip := "10.0.0.9"
	service := models.NFService{
		ServiceInstanceId: "loc-1",
		ServiceName:       models.SERVICENAME_NLMF_LOC,
		Scheme:            models.URISCHEME_HTTP,
		NfServiceStatus:   models.NFSERVICESTATUS_REGISTERED,
		IpEndPoints:       []models.IpEndPoint{{Ipv4Address: &ip, Port: &port}},
	}
	p := models.NFProfileDiscovery{
		NfInstanceId: id, NfType: models.NFTYPE_LMF, NfStatus: models.NFSTATUS_REGISTERED,
		NfServices: []models.NFService{service},
	}
	p.SetPriority(priority)
	if lmfID != "" {
		p.LmfInfo = &models.LmfInfo{}
		p.LmfInfo.SetLmfId(lmfID)
	}
	p.DefaultNotificationSubscriptions = []models.DefaultNotificationSubscription{
		{
			NotificationType: models.NOTIFICATIONTYPE_N1_MESSAGES, CallbackUri: "http://lmf/n1",
			N1MessageClass: ptr(models.N1MESSAGECLASS_LPP),
		},
		{
			NotificationType: models.NOTIFICATIONTYPE_N2_INFORMATION, CallbackUri: "http://lmf/n2",
			N2InformationClass: ptr(models.N2INFORMATIONCLASS_NRPPA),
		},
	}
	return p
}

func ptr[T any](v T) *T { return &v }

func TestSelectLmfFrom(t *testing.T) {
	result := &models.SearchResult{NfInstances: []models.NFProfileDiscovery{
		lmfProfile("00000000-0000-4000-8000-0000000000aa", "LMF-A", 20, 8001),
		lmfProfile(testLmfID, "LMF-B", 10, 8002),
	}}
	lmf, err := SelectLmfFrom(result, "")
	if err != nil || lmf.InstanceID != testLmfID || lmf.ApiRoot != "http://10.0.0.9:8002" || lmf.ServiceInstanceID != "loc-1" {
		t.Fatalf("best priority LMF: %+v %v", lmf, err)
	}
	if lmf, err = SelectLmfFrom(result, "LMF-A"); err != nil || lmf.ApiRoot != "http://10.0.0.9:8001" {
		t.Fatalf("by LMF identification: %+v %v", lmf, err)
	}
	if lmf, err = SelectLmfFrom(result, testLmfID); err != nil || lmf.InstanceID != testLmfID {
		t.Fatalf("by NF instance ID: %+v %v", lmf, err)
	}
	if _, err = SelectLmfFrom(result, "LMF-Z"); !IsRequestedLmfNotAvailable(err) {
		t.Fatalf("unknown LMF ID: %v", err)
	}
}

// TS 29.518 clauses 5.2.2.3.5.3 and 5.2.2.3.6.3: callback URIs from the
// default notification subscriptions of the LMF profile.
func TestLmfNotifyURIs(t *testing.T) {
	orig := searchNFInstances
	t.Cleanup(func() {
		searchNFInstances = orig
		ForgetLmfProfile(testLmfID)
	})
	calls := 0
	searchNFInstances = func(_ context.Context, _ string, target, _ models.NFType,
		_ SearchNFInstancesRequestConfigurer,
	) (*models.SearchResult, error) {
		calls++
		if target != models.NFTYPE_LMF {
			t.Errorf("discovery of %s", target)
		}
		return &models.SearchResult{NfInstances: []models.NFProfileDiscovery{lmfProfile(testLmfID, "", 1, 8000)}}, nil
	}
	ForgetLmfProfile(testLmfID)

	if uri, err := LmfN1NotifyURI(context.Background(), testLmfID, "", models.N1MESSAGECLASS_LPP); err != nil || uri != "http://lmf/n1" {
		t.Fatalf("N1 URI %q %v", uri, err)
	}
	if uri, err := LmfN2NotifyURI(context.Background(), testLmfID, "", models.N2INFORMATIONCLASS_NRPPA); err != nil || uri != "http://lmf/n2" {
		t.Fatalf("N2 URI %q %v", uri, err)
	}
	if calls != 1 {
		t.Fatalf("NRF asked %d times, profile not cached", calls)
	}
	if _, err := LmfN1NotifyURI(context.Background(), testLmfID, "", models.N1MESSAGECLASS_LCS); err == nil {
		t.Fatal("URI found for a class the LMF did not subscribe")
	}
}

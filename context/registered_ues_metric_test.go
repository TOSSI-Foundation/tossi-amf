// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
)

// TestRegisteredUesPerSlice: a UE is counted under each S-NSSAI of the Allowed NSSAI of an access
// it is registered on, once even if both accesses allow it; a deregistered UE is not counted; a
// supported slice no UE uses is present with zero.
func TestRegisteredUesPerSlice(t *testing.T) {
	sd := func(s string) *string { return &s }
	sliceA := models.Snssai{Sst: 1, Sd: sd("0A0B01")}
	sliceB := models.Snssai{Sst: 1, Sd: sd("0a0b02")}
	sliceC := models.Snssai{Sst: 2}

	self := AMF_Self()
	amfContextMutex.Lock()
	saved := self.PlmnSupportList
	self.PlmnSupportList = []models.PlmnSnssai{{SNssaiList: []models.Snssai{sliceA, sliceB, sliceC}}}
	amfContextMutex.Unlock()
	t.Cleanup(func() {
		amfContextMutex.Lock()
		self.PlmnSupportList = saved
		amfContextMutex.Unlock()
	})

	newUe := func(supi string, registered bool, allowed map[models.AccessType][]models.Snssai) {
		ue := &AmfUe{}
		ue.init()
		self.AddAmfUeToUePool(ue, supi)
		t.Cleanup(func() { self.UePool.Delete(supi) })
		for access, slices := range allowed {
			for _, s := range slices {
				ue.AppendAllowedNssai(access, models.AllowedSnssai{AllowedSnssai: s})
			}
			if registered {
				ue.State[access].Set(Registered)
			}
		}
	}
	newUe("imsi-001010000077001", true, map[models.AccessType][]models.Snssai{
		models.ACCESSTYPE__3_GPP_ACCESS: {sliceA},
	})
	newUe("imsi-001010000077002", true, map[models.AccessType][]models.Snssai{
		models.ACCESSTYPE__3_GPP_ACCESS:    {sliceA, sliceB},
		models.ACCESSTYPE_NON_3_GPP_ACCESS: {sliceA},
	})
	newUe("imsi-001010000077003", false, map[models.AccessType][]models.Snssai{
		models.ACCESSTYPE__3_GPP_ACCESS: {sliceB},
	})

	got := self.RegisteredUesPerSlice()
	want := map[string]int{"1-0a0b01": 2, "1-0a0b02": 1, "2": 0}
	for label, n := range want {
		if got[label] != n {
			t.Errorf("snssai %q: %d UEs, want %d (all: %v)", label, got[label], n, got)
		}
		if _, ok := got[label]; !ok {
			t.Errorf("snssai %q missing from %v", label, got)
		}
	}
}

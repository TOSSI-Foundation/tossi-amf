// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package context

import "github.com/TOSSI-Foundation/Tossi-libs/openapi/models"

// StatusNumbers gives the AMF's numbers for its status line: the gNBs connected over NGAP, the UEs it holds a context
// for, and of those the ones registered and the ones connected (CM-CONNECTED) over 3GPP access. A UE busy in a
// procedure at that moment is counted in ues only: its lock is tried, never waited for.
func (context *AMFContext) StatusNumbers() []any {
	gnbs, ues, registered, connected := 0, 0, 0, 0
	context.AmfRanPool.Range(func(_, _ any) bool {
		gnbs++
		return true
	})
	context.UePool.Range(func(_, value any) bool {
		ue, ok := value.(*AmfUe)
		if !ok || ue == nil {
			return true
		}
		ues++
		if ue.Mutex.TryLock() {
			state := ue.State[models.ACCESSTYPE__3_GPP_ACCESS]
			_, cm := ue.RanUe[models.ACCESSTYPE__3_GPP_ACCESS]
			ue.Mutex.Unlock()
			if state != nil && state.Is(Registered) {
				registered++
			}
			if cm {
				connected++
			}
		}
		return true
	})
	return []any{"gnbs", gnbs, "ues", ues, "ues_registered", registered, "ues_connected", connected}
}

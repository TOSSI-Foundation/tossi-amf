// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"sync/atomic"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
)

// UeEventHook is told that a UE's state changed in a way an Namf_EventExposure event
// reports (TS 29.518 §5.3.2.4). The context and gmm packages raise these; the producer
// package, which owns the subscriptions and the Notify sender, installs the hook. It goes
// through here because producer imports gmm, so gmm cannot call into producer directly.
type UeEventHook func(ue *AmfUe, eventType models.AmfEventType)

var ueEventHook atomic.Pointer[UeEventHook]

// SetUeEventHook installs the hook ReportUeEvent calls; nil removes it.
func SetUeEventHook(hook UeEventHook) {
	if hook == nil {
		ueEventHook.Store(nil)
		return
	}
	ueEventHook.Store(&hook)
}

// ReportUeEvent passes a state change to the installed hook, if any. Callers must not hold
// ue.Mutex: the hook reads the UE through its locking accessors.
func ReportUeEvent(ue *AmfUe, eventType models.AmfEventType) {
	if hook := ueEventHook.Load(); hook != nil && ue != nil {
		(*hook)(ue, eventType)
	}
}

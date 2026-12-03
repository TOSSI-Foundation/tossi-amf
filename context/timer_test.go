// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"strings"
	"testing"
	"time"

	"github.com/bytedance/sonic"
)

// stops says whether t.Stop returns within a second.
func stops(t *Timer) bool {
	done := make(chan struct{})
	go func() { t.Stop(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(time.Second):
		return false
	}
}

// An empty Timer is what a UE document stored before 11-10 gave back for a running NAS timer. Stopping it used to
// send on its nil done channel and block the UE's event goroutine forever: no later message for that UE was handled.
func TestStoppingAnEmptyOrNilTimerReturns(t *testing.T) {
	if !stops(&Timer{}) {
		t.Fatal("Stop on an empty Timer blocked")
	}
	var none *Timer
	if !stops(none) {
		t.Fatal("Stop on a nil Timer blocked")
	}
}

// Stop ends the expiries, and a second Stop (the old one panicked: send on a closed channel) is harmless.
func TestStopEndsExpiriesAndMayBeRepeated(t *testing.T) {
	fired := make(chan int32, 100)
	tm := NewTimer(5*time.Millisecond, 100, func(n int32) { fired <- n }, func() {})
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("the timer never expired")
	}
	if !stops(tm) || !stops(tm) {
		t.Fatal("Stop blocked")
	}
	time.Sleep(20 * time.Millisecond) // an expiry already in flight may still land
	for len(fired) > 0 {
		<-fired
	}
	time.Sleep(30 * time.Millisecond)
	if n := len(fired); n != 0 {
		t.Fatalf("%d expiries after Stop", n)
	}
}

// A callback may stop its own timer (the retransmission callbacks do) without deadlocking.
func TestATimerMayBeStoppedFromItsOwnCallback(t *testing.T) {
	stop := make(chan *Timer, 1)
	returned := make(chan struct{})
	tm := NewTimer(5*time.Millisecond, 100, func(int32) {
		if self := <-stop; self != nil {
			self.Stop()
			close(returned)
		}
	}, func() {})
	stop <- tm
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("Stop from the timer's own callback blocked")
	}
}

// The NAS timers are not stored with the UE, and a document that still has them (written before the fix) gives
// nil timers back, not empty ones.
func TestStoredUEContextCarriesNoTimers(t *testing.T) {
	ue := &AmfUe{}
	ue.init()
	ue.Supi = testSupi
	ue.T3513 = NewTimer(time.Hour, 1, func(int32) {}, func() {})
	ue.T3560 = NewTimer(time.Hour, 1, func(int32) {}, func() {})
	defer ue.T3513.Stop()
	defer ue.T3560.Stop()

	b, err := sonic.Marshal(ue)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"t3513Value", "t3565Value", "t3560Value", "t3550Value", "t3522Value"} {
		if strings.Contains(string(b), name) {
			t.Fatalf("stored context has %s: %s", name, b)
		}
	}

	old := `{"supi":"` + testSupi + `","t3513Value":{},"t3560Value":{},"t3550Value":{},"t3565Value":{},"t3522Value":{}}`
	back := &AmfUe{}
	if err := sonic.Unmarshal([]byte(old), back); err != nil {
		t.Fatal(err)
	}
	if back.T3513 != nil || back.T3560 != nil || back.T3550 != nil || back.T3565 != nil || back.T3522 != nil {
		t.Fatalf("timers read back from an old document: %+v %+v %+v %+v %+v", back.T3513, back.T3560, back.T3550, back.T3565, back.T3522)
	}
}

// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package context

import (
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

// Timer can be used for retransmission, it will manage retry times automatically
type Timer struct {
	ticker        *time.Ticker
	expireTimes   int32         // accessed atomically
	maxRetryTimes int32         // accessed atomically
	done          chan struct{} // closed by Stop: the timer's goroutine returns
	stopOnce      sync.Once
}

// NewTimer will return a Timer struct and create a goroutine. Then it calls expiredFunc every time interval d until
// the user call Stop(). the number of expire event is be recorded when the timer is active. When the number of expire
// event is > maxRetryTimes, then the timer will call cancelFunc and turns off itself. Whether expiredFunc pass a
// parameter expireTimes to tell the user that the current expireTimes.
func NewTimer(d time.Duration, maxRetryTimes int,
	expiredFunc func(expireTimes int32),
	cancelFunc func(),
) *Timer {
	t := &Timer{}
	atomic.StoreInt32(&t.expireTimes, 0)
	atomic.StoreInt32(&t.maxRetryTimes, int32(maxRetryTimes))
	t.done = make(chan struct{})
	t.ticker = time.NewTicker(d)

	go func(ticker *time.Ticker) {
		defer ticker.Stop()
		// A callback that fires for a UE released in the meantime must not take the AMF down.
		defer func() {
			if r := recover(); r != nil {
				logger.ContextLog.Errorw("Recovered from panic in timer callback", "r", tossilog.Text(r), "stack", debug.Stack())
			}
		}()

		for {
			select {
			case <-t.done:
				return
			case <-ticker.C:
				atomic.AddInt32(&t.expireTimes, 1)
				if t.ExpireTimes() > t.MaxRetryTimes() {
					cancelFunc()
					return
				} else {
					expiredFunc(t.ExpireTimes())
				}
			}
		}
	}(t.ticker)

	return t
}

// MaxRetryTimes return the max retry times of the timer
func (t *Timer) MaxRetryTimes() int32 {
	return atomic.LoadInt32(&t.maxRetryTimes)
}

// ExpireTimes return the current expire times of the timer
func (t *Timer) ExpireTimes() int32 {
	return atomic.LoadInt32(&t.expireTimes)
}

// Stop turns off the timer: after Stop, no more timeout event is triggered. It never blocks and may be called any
// number of times, from any goroutine, the timer's own callbacks included. A Timer that was never started (nil, or
// an empty one such as a UE document from before timers stopped being stored) has nothing to stop.
func (t *Timer) Stop() {
	if t == nil || t.done == nil {
		return
	}
	t.stopOnce.Do(func() { close(t.done) })
}

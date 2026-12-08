// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// TestDroppedReportLogHasNoSubscriber: when a subscription's queue is full, the dropped report is
// logged with the subscription, the event type and a count, never with the SUPI, GPSI or any
// other subscriber identifier (synthetic identifiers used as sentinels).
func TestDroppedReportLogHasNoSubscriber(t *testing.T) {
	core, logs := observer.New(zapcore.DebugLevel)
	saved := logger.EeLog
	logger.EeLog = zap.New(core).Sugar()
	t.Cleanup(func() { logger.EeLog = saved })
	savedSize := eventNotifyQueueSize
	eventNotifyQueueSize = 0 // the stuck consumer's sender takes at most one report: the rest are dropped
	t.Cleanup(func() { eventNotifyQueueSize = savedSize })

	// The sender of the subscription logs through logger.EeLog until it returns: the cleanups run
	// in reverse order, so this wait (registered here) runs after the subscription is deleted and
	// the sink released (registered below), and before logger.EeLog is restored (registered above).
	var sender *subscriptionNotifier
	t.Cleanup(func() {
		if sender != nil {
			<-sender.stopped
		}
	})
	stuck := newNotifySink(t)
	stuck.hold = make(chan struct{})
	t.Cleanup(func() { close(stuck.hold) })
	id := subscribe(t, stuck, "corr-privacy-1", []models.AmfEventType{models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT},
		subscribeOpts{anyUe: true})
	notifier.mu.Lock()
	sender = notifier.subscriptions[id]
	notifier.mu.Unlock()

	const supiDigits = "001019876543210" // sentinel
	var sentinels []string
	for i := 0; i < 4; i++ {
		supi := fmt.Sprintf("imsi-%s%d", supiDigits[:14], i)
		ue := pooledUe(t, supi)
		ue.Gpsi = fmt.Sprintf("msisdn-9198765432%d", i)
		sentinels = append(sentinels, supi, supi[len("imsi-"):], ue.Gpsi, ue.Gpsi[len("msisdn-"):])
		setRegistered(ue, true)
	}

	deadline := time.Now().Add(5 * time.Second)
	for logs.FilterMessageSnippet("dropped").Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	dropped := logs.FilterMessageSnippet("dropped").All()
	if len(dropped) == 0 {
		t.Fatal("no dropped-report log: the queue never filled")
	}
	if !strings.Contains(dropped[0].Message, string(models.AMFEVENTTYPE_REGISTRATION_STATE_REPORT)) ||
		!strings.Contains(dropped[0].Message, "dropped so far") {
		t.Errorf("drop log lacks the event type or the count: %q", dropped[0].Message)
	}
	for _, e := range logs.All() {
		text := e.Message
		for _, f := range e.Context {
			text += " " + f.Key + "=" + f.String + fmt.Sprint(f.Interface)
		}
		for _, s := range sentinels {
			if strings.Contains(text, s) {
				t.Errorf("log entry contains the subscriber identifier %q: %q", s, text)
			}
		}
	}
}

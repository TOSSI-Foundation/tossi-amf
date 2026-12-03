// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package message

import (
	"bytes"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/nas"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/util/fsm"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/factory"
	"go.uber.org/zap"
)

// The 5GS registration result octet (TS 24.501 9.11.3.6) carries "SMS allowed" in bit 4. A phone set up for SMS over
// NAS reads it to decide whether it may send at all, so the bit must follow ue.SmsAllowed: 3GPP access alone is
// 0x01 without SMS and 0x09 with it. The accept is decoded from its plain encoding.
func TestRegistrationAcceptSmsAllowedBit(t *testing.T) {
	if factory.AmfConfig.Configuration == nil {
		factory.AmfConfig.Configuration = &factory.Configuration{}
		t.Cleanup(func() { factory.AmfConfig.Configuration = nil })
	}

	for _, tc := range []struct {
		name       string
		smsAllowed bool
		want       uint8
	}{
		{"SMS not allowed", false, 0x01},
		{"SMS allowed", true, 0x09},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue := &context.AmfUe{
				NASLog:     zap.NewNop().Sugar(),
				GmmLog:     zap.NewNop().Sugar(),
				State:      make(map[models.AccessType]*fsm.State),
				SmsAllowed: tc.smsAllowed,
			}
			ue.State[models.ACCESSTYPE__3_GPP_ACCESS] = fsm.NewState(context.Registered)
			ue.State[models.ACCESSTYPE_NON_3_GPP_ACCESS] = fsm.NewState(context.Deregistered)

			pdu, err := BuildRegistrationAccept(ue, models.ACCESSTYPE__3_GPP_ACCESS, nil, nil, nil, nil)
			if err != nil {
				t.Fatalf("BuildRegistrationAccept: %v", err)
			}

			// 7E 00 42, then the mandatory LV 5GS registration result.
			if len(pdu) < 5 || !bytes.Equal(pdu[3:5], []byte{0x01, tc.want}) {
				t.Fatalf("registration result on the wire = % x, want 01 %02x", pdu[3:min(len(pdu), 5)], tc.want)
			}

			m := nas.NewMessage()
			if err = m.PlainNasDecode(&pdu); err != nil {
				t.Fatalf("decode the accept: %v", err)
			}
			if m.RegistrationAccept == nil {
				t.Fatal("decoded message is not a registration accept")
			}
			if got := m.RegistrationAccept.RegistrationResult5GS.GetSMSAllowed(); got != boolBit(tc.smsAllowed) {
				t.Fatalf("SMS allowed = %d, want %d", got, boolBit(tc.smsAllowed))
			}
		})
	}
}

func boolBit(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

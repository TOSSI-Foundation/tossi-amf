// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package gmm

import (
	"bytes"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasType"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

const testLmfID = "5c4e1f4a-0b9e-4b6e-9a43-2a0c1f6d7e11"

func ulLpp(routing string, lpp []byte) *nasMessage.ULNASTransport {
	ul := nasMessage.NewULNASTransport(0)
	ul.SetPayloadContainerType(nasMessage.PayloadContainerTypeLPP)
	ul.PayloadContainer.SetLen(uint16(len(lpp)))
	ul.SetPayloadContainerContents(lpp)
	if routing != "" {
		ul.AdditionalInformation = nasType.NewAdditionalInformation(nasMessage.ULNASTransportAdditionalInformationType)
		ul.AdditionalInformation.SetLen(uint8(len(routing)))
		ul.SetAdditionalInformationValue([]byte(routing))
	}
	return ul
}

type lppCall struct {
	session *context.LcsSession
	lpp     []byte
}

func captureLppNotify(t *testing.T) *[]lppCall {
	calls := &[]lppCall{}
	orig := sendLppN1MessageNotify
	sendLppN1MessageNotify = func(_ *context.AmfUe, s *context.LcsSession, lpp []byte) {
		*calls = append(*calls, lppCall{s, lpp})
	}
	t.Cleanup(func() { sendLppN1MessageNotify = orig })
	return calls
}

// TS 24.501 clause 5.4.5.2.3 case c: forward to the LMF of the routing
// information.
func TestUplinkLPPForwardedToLmfOfRoutingInformation(t *testing.T) {
	self := context.AMF_Self()
	ue := &context.AmfUe{Supi: "imsi-001010000000201", GmmLog: logger.GmmLog}
	self.StoreLcsSession("corr-ul", testLmfID, "", ue.Supi)
	t.Cleanup(func() { self.RemoveLcsSessionsForUe(ue.Supi) })
	calls := captureLppNotify(t)

	lpp := []byte{0x92, 0x2b, 0x01}
	if err := transportLPPMessage(ue, ulLpp("corr-ul", lpp)); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || (*calls)[0].session.LmfInstanceID != testLmfID || !bytes.Equal((*calls)[0].lpp, lpp) {
		t.Fatalf("notify calls = %+v", *calls)
	}
}

// TS 24.501 clause 5.4.5.2.5 case c: abort without usable routing
// information.
func TestUplinkLPPAbortedWithoutUsableRouting(t *testing.T) {
	self := context.AMF_Self()
	ue := &context.AmfUe{Supi: "imsi-001010000000202", GmmLog: logger.GmmLog}
	self.StoreLcsSession("corr-other-ue", testLmfID, "", "imsi-001010000000299")
	t.Cleanup(func() {
		self.RemoveLcsSessionsForUe(ue.Supi)
		self.RemoveLcsSessionsForUe("imsi-001010000000299")
	})
	calls := captureLppNotify(t)

	for name, ul := range map[string]*nasMessage.ULNASTransport{
		"no additional information": ulLpp("", []byte{1}),
		"unknown routing":           ulLpp("corr-unknown", []byte{1}),
		"routing of another UE":     ulLpp("corr-other-ue", []byte{1}),
	} {
		if err := transportLPPMessage(ue, ul); err == nil {
			t.Errorf("%s: forwarded", name)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("%d notifications sent", len(*calls))
	}
}

// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package message

import (
	"bytes"
	"strings"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/nas"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

// TS 24.501 clause 5.4.5.3.1 case c: the DL NAS TRANSPORT for LPP carries
// the LCS correlation ID in the Additional information IE.
func TestBuildDLNASTransportLPPCarriesCorrelationID(t *testing.T) {
	ue := &context.AmfUe{NASLog: logger.NasLog, GmmLog: logger.GmmLog}
	lpp := []byte{0x92, 0x00, 0x10, 0x20}

	pkt, err := BuildDLNASTransportLPP(ue, models.ACCESSTYPE__3_GPP_ACCESS, lpp, "corr-77")
	if err != nil {
		t.Fatal(err)
	}
	m := nas.NewMessage()
	if err := m.PlainNasDecode(&pkt); err != nil {
		t.Fatalf("decode: %v", err)
	}
	dl := m.DLNASTransport
	if dl == nil {
		t.Fatal("not a DL NAS TRANSPORT")
	}
	if dl.GetPayloadContainerType() != nasMessage.PayloadContainerTypeLPP {
		t.Fatalf("payload container type %d", dl.GetPayloadContainerType())
	}
	if !bytes.Equal(dl.GetPayloadContainerContents(), lpp) {
		t.Fatal("LPP payload changed")
	}
	if dl.AdditionalInformation == nil ||
		string(dl.GetAdditionalInformationValue()) != "corr-77" {
		t.Fatal("Additional information does not hold the correlation ID")
	}
	if dl.PduSessionID2Value != nil {
		t.Fatal("PDU session ID must be absent for LPP")
	}
}

func TestBuildDLNASTransportLPPCorrelationIDLength(t *testing.T) {
	ue := &context.AmfUe{NASLog: logger.NasLog, GmmLog: logger.GmmLog}
	if _, err := BuildDLNASTransportLPP(ue, models.ACCESSTYPE__3_GPP_ACCESS, []byte{1}, ""); err == nil {
		t.Fatal("empty correlation ID accepted")
	}
	if _, err := BuildDLNASTransportLPP(ue, models.ACCESSTYPE__3_GPP_ACCESS, []byte{1}, strings.Repeat("x", 256)); err == nil {
		t.Fatal("256 octet correlation ID accepted")
	}
	if _, err := BuildDLNASTransportLPP(ue, models.ACCESSTYPE__3_GPP_ACCESS, []byte{1}, strings.Repeat("x", 255)); err != nil {
		t.Fatalf("255 octet correlation ID refused: %v", err)
	}
}

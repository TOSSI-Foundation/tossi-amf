// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package message

import (
	"bytes"
	"encoding/hex"
	"os"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/ngap"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/tossi-amf/context"
)

var (
	testRoutingID = []byte{0x5c, 0x4e, 0x1f, 0x4a, 0x0b, 0x9e, 0x4b, 0x6e, 0x9a, 0x43, 0x2a, 0x0c, 0x1f, 0x6d, 0x7e, 0x11}
	// NRPPa E-CID Measurement Initiation Request shaped bytes; the AMF does
	// not interpret NRPPa (TS 38.413 clause 9.3.3.14).
	testNrppaPdu = []byte{0x00, 0x02, 0x00, 0x0d, 0x00, 0x00, 0x03, 0x00, 0x0a, 0x00, 0x01, 0x00}
)

// TS 38.413 clause 9.2.9.1: message criticality ignore, every IE reject.
func TestBuildDownlinkUEAssociatedNRPPaTransport(t *testing.T) {
	ue := &context.RanUe{AmfUeNgapId: 7, RanUeNgapId: 9}
	pkt, err := BuildDownlinkUEAssociatedNRPPaTransport(ue, testRoutingID, testNrppaPdu)
	if err != nil {
		t.Fatal(err)
	}
	dumpForWireshark(t, "dl-ue-nrppa", pkt)

	pdu, err := ngap.Decoder(pkt)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	im := pdu.InitiatingMessage
	if im.ProcedureCode.Value != ngapType.ProcedureCodeDownlinkUEAssociatedNRPPaTransport ||
		im.Criticality.Value != ngapType.CriticalityPresentIgnore {
		t.Fatalf("procedure %d criticality %d", im.ProcedureCode.Value, im.Criticality.Value)
	}
	msg := im.Value.DownlinkUEAssociatedNRPPaTransport
	if msg == nil || len(msg.ProtocolIEs.List) != 4 {
		t.Fatal("expected 4 IEs")
	}
	for _, ie := range msg.ProtocolIEs.List {
		if ie.Criticality.Value != ngapType.CriticalityPresentReject {
			t.Errorf("IE %d criticality %d, want reject", ie.Id.Value, ie.Criticality.Value)
		}
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			if ie.Value.AMFUENGAPID.Value != 7 {
				t.Error("AMF UE NGAP ID")
			}
		case ngapType.ProtocolIEIDRANUENGAPID:
			if ie.Value.RANUENGAPID.Value != 9 {
				t.Error("RAN UE NGAP ID")
			}
		case ngapType.ProtocolIEIDRoutingID:
			if !bytes.Equal(ie.Value.RoutingID.Value, testRoutingID) {
				t.Error("Routing ID")
			}
		case ngapType.ProtocolIEIDNRPPaPDU:
			if !bytes.Equal(ie.Value.NRPPaPDU.Value, testNrppaPdu) {
				t.Error("NRPPa-PDU")
			}
		default:
			t.Errorf("unexpected IE %d", ie.Id.Value)
		}
	}
}

// TS 38.413 clause 9.2.9.3.
func TestBuildDownlinkNonUEAssociatedNRPPaTransport(t *testing.T) {
	pkt, err := BuildDownlinkNonUEAssociatedNRPPaTransport(testRoutingID, testNrppaPdu)
	if err != nil {
		t.Fatal(err)
	}
	dumpForWireshark(t, "dl-non-ue-nrppa", pkt)

	pdu, err := ngap.Decoder(pkt)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	im := pdu.InitiatingMessage
	if im.ProcedureCode.Value != ngapType.ProcedureCodeDownlinkNonUEAssociatedNRPPaTransport ||
		im.Criticality.Value != ngapType.CriticalityPresentIgnore {
		t.Fatalf("procedure %d criticality %d", im.ProcedureCode.Value, im.Criticality.Value)
	}
	ies := im.Value.DownlinkNonUEAssociatedNRPPaTransport.ProtocolIEs.List
	if len(ies) != 2 || !bytes.Equal(ies[0].Value.RoutingID.Value, testRoutingID) ||
		!bytes.Equal(ies[1].Value.NRPPaPDU.Value, testNrppaPdu) {
		t.Fatal("Routing ID and NRPPa-PDU not carried")
	}
}

func TestBuildNRPPaTransportRejectsMissingIEs(t *testing.T) {
	if _, err := BuildDownlinkNonUEAssociatedNRPPaTransport(nil, testNrppaPdu); err == nil {
		t.Fatal("missing Routing ID accepted")
	}
	if _, err := BuildDownlinkUEAssociatedNRPPaTransport(&context.RanUe{}, testRoutingID, nil); err == nil {
		t.Fatal("missing NRPPa-PDU accepted")
	}
}

// dumpForWireshark writes the PDU as hex when NGAP_HEX_DIR is set, so the
// encoding can be checked with an independent dissector (tshark).
func dumpForWireshark(t *testing.T, name string, pkt []byte) {
	dir := os.Getenv("NGAP_HEX_DIR")
	if dir == "" {
		return
	}
	if err := os.WriteFile(dir+"/"+name+".hex", []byte(hex.EncodeToString(pkt)), 0o644); err != nil {
		t.Fatal(err)
	}
}

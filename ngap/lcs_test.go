// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package ngap

import (
	"bytes"
	"testing"

	"github.com/TOSSI-Foundation/Tossi-libs/ngap"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

const testLmfID = "5c4e1f4a-0b9e-4b6e-9a43-2a0c1f6d7e11"

// uplinkUEAssociatedNRPPa encodes and decodes the message of TS 38.413
// clause 9.2.9.2, so the handler sees what the wire would give it.
func uplinkUEAssociatedNRPPa(t *testing.T, amfUeNgapID, ranUeNgapID int64, routingID, nrppaPdu []byte) *ngapType.NGAPPDU {
	t.Helper()
	var pdu ngapType.NGAPPDU
	pdu.Present = ngapType.NGAPPDUPresentInitiatingMessage
	pdu.InitiatingMessage = &ngapType.InitiatingMessage{}
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodeUplinkUEAssociatedNRPPaTransport
	im.Criticality.Value = ngapType.CriticalityPresentIgnore
	im.Value.Present = ngapType.InitiatingMessagePresentUplinkUEAssociatedNRPPaTransport
	im.Value.UplinkUEAssociatedNRPPaTransport = &ngapType.UplinkUEAssociatedNRPPaTransport{}
	ies := &im.Value.UplinkUEAssociatedNRPPaTransport.ProtocolIEs
	add := func(id int64, present int, set func(*ngapType.UplinkUEAssociatedNRPPaTransportIEsValue)) {
		ie := ngapType.UplinkUEAssociatedNRPPaTransportIEs{}
		ie.Id.Value = id
		ie.Criticality.Value = ngapType.CriticalityPresentReject
		ie.Value.Present = present
		set(&ie.Value)
		ies.List = append(ies.List, ie)
	}
	add(ngapType.ProtocolIEIDAMFUENGAPID, ngapType.UplinkUEAssociatedNRPPaTransportIEsPresentAMFUENGAPID,
		func(v *ngapType.UplinkUEAssociatedNRPPaTransportIEsValue) {
			v.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeNgapID}
		})
	add(ngapType.ProtocolIEIDRANUENGAPID, ngapType.UplinkUEAssociatedNRPPaTransportIEsPresentRANUENGAPID,
		func(v *ngapType.UplinkUEAssociatedNRPPaTransportIEsValue) {
			v.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeNgapID}
		})
	add(ngapType.ProtocolIEIDRoutingID, ngapType.UplinkUEAssociatedNRPPaTransportIEsPresentRoutingID,
		func(v *ngapType.UplinkUEAssociatedNRPPaTransportIEsValue) {
			v.RoutingID = &ngapType.RoutingID{Value: routingID}
		})
	add(ngapType.ProtocolIEIDNRPPaPDU, ngapType.UplinkUEAssociatedNRPPaTransportIEsPresentNRPPaPDU,
		func(v *ngapType.UplinkUEAssociatedNRPPaTransportIEsValue) {
			v.NRPPaPDU = &ngapType.NRPPaPDU{Value: nrppaPdu}
		})

	b, err := ngap.Encoder(pdu)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ngap.Decoder(b)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func mustRoutingID(t *testing.T, nfInstanceID string) []byte {
	t.Helper()
	routingID, err := context.RoutingIDFromNfInstanceID(nfInstanceID)
	if err != nil {
		t.Fatal(err)
	}
	return routingID
}

type n2Call struct {
	session *context.LcsSession
	ran     *models.GlobalRanNodeId
	pdu     []byte
}

func TestUplinkUEAssociatedNRPPaForwardedToLmf(t *testing.T) {
	self := context.AMF_Self()
	gnb := models.GlobalRanNodeId{
		PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"},
		GNbId:  &models.GNbId{BitLength: 22, GNBValue: "0000D1"},
	}
	ran := context.NewAmfRanDefault()
	ran.AnType = models.ACCESSTYPE__3_GPP_ACCESS
	ran.RanId = &gnb
	ranUe, err := ran.NewRanUe(801)
	if err != nil {
		t.Fatal(err)
	}
	ranUe.Log = logger.NgapLog
	amfUe := &context.AmfUe{Supi: "imsi-001010000000501", RanUe: map[models.AccessType]*context.RanUe{}}
	ranUe.AmfUe = amfUe
	self.StoreLcsSession("corr-501", testLmfID, "", amfUe.Supi)
	t.Cleanup(func() {
		self.RemoveLcsSessionsForUe(amfUe.Supi)
		if err := ranUe.Remove(); err != nil {
			t.Errorf("cleanup RanUe: %v", err)
		}
	})

	var calls []n2Call
	orig := sendNrppaN2InfoNotify
	sendNrppaN2InfoNotify = func(_ *context.AmfUe, s *context.LcsSession, r *models.GlobalRanNodeId, pdu []byte) {
		calls = append(calls, n2Call{s, r, pdu})
	}
	t.Cleanup(func() { sendNrppaN2InfoNotify = orig })

	routingID := mustRoutingID(t, testLmfID)
	nrppaPdu := []byte{0x00, 0x04, 0x40, 0x01}
	HandleUplinkUEAssociatedNRPPATransport(ran, uplinkUEAssociatedNRPPa(t, ranUe.AmfUeNgapId, 801, routingID, nrppaPdu))

	if len(calls) != 1 || calls[0].session.CorrelationID != "corr-501" || calls[0].ran != &gnb ||
		!bytes.Equal(calls[0].pdu, nrppaPdu) {
		t.Fatalf("notify calls = %+v", calls)
	}

	// TS 38.413 clause 8.10.4: an unknown Routing ID for the UE is ignored.
	otherLmf := mustRoutingID(t, "00000000-0000-4000-8000-000000000001")
	HandleUplinkUEAssociatedNRPPATransport(ran, uplinkUEAssociatedNRPPa(t, ranUe.AmfUeNgapId, 801, otherLmf, nrppaPdu))
	HandleUplinkUEAssociatedNRPPATransport(ran, uplinkUEAssociatedNRPPa(t, ranUe.AmfUeNgapId, 801, []byte{1, 2}, nrppaPdu))
	if len(calls) != 1 {
		t.Fatalf("%d notifications after unknown Routing IDs, want 1", len(calls))
	}
}

func TestUplinkNonUEAssociatedNRPPaForwardedToLmf(t *testing.T) {
	gnb := models.GlobalRanNodeId{
		PlmnId: models.PlmnId{Mcc: "001", Mnc: "01"},
		GNbId:  &models.GNbId{BitLength: 22, GNBValue: "0000D2"},
	}
	ran := context.NewAmfRanDefault()
	ran.RanId = &gnb

	var gotLmf string
	var gotPdu []byte
	orig := sendNrppaNonUeN2InfoNotify
	sendNrppaNonUeN2InfoNotify = func(lmfID string, _ *models.GlobalRanNodeId, pdu []byte) { gotLmf, gotPdu = lmfID, pdu }
	t.Cleanup(func() { sendNrppaNonUeN2InfoNotify = orig })

	routingID := mustRoutingID(t, testLmfID)
	var pdu ngapType.NGAPPDU
	pdu.Present = ngapType.NGAPPDUPresentInitiatingMessage
	pdu.InitiatingMessage = &ngapType.InitiatingMessage{}
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodeUplinkNonUEAssociatedNRPPaTransport
	im.Criticality.Value = ngapType.CriticalityPresentIgnore
	im.Value.Present = ngapType.InitiatingMessagePresentUplinkNonUEAssociatedNRPPaTransport
	im.Value.UplinkNonUEAssociatedNRPPaTransport = &ngapType.UplinkNonUEAssociatedNRPPaTransport{}
	ies := &im.Value.UplinkNonUEAssociatedNRPPaTransport.ProtocolIEs
	ie := ngapType.UplinkNonUEAssociatedNRPPaTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRoutingID
	ie.Value.Present = ngapType.UplinkNonUEAssociatedNRPPaTransportIEsPresentRoutingID
	ie.Value.RoutingID = &ngapType.RoutingID{Value: routingID}
	ies.List = append(ies.List, ie)
	ie = ngapType.UplinkNonUEAssociatedNRPPaTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDNRPPaPDU
	ie.Value.Present = ngapType.UplinkNonUEAssociatedNRPPaTransportIEsPresentNRPPaPDU
	ie.Value.NRPPaPDU = &ngapType.NRPPaPDU{Value: []byte{0x20, 0x09}}
	ies.List = append(ies.List, ie)
	b, err := ngap.Encoder(pdu)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ngap.Decoder(b)
	if err != nil {
		t.Fatal(err)
	}

	HandleUplinkNonUEAssociatedNRPPATransport(ran, decoded)
	if gotLmf != testLmfID || !bytes.Equal(gotPdu, []byte{0x20, 0x09}) {
		t.Fatalf("forwarded to %q pdu %x", gotLmf, gotPdu)
	}
}

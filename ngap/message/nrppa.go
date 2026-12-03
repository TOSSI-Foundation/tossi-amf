// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package message

import (
	"fmt"

	"github.com/TOSSI-Foundation/Tossi-libs/ngap"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

// BuildDownlinkUEAssociatedNRPPaTransport builds the message of TS 38.413
// clause 9.2.9.1.
func BuildDownlinkUEAssociatedNRPPaTransport(ue *context.RanUe, routingID, nrppaPdu []byte) ([]byte, error) {
	if len(routingID) == 0 || len(nrppaPdu) == 0 {
		return nil, fmt.Errorf("routing id and NRPPa PDU are mandatory")
	}
	var pdu ngapType.NGAPPDU
	pdu.Present = ngapType.NGAPPDUPresentInitiatingMessage
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)

	initiatingMessage := pdu.InitiatingMessage
	initiatingMessage.ProcedureCode.Value = ngapType.ProcedureCodeDownlinkUEAssociatedNRPPaTransport
	initiatingMessage.Criticality.Value = ngapType.CriticalityPresentIgnore
	initiatingMessage.Value.Present = ngapType.InitiatingMessagePresentDownlinkUEAssociatedNRPPaTransport
	initiatingMessage.Value.DownlinkUEAssociatedNRPPaTransport = new(ngapType.DownlinkUEAssociatedNRPPaTransport)

	ies := &initiatingMessage.Value.DownlinkUEAssociatedNRPPaTransport.ProtocolIEs

	ie := ngapType.DownlinkUEAssociatedNRPPaTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.DownlinkUEAssociatedNRPPaTransportIEsPresentAMFUENGAPID
	ie.Value.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: ue.AmfUeNgapId}
	ies.List = append(ies.List, ie)

	ie = ngapType.DownlinkUEAssociatedNRPPaTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.DownlinkUEAssociatedNRPPaTransportIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ue.RanUeNgapId}
	ies.List = append(ies.List, ie)

	ie = ngapType.DownlinkUEAssociatedNRPPaTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRoutingID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.DownlinkUEAssociatedNRPPaTransportIEsPresentRoutingID
	ie.Value.RoutingID = &ngapType.RoutingID{Value: routingID}
	ies.List = append(ies.List, ie)

	ie = ngapType.DownlinkUEAssociatedNRPPaTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDNRPPaPDU
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.DownlinkUEAssociatedNRPPaTransportIEsPresentNRPPaPDU
	ie.Value.NRPPaPDU = &ngapType.NRPPaPDU{Value: nrppaPdu}
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// BuildDownlinkNonUEAssociatedNRPPaTransport builds the message of TS 38.413
// clause 9.2.9.3.
func BuildDownlinkNonUEAssociatedNRPPaTransport(routingID, nrppaPdu []byte) ([]byte, error) {
	if len(routingID) == 0 || len(nrppaPdu) == 0 {
		return nil, fmt.Errorf("routing id and NRPPa PDU are mandatory")
	}
	var pdu ngapType.NGAPPDU
	pdu.Present = ngapType.NGAPPDUPresentInitiatingMessage
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)

	initiatingMessage := pdu.InitiatingMessage
	initiatingMessage.ProcedureCode.Value = ngapType.ProcedureCodeDownlinkNonUEAssociatedNRPPaTransport
	initiatingMessage.Criticality.Value = ngapType.CriticalityPresentIgnore
	initiatingMessage.Value.Present = ngapType.InitiatingMessagePresentDownlinkNonUEAssociatedNRPPaTransport
	initiatingMessage.Value.DownlinkNonUEAssociatedNRPPaTransport = new(ngapType.DownlinkNonUEAssociatedNRPPaTransport)

	ies := &initiatingMessage.Value.DownlinkNonUEAssociatedNRPPaTransport.ProtocolIEs

	ie := ngapType.DownlinkNonUEAssociatedNRPPaTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRoutingID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.DownlinkNonUEAssociatedNRPPaTransportIEsPresentRoutingID
	ie.Value.RoutingID = &ngapType.RoutingID{Value: routingID}
	ies.List = append(ies.List, ie)

	ie = ngapType.DownlinkNonUEAssociatedNRPPaTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDNRPPaPDU
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.DownlinkNonUEAssociatedNRPPaTransportIEsPresentNRPPaPDU
	ie.Value.NRPPaPDU = &ngapType.NRPPaPDU{Value: nrppaPdu}
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// SendDownlinkUEAssociatedNRPPaTransport sends an NRPPa PDU from an LMF to the
// UE's serving NG-RAN node (TS 38.413 clause 8.10.2.1).
func SendDownlinkUEAssociatedNRPPaTransport(ue *context.RanUe, routingID, nrppaPdu []byte) error {
	if ue == nil {
		return fmt.Errorf("RanUe is nil")
	}
	ue.Log.Infow("Downlink UE associated NRPPa transport sent")
	pkt, err := BuildDownlinkUEAssociatedNRPPaTransport(ue, routingID, nrppaPdu)
	if err != nil {
		return fmt.Errorf("build DownlinkUEAssociatedNRPPaTransport: %w", err)
	}
	SendToRanUe(ue, pkt)
	return nil
}

// SendDownlinkNonUEAssociatedNRPPaTransport sends an NRPPa PDU from an LMF to
// an NG-RAN node (TS 38.413 clause 8.10.2.3).
func SendDownlinkNonUEAssociatedNRPPaTransport(ran *context.AmfRan, routingID, nrppaPdu []byte) error {
	if ran == nil {
		return fmt.Errorf("AmfRan is nil")
	}
	logger.NgapLog.Infow("Downlink non UE associated NRPPa transport sent", "gnb_id", ran.GnbId)
	pkt, err := BuildDownlinkNonUEAssociatedNRPPaTransport(routingID, nrppaPdu)
	if err != nil {
		return fmt.Errorf("build DownlinkNonUEAssociatedNRPPaTransport: %w", err)
	}
	SendToRan(ran, pkt)
	return nil
}

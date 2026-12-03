// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package ngap

import (
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/producer/callback"
)

// Function variables so tests can observe the delivery.
var (
	sendNrppaN2InfoNotify      = callback.SendNrppaN2InfoNotify
	sendNrppaNonUeN2InfoNotify = callback.SendNrppaNonUeN2InfoNotify
)

// forwardUplinkUEAssociatedNRPPa sends an uplink UE associated NRPPa PDU to
// the LMF named by the Routing ID (TS 23.273 clause 6.11.2 step 6). A Routing
// ID that is unknown for the UE is ignored (TS 38.413 clause 8.10.4).
func forwardUplinkUEAssociatedNRPPa(ran *context.AmfRan, ranUe *context.RanUe, routingID, nrppaPdu []byte) {
	lmfID, err := context.NfInstanceIDFromRoutingID(routingID)
	if err != nil {
		ran.Log.Warnw("Uplink UE associated NRPPa ignored", "error", err)
		return
	}
	amfUe := ranUe.AmfUe
	if amfUe == nil {
		ran.Log.Warnw("Uplink UE associated NRPPa ignored", "reason", "no AMF UE context")
		return
	}
	session, ok := context.AMF_Self().LcsSessionForUeAndLmf(amfUe.Supi, lmfID)
	if !ok {
		ran.Log.Warnw("Uplink UE associated NRPPa ignored", "reason", "Routing ID unknown", "lmf", lmfID, "supi", context.MaskID(amfUe.Supi))
		return
	}
	ran.Log.Infow("NRPPa forwarded to the LMF", "supi", context.MaskID(amfUe.Supi), "lmf", lmfID)
	sendNrppaN2InfoNotify(amfUe, session, ran.RanId, nrppaPdu)
}

// forwardUplinkNonUEAssociatedNRPPa sends an uplink non UE associated NRPPa
// PDU to the LMF named by the Routing ID (TS 23.273 clause 6.11.3). A Routing
// ID that does not name an NF instance is ignored (TS 38.413 clause 8.10.4).
func forwardUplinkNonUEAssociatedNRPPa(ran *context.AmfRan, routingID, nrppaPdu []byte) {
	lmfID, err := context.NfInstanceIDFromRoutingID(routingID)
	if err != nil {
		ran.Log.Warnw("Uplink non UE associated NRPPa ignored", "error", err)
		return
	}
	ran.Log.Infow("Non UE associated NRPPa forwarded to the LMF", "lmf", lmfID)
	sendNrppaNonUeN2InfoNotify(lmfID, ran.RanId, nrppaPdu)
}

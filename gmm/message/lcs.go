// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package message

import (
	"fmt"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	ngap_message "github.com/TOSSI-Foundation/tossi-amf/ngap/message"
)

// maxAdditionalInformation is the largest value the Additional information IE
// can hold (TS 24.501 clause 9.11.2.1, one octet length).
const maxAdditionalInformation = 255

// BuildDLNASTransportLPP builds a DL NAS TRANSPORT carrying an LPP message.
// The Additional information IE is set to the LCS correlation ID, which the UE
// returns as routing information in its UL NAS TRANSPORT (TS 24.501 clause
// 5.4.5.3.1 case c, TS 23.273 clause 6.11.1 step 3).
func BuildDLNASTransportLPP(ue *context.AmfUe, anType models.AccessType, lpp []byte, correlationID string) ([]byte, error) {
	if correlationID == "" || len(correlationID) > maxAdditionalInformation {
		return nil, fmt.Errorf("LCS correlation id must be 1 to %d octets", maxAdditionalInformation)
	}
	return buildDLNASTransport(ue, anType, nasMessage.PayloadContainerTypeLPP, lpp, 0, nil, nil, 0,
		[]byte(correlationID))
}

// SendDLNASTransportLPP sends an LPP message from an LMF to the UE.
func SendDLNASTransportLPP(ue *context.RanUe, anType models.AccessType, lpp []byte, correlationID string) error {
	if ue == nil || ue.AmfUe == nil {
		return fmt.Errorf("UE has no NAS context")
	}
	ue.AmfUe.GmmLog.Infow("DL NAS transport sent", "payload", "LPP")
	nasMsg, err := BuildDLNASTransportLPP(ue.AmfUe, anType, lpp, correlationID)
	if err != nil {
		return err
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
	return nil
}

// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package message

import (
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasConvert"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/metrics"
)

// RequestedSnssaiLabels returns the S-NSSAI label (metrics.SnssaiLabel) of each S-NSSAI in
// the Requested NSSAI of a Registration Request, or nil if it has none or it cannot be
// decoded. The S-NSSAI values come from the UE, so one the AMF does not support is labelled
// "other": the label set stays the AMF's configured slices plus "other".
func RequestedSnssaiLabels(registrationRequest *nasMessage.RegistrationRequest) []string {
	if registrationRequest == nil || registrationRequest.RequestedNSSAI == nil {
		return nil
	}
	requested, err := nasConvert.RequestedNssaiToModels(registrationRequest.RequestedNSSAI)
	if err != nil || len(requested) == 0 {
		return nil
	}
	supported := context.AMF_Self().SupportedSnssaiLabels()
	labels := make([]string, 0, len(requested))
	for _, mapping := range requested {
		label := metrics.SnssaiLabel(mapping.ServingSnssai.Sst, mapping.ServingSnssai.GetSd())
		if _, ok := supported[label]; !ok {
			label = metrics.SnssaiLabelOther
		}
		labels = append(labels, label)
	}
	return labels
}

// allowedSnssaiLabels returns the S-NSSAI label of each S-NSSAI in the UE's Allowed NSSAI for
// the access type.
func allowedSnssaiLabels(ue *context.AmfUe, anType models.AccessType) []string {
	allowed := ue.GetAllowedNssai(anType)
	labels := make([]string, 0, len(allowed))
	for _, a := range allowed {
		labels = append(labels, metrics.SnssaiLabel(a.AllowedSnssai.Sst, a.AllowedSnssai.GetSd()))
	}
	return labels
}

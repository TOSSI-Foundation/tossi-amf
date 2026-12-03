// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package consumer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/Nnrf_NFDiscovery"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/google/uuid"
	amf_context "github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/factory"
	"github.com/TOSSI-Foundation/tossi-amf/util"
	"go.opentelemetry.io/otel/attribute"
)

// Nsmsf_SMService (TS 29.540, apiVersion v2) as the AMF uses it for SMS over NAS: Activate when a UE registers
// asking for SMS, Deactivate when it leaves, and UplinkSMS for every CP message the UE sends. Tossi-libs has no
// Nsmsf client or models, so the three bodies are small local structs and the calls are plain net/http.

const (
	// SmsfActivateTimeout bounds SMSF selection and Activate together: both sit on the registration path, and a
	// slow or absent SMSF must cost the UE "SMS allowed", never its registration.
	SmsfActivateTimeout = 3 * time.Second

	smsfUplinkTimeout     = 5 * time.Second
	smsfDeactivateTimeout = 2 * time.Second

	smsfUeContextsPath = "/nsmsf-sms/v2/ue-contexts/"

	// The SMSF finds the CP message by matching smsPayload.contentId against the part's Content-ID (TS 29.540
	// 6.1.6.4); the names are free, these are the ones the AMF and setu both use.
	smsJSONPartID   = "jsonData"
	smsBinaryPartID = "binaryPayload"
	smsContentType  = "application/vnd.3gpp.sms"

	smsDeliveryFailed = "SMS_DELIVERY_FAILED"
)

var (
	// ErrNoSmsf is returned when the NRF has no SMSF and none is configured.
	ErrNoSmsf = errors.New("no SMSF: none in the NRF and no smsfUri configured")
	// ErrSmsContextNotFound is a 404 to an uplink SMS: the SMSF has lost the UE's context (it restarted, say), and
	// an Activate restores it.
	ErrSmsContextNotFound = errors.New("the SMSF has no SMS context for the UE")
)

var (
	// smsfMissTTL is how long a lookup that found no SMSF is remembered. Most deployments have none, and without
	// this every registration asking for SMS would cost an NRF query the NRF cache cannot answer.
	smsfMissTTL = 60 * time.Second
	now         = time.Now

	smsfMissMu    sync.Mutex
	smsfMissUntil time.Time

	// The SMSF client's own: the deadlines come from each call's context, this timeout is only a backstop.
	smsfHTTPClient = &http.Client{Timeout: smsfUplinkTimeout}
)

// ueSmsContextData is TS 29.540 UeSmsContextData, the Activate body. amfId is the AMF's NF instance ID; the
// 6-hex AMF identifier goes only in guamis[].amfId.
type ueSmsContextData struct {
	Supi       string               `json:"supi"`
	AmfId      string               `json:"amfId"`
	AccessType models.AccessType    `json:"accessType"`
	Gpsi       string               `json:"gpsi,omitempty"`
	Pei        string               `json:"pei,omitempty"`
	Guamis     []models.Guami       `json:"guamis,omitempty"`
	UeLocation *models.UserLocation `json:"ueLocation,omitempty"`
	UeTimeZone string               `json:"ueTimeZone,omitempty"`
}

// smsRecordData is TS 29.540 SmsRecordData, the JSON part of an UplinkSMS.
type smsRecordData struct {
	SmsRecordId string                 `json:"smsRecordId"`
	SmsPayload  models.RefToBinaryData `json:"smsPayload"`
	AccessType  models.AccessType      `json:"accessType,omitempty"`
	Gpsi        string                 `json:"gpsi,omitempty"`
	Pei         string                 `json:"pei,omitempty"`
	UeLocation  *models.UserLocation   `json:"ueLocation,omitempty"`
	UeTimeZone  string                 `json:"ueTimeZone,omitempty"`
}

// smsRecordDeliveryData is TS 29.540 SmsRecordDeliveryData, the UplinkSMS answer.
type smsRecordDeliveryData struct {
	SmsRecordId    string `json:"smsRecordId"`
	DeliveryStatus string `json:"deliveryStatus"`
}

// SelectSmsf finds the SMSF for SMS over NAS: the first one the NRF lists with nsmsf-sms registered, else the
// configured smsfUri, else ErrNoSmsf. The search does not name the SUPI: an SMSF that registered no SUPI ranges
// would be filtered out by it. A search that found nothing is not repeated for smsfMissTTL.
func SelectSmsf(ctx context.Context, nrfUri string) (id, uri string, err error) {
	if nrfUri != "" && !smsfMissCached() {
		id, uri, err = searchSmsf(ctx, nrfUri)
		if err == nil && uri != "" {
			return id, uri, nil
		}
		armSmsfMiss()
	}

	if cfg := factory.AmfConfig.Configuration; cfg != nil && cfg.SmsfUri != "" {
		return "", cfg.SmsfUri, nil
	}
	if err != nil {
		return "", "", fmt.Errorf("%w (NRF: %v)", ErrNoSmsf, err)
	}
	return "", "", ErrNoSmsf
}

func searchSmsf(ctx context.Context, nrfUri string) (string, string, error) {
	configure := func(request Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) Nnrf_NFDiscovery.ApiSearchNFInstancesRequest {
		return request.ServiceNames([]models.ServiceName{models.SERVICENAME_NSMSF_SMS})
	}
	result, err := SendSearchNFInstances(ctx, nrfUri, models.NFTYPE_SMSF, models.NFTYPE_AMF, configure)
	if err != nil {
		return "", "", err
	}
	if result == nil {
		return "", "", nil
	}
	for _, nfProfile := range result.NfInstances {
		if uri := util.SearchNFServiceUri(nfProfile, models.SERVICENAME_NSMSF_SMS, models.NFSERVICESTATUS_REGISTERED); uri != "" {
			return nfProfile.NfInstanceId, uri, nil
		}
	}
	return "", "", nil
}

func smsfMissCached() bool {
	smsfMissMu.Lock()
	defer smsfMissMu.Unlock()
	return now().Before(smsfMissUntil)
}

func armSmsfMiss() {
	smsfMissMu.Lock()
	smsfMissUntil = now().Add(smsfMissTTL)
	smsfMissMu.Unlock()
}

// ActivateSms is Nsmsf_SMService_Activate (TS 23.502 4.13.3.1 step 3): PUT the UE's SMS context to the SMSF. It is
// idempotent, so the AMF repeats it on every mobility or periodic registration, which also restores a context an
// SMSF lost when it restarted. 201 (created) and 204 (updated) both mean the UE may use SMS over NAS.
func ActivateSms(ctx context.Context, smsfUri string, ue *amf_context.AmfUe, anType models.AccessType) error {
	ctx, span := tracer.Start(ctx, "HTTP PUT smsf/ue-contexts/{supi}")
	defer span.End()
	span.SetAttributes(
		attribute.String("http.method", http.MethodPut),
		attribute.String("nf.target", "smsf"),
		attribute.String("net.peer.name", smsfUri),
		attribute.String("nf.source", nfName),
	)

	ctx, cancel := context.WithTimeout(ctx, SmsfActivateTimeout)
	defer cancel()

	amfSelf := amf_context.AMF_Self()
	supi := ue.GetSupi()
	body, err := json.Marshal(ueSmsContextData{
		Supi:       supi,
		AmfId:      amfSelf.NfId,
		AccessType: anType,
		Gpsi:       ue.GetGpsi(),
		Pei:        ue.GetPei(),
		Guamis:     amfSelf.ServedGuamiList,
		UeLocation: presentLocation(ue.GetLocation()),
		UeTimeZone: ue.TimeZone,
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, smsfContextURI(smsfUri, supi), bytes.NewReader(body))
	if err != nil {
		return transportError("activate", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, application/problem+json")

	rsp, err := smsfHTTPClient.Do(req)
	if err != nil {
		return transportError("activate", err)
	}
	defer drainAndClose(rsp)

	switch rsp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return nil
	}
	return smsfStatusError("activate", rsp)
}

// DeactivateSms is Nsmsf_SMService_Deactivate (TS 23.502 4.13.3.2). A 404 means the SMSF already has no context
// for the UE, which is what was asked for.
func DeactivateSms(ctx context.Context, smsfUri, supi string) error {
	ctx, span := tracer.Start(ctx, "HTTP DELETE smsf/ue-contexts/{supi}")
	defer span.End()
	span.SetAttributes(
		attribute.String("http.method", http.MethodDelete),
		attribute.String("nf.target", "smsf"),
		attribute.String("net.peer.name", smsfUri),
		attribute.String("nf.source", nfName),
	)

	ctx, cancel := context.WithTimeout(ctx, smsfDeactivateTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, smsfContextURI(smsfUri, supi), nil)
	if err != nil {
		return transportError("deactivate", err)
	}
	req.Header.Set("Accept", "application/problem+json")

	rsp, err := smsfHTTPClient.Do(req)
	if err != nil {
		return transportError("deactivate", err)
	}
	defer drainAndClose(rsp)

	switch rsp.StatusCode {
	case http.StatusOK, http.StatusNoContent, http.StatusNotFound:
		return nil
	}
	return smsfStatusError("deactivate", rsp)
}

// SendUplinkSms is Nsmsf_SMService_UplinkSMS (TS 23.502 4.13.3.3 step 3): the CP message the UE sent (CP-DATA,
// CP-ACK or CP-ERROR) goes to the SMSF byte for byte. The SMSF answers at once and sends its CP-ACK and RP-ACK later
// by N1N2MessageTransfer, so this never carries anything back for the UE. A 404 is ErrSmsContextNotFound.
func SendUplinkSms(ctx context.Context, smsfUri string, ue *amf_context.AmfUe, anType models.AccessType,
	payload []byte,
) error {
	ctx, span := tracer.Start(ctx, "HTTP POST smsf/ue-contexts/{supi}/sendsms")
	defer span.End()
	span.SetAttributes(
		attribute.String("http.method", http.MethodPost),
		attribute.String("nf.target", "smsf"),
		attribute.String("net.peer.name", smsfUri),
		attribute.String("nf.source", nfName),
	)

	ctx, cancel := context.WithTimeout(ctx, smsfUplinkTimeout)
	defer cancel()

	record := smsRecordData{
		SmsRecordId: uuid.New().String(),
		SmsPayload:  models.RefToBinaryData{ContentId: smsBinaryPartID},
		AccessType:  anType,
		Gpsi:        ue.GetGpsi(),
		Pei:         ue.GetPei(),
		UeLocation:  presentLocation(ue.GetLocation()),
		UeTimeZone:  ue.TimeZone,
	}
	body, contentType, err := encodeUplinkSms(record, payload)
	if err != nil {
		return err
	}

	uri := smsfContextURI(smsfUri, ue.GetSupi()) + "/sendsms"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(body))
	if err != nil {
		return transportError("uplink SMS", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json, application/problem+json")

	rsp, err := smsfHTTPClient.Do(req)
	if err != nil {
		return transportError("uplink SMS", err)
	}
	defer drainAndClose(rsp)

	switch {
	case rsp.StatusCode == http.StatusNotFound:
		return ErrSmsContextNotFound
	case rsp.StatusCode == http.StatusNoContent:
		return nil
	case rsp.StatusCode >= http.StatusOK && rsp.StatusCode < http.StatusMultipleChoices:
		var delivery smsRecordDeliveryData
		// The answer is informative only; a body that does not decode does not undo the SMSF taking the message.
		if json.NewDecoder(rsp.Body).Decode(&delivery) == nil && delivery.DeliveryStatus == smsDeliveryFailed {
			return fmt.Errorf("SMSF uplink SMS: delivery status %s", delivery.DeliveryStatus)
		}
		return nil
	}
	return smsfStatusError("uplink SMS", rsp)
}

// encodeUplinkSms builds the UplinkSMS multipart/related body by hand. openapi.MultipartEncode would name the parts
// after struct fields and leaves out the type="application/json" parameter TS 29.500 5.4.3.3 asks for, so the JSON
// root part comes first and the CP message second, each with the Content-ID the JSON refers to.
func encodeUplinkSms(record smsRecordData, payload []byte) ([]byte, string, error) {
	jsonData, err := json.Marshal(record)
	if err != nil {
		return nil, "", err
	}

	body := &bytes.Buffer{}
	w := multipart.NewWriter(body)

	for _, part := range []struct {
		contentType, id string
		data            []byte
	}{
		{"application/json", smsJSONPartID, jsonData},
		{smsContentType, smsBinaryPartID, payload},
	} {
		// Set as a map entry: Set would canonicalise the name to "Content-Id". MIME header names are
		// case-insensitive, but the specs spell it Content-ID and so does what goes on the wire.
		header := textproto.MIMEHeader{"Content-Type": {part.contentType}, "Content-ID": {part.id}}
		pw, partErr := w.CreatePart(header)
		if partErr != nil {
			return nil, "", partErr
		}
		if _, partErr = pw.Write(part.data); partErr != nil {
			return nil, "", partErr
		}
	}
	if err = w.Close(); err != nil {
		return nil, "", err
	}

	contentType := mime.FormatMediaType("multipart/related",
		map[string]string{"boundary": w.Boundary(), "type": "application/json"})
	return body.Bytes(), contentType, nil
}

func smsfContextURI(smsfUri, supi string) string {
	return strings.TrimRight(smsfUri, "/") + smsfUeContextsPath + url.PathEscape(supi)
}

// presentLocation leaves ueLocation out when the UE has no location yet rather than sending an empty object.
func presentLocation(loc models.UserLocation) *models.UserLocation {
	if loc.NrLocation == nil && loc.EutraLocation == nil && loc.N3gaLocation == nil {
		return nil
	}
	return &loc
}

// smsfStatusError names the SMSF's answer: the status, and the ProblemDetails cause when it sent one.
func smsfStatusError(op string, rsp *http.Response) error {
	var problem models.ProblemDetails
	if err := json.NewDecoder(io.LimitReader(rsp.Body, 4096)).Decode(&problem); err == nil && problem.GetCause() != "" {
		return fmt.Errorf("SMSF %s: status %d, cause %s", op, rsp.StatusCode, problem.GetCause())
	}
	return fmt.Errorf("SMSF %s: status %d", op, rsp.StatusCode)
}

// transportError drops the request URL from a client error: the URL names the SUPI, and the caller logs the error.
func transportError(op string, err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return fmt.Errorf("SMSF %s: %w", op, err)
}

// drainAndClose lets the connection be reused.
func drainAndClose(rsp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(rsp.Body, 64*1024))
	_ = rsp.Body.Close()
}

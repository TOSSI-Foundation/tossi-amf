// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package gmm

import (
	"bytes"
	ctxt "context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasType"
	"github.com/TOSSI-Foundation/Tossi-libs/ngap/ngapType"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi"
	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/Tossi-libs/util/fsm"
	"github.com/TOSSI-Foundation/tossi-amf/consumer"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

const (
	smsTestSupi      = "imsi-001010000000001"
	smsTestSmsfID    = "smsf-1"
	smsTestSmsfURI   = "http://smsf.test:29540"
	smsTestStoredURI = "http://smsf-old.test:29540"
)

// A CP-DATA (TI 0, MO) carrying an RP-DATA; the AMF passes it on without reading it.
var smsTestCpData = []byte{0x09, 0x01, 0x07, 0x00, 0x01, 0x00, 0x02, 0x91, 0x10, 0x00}

type smsfActivate struct {
	uri    string
	anType models.AccessType
}

type smsfUplink struct {
	uri     string
	anType  models.AccessType
	payload []byte
}

type smsfDelete struct{ uri, supi string }

// fakeSmsf replaces the four SMSF calls. Select, activate and uplink run on the UE's own goroutine, so their
// records are plain slices; the delete runs on a goroutine of its own and is reported on a channel.
type fakeSmsf struct {
	selects      int
	selectErr    error
	activates    []smsfActivate
	activateErrs []error // one per call, in order; nil once used up
	uplinks      []smsfUplink
	uplinkErrs   []error
	deletes      chan smsfDelete
}

func stubSmsf(t *testing.T) *fakeSmsf {
	t.Helper()

	f := &fakeSmsf{deletes: make(chan smsfDelete, 4)}
	originalSelect, originalActivate := selectSmsfForRegistration, activateSmsAtSmsf
	originalDeactivate, originalUplink := deactivateSmsAtSmsf, sendUplinkSmsToSmsf
	t.Cleanup(func() {
		selectSmsfForRegistration, activateSmsAtSmsf = originalSelect, originalActivate
		deactivateSmsAtSmsf, sendUplinkSmsToSmsf = originalDeactivate, originalUplink
	})

	selectSmsfForRegistration = func(ctx ctxt.Context, nrfUri string) (string, string, error) {
		f.selects++
		if f.selectErr != nil {
			return "", "", f.selectErr
		}
		return smsTestSmsfID, smsTestSmsfURI, nil
	}
	activateSmsAtSmsf = func(ctx ctxt.Context, uri string, ue *context.AmfUe, anType models.AccessType) error {
		// Activate is on the registration path: it must always run under a deadline.
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > consumer.SmsfActivateTimeout {
			t.Errorf("activate ran without the %v budget", consumer.SmsfActivateTimeout)
		}
		f.activates = append(f.activates, smsfActivate{uri, anType})
		return nextErr(&f.activateErrs)
	}
	sendUplinkSmsToSmsf = func(ctx ctxt.Context, uri string, ue *context.AmfUe, anType models.AccessType,
		payload []byte,
	) error {
		f.uplinks = append(f.uplinks, smsfUplink{uri, anType, append([]byte(nil), payload...)})
		return nextErr(&f.uplinkErrs)
	}
	deactivateSmsAtSmsf = func(ctx ctxt.Context, uri, supi string) error {
		f.deletes <- smsfDelete{uri, supi}
		return nil
	}
	return f
}

func nextErr(errs *[]error) error {
	if len(*errs) == 0 {
		return nil
	}
	err := (*errs)[0]
	*errs = (*errs)[1:]
	return err
}

// waitDelete returns the DELETE the AMF sent, or fails when none comes.
func (f *fakeSmsf) waitDelete(t *testing.T) smsfDelete {
	t.Helper()
	select {
	case d := <-f.deletes:
		return d
	case <-time.After(2 * time.Second):
		t.Fatal("no DELETE was sent to the SMSF")
		return smsfDelete{}
	}
}

// noDelete checks no DELETE was sent. The DELETE is asynchronous, so a short wait is all that can show it.
func (f *fakeSmsf) noDelete(t *testing.T) {
	t.Helper()
	select {
	case d := <-f.deletes:
		t.Fatalf("a DELETE was sent: %+v", d)
	case <-time.After(50 * time.Millisecond):
	}
}

type dlNasSent struct {
	containerType uint8
	pduSessionID  int32
	payload       []byte
}

func captureDLNAS(t *testing.T) *[]dlNasSent {
	t.Helper()

	original := sendDLNASTransport
	sent := &[]dlNasSent{}
	sendDLNASTransport = func(_ *context.RanUe, _ models.AccessType, containerType uint8, nasPdu []byte,
		pduSessionID int32, _ uint8, _ *uint8, _ uint8,
	) {
		*sent = append(*sent, dlNasSent{containerType, pduSessionID, append([]byte(nil), nasPdu...)})
	}
	t.Cleanup(func() { sendDLNASTransport = original })
	return sent
}

// smsUpdateType is a 5GS update type IE with the SMS requested bit as given.
func smsUpdateType(requested uint8) *nasType.UpdateType5GS {
	ie := nasType.NewUpdateType5GS(nasMessage.RegistrationRequestUpdateType5GSType)
	ie.SetLen(1)
	ie.SetSMSRequested(requested)
	return ie
}

// smsTestUe is a registered UE whose log lines are recorded at Info and above.
func smsTestUe() (*context.AmfUe, *observer.ObservedLogs) {
	core, logs := observer.New(zap.InfoLevel)
	ue := &context.AmfUe{
		GmmLog:       zap.New(core).Sugar(),
		NASLog:       zap.NewNop().Sugar(),
		Supi:         smsTestSupi,
		Pei:          testPei,
		RanUe:        make(map[models.AccessType]*context.RanUe),
		AllowedNssai: make(map[models.AccessType][]models.AllowedSnssai),
		State:        make(map[models.AccessType]*fsm.State),
		OnGoing:      make(map[models.AccessType]*context.OnGoingProcedureWithPrio),
	}
	ue.State[models.ACCESSTYPE__3_GPP_ACCESS] = fsm.NewState(context.Registered)
	ue.State[models.ACCESSTYPE_NON_3_GPP_ACCESS] = fsm.NewState(context.Deregistered)
	ue.OnGoing[models.ACCESSTYPE__3_GPP_ACCESS] = &context.OnGoingProcedureWithPrio{Procedure: context.OnGoingProcedureNothing}
	ue.OnGoing[models.ACCESSTYPE_NON_3_GPP_ACCESS] = &context.OnGoingProcedureWithPrio{Procedure: context.OnGoingProcedureNothing}
	ue.RanUe[models.ACCESSTYPE__3_GPP_ACCESS] = &context.RanUe{AmfUe: ue, Log: zap.NewNop().Sugar()}
	return ue, logs
}

// noRawSupi fails when an SMS line carries the SUPI unmasked. Only the SMS lines: the generic "Uplink NAS transport
// received" line before them is written with LogFacts, as every other NAS line is.
func noRawSupi(t *testing.T, logs *observer.ObservedLogs) {
	t.Helper()
	for _, entry := range logs.FilterMessageSnippet("SMS").All() {
		if strings.Contains(entry.Message, smsTestSupi) {
			t.Fatalf("log %q carries the SUPI", entry.Message)
		}
		for k, v := range entry.ContextMap() {
			if s, ok := v.(string); ok && strings.Contains(s, smsTestSupi) {
				t.Fatalf("log %q field %s carries the SUPI", entry.Message, k)
			}
		}
	}
}

// stubInitialRegistration stubs every external call of HandleInitialRegistration but the SMSF ones, and records
// whether the accept went out and what it would have said about SMS.
func stubInitialRegistration(t *testing.T) (*context.AmfUe, *[]bool) {
	t.Helper()

	originalHandleRequestedNssai := handleRequestedNssaiForRegistration
	originalGetSubscribedNssai := getSubscribedNssaiForRegistration
	originalCommunicateWithUDM := communicateWithUDMForRegistration
	originalAssignLadnInfo := assignLadnInfoForRegistration
	originalSearchNFInstances := sendSearchNFInstancesForRegistration
	originalAmPolicyControlCreate := amPolicyControlCreateForRegistration
	originalSendRegistrationAccept := sendRegistrationAcceptForRegistration
	t.Cleanup(func() {
		handleRequestedNssaiForRegistration = originalHandleRequestedNssai
		getSubscribedNssaiForRegistration = originalGetSubscribedNssai
		communicateWithUDMForRegistration = originalCommunicateWithUDM
		assignLadnInfoForRegistration = originalAssignLadnInfo
		sendSearchNFInstancesForRegistration = originalSearchNFInstances
		amPolicyControlCreateForRegistration = originalAmPolicyControlCreate
		sendRegistrationAcceptForRegistration = originalSendRegistrationAccept
	})

	getSubscribedNssaiForRegistration = func(ctx ctxt.Context, ue *context.AmfUe) {}
	communicateWithUDMForRegistration = func(ctx ctxt.Context, ue *context.AmfUe, anType models.AccessType) error {
		ue.SubscriptionDataValid = true
		return nil
	}
	handleRequestedNssaiForRegistration = func(ctx ctxt.Context, ue *context.AmfUe,
		registrationRequest *nasMessage.RegistrationRequest, anType models.AccessType,
	) error {
		ue.RegistrationRequest = nil // what the real one may do: SMS must be read from the snapshot
		ue.AllowedNssai[anType] = append(ue.AllowedNssai[anType], models.AllowedSnssai{
			AllowedSnssai: models.Snssai{Sst: 1, Sd: openapi.PtrString("010203")},
		})
		return nil
	}
	assignLadnInfoForRegistration = func(*context.AmfUe, *nasMessage.RegistrationRequest, models.AccessType) {}
	sendSearchNFInstancesForRegistration = func(ctx ctxt.Context, nrfUri string, targetNfType,
		requestNfType models.NFType, configure consumer.SearchNFInstancesRequestConfigurer,
	) (*models.SearchResult, error) {
		services := map[string]models.NFService{"0": {
			ServiceName:     models.SERVICENAME_NPCF_AM_POLICY_CONTROL,
			NfServiceStatus: models.NFSERVICESTATUS_REGISTERED,
			ApiPrefix:       openapi.PtrString("http://pcf.test"),
		}}
		nfProfile := models.NFProfileDiscovery{NfInstanceId: "pcf-instance"}
		nfProfile.SetNfServiceList(services)
		return models.NewSearchResult(300, []models.NFProfileDiscovery{nfProfile}), nil
	}
	amPolicyControlCreateForRegistration = func(ctx ctxt.Context, ue *context.AmfUe,
		anType models.AccessType,
	) (*models.ProblemDetails, error) {
		return nil, nil
	}
	accepts := &[]bool{}
	sendRegistrationAcceptForRegistration = func(ue *context.AmfUe, anType models.AccessType,
		pDUSessionStatus, reactivationResult *[16]bool, errPduSessionId, errCause []uint8,
		pduSessionResourceSetupList *ngapType.PDUSessionResourceSetupListCxtReq,
	) {
		*accepts = append(*accepts, ue.SmsAllowed)
	}

	ue, _ := smsTestUe()
	ue.State[models.ACCESSTYPE__3_GPP_ACCESS] = fsm.NewState(context.Deregistered)
	ue.RegistrationArea = make(map[models.AccessType][]models.Tai)
	ue.ReleaseCause = make(map[models.AccessType]*context.CauseAll)
	ue.RanUe[models.ACCESSTYPE__3_GPP_ACCESS].Ran = context.NewAmfRanDefault()
	ue.SubscribedNssai = []models.SubscribedSnssai{{
		SubscribedSnssai:  models.Snssai{Sst: 1, Sd: openapi.PtrString("010203")},
		DefaultIndication: openapi.PtrBool(true),
	}}
	t.Cleanup(func() { context.AMF_Self().UePool.Delete(smsTestSupi) })
	return ue, accepts
}

// TS 23.502 4.13.3.1: the SMSF is asked before the Registration Accept, and the accept says what it answered.
func TestInitialRegistrationActivatesSmsBeforeTheAccept(t *testing.T) {
	f := stubSmsf(t)
	ue, accepts := stubInitialRegistration(t)
	ue.SmsfUri = smsTestStoredURI // left from an earlier registration: a new one starts afresh
	ue.RegistrationRequest = &nasMessage.RegistrationRequest{UpdateType5GS: smsUpdateType(1)}

	if err := HandleInitialRegistration(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS); err != nil {
		t.Fatalf("HandleInitialRegistration() error = %v", err)
	}

	if f.selects != 1 || len(f.activates) != 1 || f.activates[0].uri != smsTestSmsfURI ||
		f.activates[0].anType != models.ACCESSTYPE__3_GPP_ACCESS {
		t.Fatalf("selects=%d activates=%+v, want one select then an activate at %s", f.selects, f.activates,
			smsTestSmsfURI)
	}
	if len(*accepts) != 1 || !(*accepts)[0] {
		t.Fatalf("accepts sent (SMS allowed in each) = %v, want one saying SMS allowed", *accepts)
	}
	if ue.SmsfId != smsTestSmsfID || ue.SmsfUri != smsTestSmsfURI || !ue.SmsAllowed {
		t.Fatalf("UE smsfId=%q smsfUri=%q smsAllowed=%v", ue.SmsfId, ue.SmsfUri, ue.SmsAllowed)
	}
}

// An SMSF that is absent or refuses costs the UE "SMS allowed", never its registration.
func TestInitialRegistrationIsAcceptedWhenSmsFails(t *testing.T) {
	for _, tc := range []struct {
		name       string
		selectErr  error
		activateEr error
	}{
		{"no SMSF", consumer.ErrNoSmsf, nil},
		{"activate refused", nil, errors.New("SMSF activate: status 403, cause SERVICE_NOT_ALLOWED")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := stubSmsf(t)
			f.selectErr = tc.selectErr
			f.activateErrs = []error{tc.activateEr}
			ue, accepts := stubInitialRegistration(t)
			ue.RegistrationRequest = &nasMessage.RegistrationRequest{UpdateType5GS: smsUpdateType(1)}

			if err := HandleInitialRegistration(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS); err != nil {
				t.Fatalf("HandleInitialRegistration() error = %v", err)
			}
			if len(*accepts) != 1 || (*accepts)[0] {
				t.Fatalf("accepts sent (SMS allowed in each) = %v, want one saying SMS not allowed", *accepts)
			}
			if ue.SmsAllowed || ue.SmsfUri != "" {
				t.Fatalf("UE smsAllowed=%v smsfUri=%q, want no SMSF", ue.SmsAllowed, ue.SmsfUri)
			}
		})
	}
}

// No "SMS requested", no SMSF: the IE is optional, and its bit can be 0.
func TestRegistrationWithoutSmsRequestedAsksNoSmsf(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  *nasMessage.RegistrationRequest
	}{
		{"no 5GS update type", &nasMessage.RegistrationRequest{}},
		{"SMS requested bit 0", &nasMessage.RegistrationRequest{UpdateType5GS: smsUpdateType(0)}},
		{"no request", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := stubSmsf(t)
			ue, _ := smsTestUe()
			ue.SmsAllowed = true

			activateSmsOverNas(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, tc.req)

			if f.selects != 0 || len(f.activates) != 0 {
				t.Fatalf("selects=%d activates=%d, want no SMSF call", f.selects, len(f.activates))
			}
			if ue.SmsAllowed {
				t.Fatal("SMS allowed for a UE that did not ask for it")
			}
		})
	}
}

// One warning per UE per reason: a phone re-registering every few minutes must not fill the log.
func TestSmsUnavailableIsLoggedOncePerReason(t *testing.T) {
	const unavailable = "SMS over NAS unavailable: the UE is told SMS is not allowed"

	f := stubSmsf(t)
	ue, logs := smsTestUe()
	req := &nasMessage.RegistrationRequest{UpdateType5GS: smsUpdateType(1)}

	f.selectErr = consumer.ErrNoSmsf
	activateSmsOverNas(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, req)
	activateSmsOverNas(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, req)
	if n := logs.FilterMessage(unavailable).Len(); n != 1 {
		t.Fatalf("%d warnings for the same reason twice, want 1", n)
	}

	f.selectErr = nil
	f.activateErrs = []error{errors.New("SMSF activate: status 500")}
	activateSmsOverNas(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, req)
	if n := logs.FilterMessage(unavailable).Len(); n != 2 {
		t.Fatalf("%d warnings after a new reason, want 2", n)
	}

	activateSmsOverNas(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, req)
	if n := logs.FilterMessage("SMS over NAS active").Len(); n != 1 || !ue.SmsAllowed {
		t.Fatalf("%d 'active' lines, smsAllowed=%v, want SMS active", n, ue.SmsAllowed)
	}
	for _, entry := range logs.FilterMessage("SMS over NAS active").All() {
		if entry.ContextMap()["supi"] != "***0001" {
			t.Fatalf("supi logged as %v, want ***0001", entry.ContextMap()["supi"])
		}
	}

	// Once SMS has worked, the same failure is worth a warning again.
	f.selectErr = consumer.ErrNoSmsf
	activateSmsOverNas(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, req)
	if n := logs.FilterMessage(unavailable).Len(); n != 3 {
		t.Fatalf("%d warnings, want 3", n)
	}
	noRawSupi(t, logs)
}

// Mobility and periodic registrations re-activate at the stored SMSF: idempotent, and it heals an SMSF restart.
func TestMobilityRegistrationRefreshesTheStoredSmsf(t *testing.T) {
	f := stubSmsf(t)
	ue, _ := smsTestUe()
	ue.SmsfId, ue.SmsfUri, ue.SmsAllowed = "smsf-old", smsTestStoredURI, true

	refreshSmsOverNas(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS,
		&nasMessage.RegistrationRequest{UpdateType5GS: smsUpdateType(1)})

	if f.selects != 0 || len(f.activates) != 1 || f.activates[0].uri != smsTestStoredURI {
		t.Fatalf("selects=%d activates=%+v, want one activate at the stored SMSF", f.selects, f.activates)
	}
	if !ue.SmsAllowed || ue.SmsfUri != smsTestStoredURI {
		t.Fatalf("smsAllowed=%v smsfUri=%q", ue.SmsAllowed, ue.SmsfUri)
	}
}

func TestMobilityRegistrationReselectsWhenTheStoredSmsfFails(t *testing.T) {
	refused := errors.New("SMSF activate: status 500")

	t.Run("another SMSF takes the UE", func(t *testing.T) {
		f := stubSmsf(t)
		f.activateErrs = []error{refused, nil}
		ue, _ := smsTestUe()
		ue.SmsfId, ue.SmsfUri, ue.SmsAllowed = "smsf-old", smsTestStoredURI, true

		refreshSmsOverNas(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS,
			&nasMessage.RegistrationRequest{UpdateType5GS: smsUpdateType(1)})

		if f.selects != 1 || len(f.activates) != 2 || f.activates[1].uri != smsTestSmsfURI {
			t.Fatalf("selects=%d activates=%+v, want the stored SMSF, then a selected one", f.selects, f.activates)
		}
		if !ue.SmsAllowed || ue.SmsfId != smsTestSmsfID || ue.SmsfUri != smsTestSmsfURI {
			t.Fatalf("smsAllowed=%v smsfId=%q smsfUri=%q", ue.SmsAllowed, ue.SmsfId, ue.SmsfUri)
		}
	})

	t.Run("no SMSF takes the UE", func(t *testing.T) {
		f := stubSmsf(t)
		f.activateErrs = []error{refused, refused}
		ue, _ := smsTestUe()
		ue.SmsfId, ue.SmsfUri, ue.SmsAllowed = "smsf-old", smsTestStoredURI, true

		refreshSmsOverNas(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS,
			&nasMessage.RegistrationRequest{UpdateType5GS: smsUpdateType(1)})

		if f.selects != 1 || len(f.activates) != 2 {
			t.Fatalf("selects=%d activates=%+v, want one reselection", f.selects, f.activates)
		}
		if ue.SmsAllowed {
			t.Fatal("SMS still allowed after both SMSFs refused")
		}
	})
}

// TS 24.501 5.5.1.3.4 NOTE 8: a UE that stops asking for SMS is no longer available for it, and the SMSF is told.
func TestMobilityRegistrationWithoutSmsRequestedDeactivates(t *testing.T) {
	f := stubSmsf(t)
	ue, _ := smsTestUe()
	ue.SmsfId, ue.SmsfUri, ue.SmsAllowed = smsTestSmsfID, smsTestSmsfURI, true

	refreshSmsOverNas(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS,
		&nasMessage.RegistrationRequest{UpdateType5GS: smsUpdateType(0)})

	if d := f.waitDelete(t); d.uri != smsTestSmsfURI || d.supi != smsTestSupi {
		t.Fatalf("DELETE = %+v, want %s for %s", d, smsTestSmsfURI, smsTestSupi)
	}
	if ue.SmsAllowed || ue.SmsfUri != "" || len(f.activates) != 0 {
		t.Fatalf("smsAllowed=%v smsfUri=%q activates=%d", ue.SmsAllowed, ue.SmsfUri, len(f.activates))
	}
}

func smsULNASTransport(payload []byte) *nasMessage.ULNASTransport {
	m := nasMessage.NewULNASTransport(0)
	m.SetPayloadContainerType(nasMessage.PayloadContainerTypeSMS)
	m.PayloadContainer.SetLen(uint16(len(payload)))
	m.SetPayloadContainerContents(payload)
	return m
}

func smsActiveUe() (*context.AmfUe, *observer.ObservedLogs) {
	ue, logs := smsTestUe()
	ue.SmsfId, ue.SmsfUri, ue.SmsAllowed = smsTestSmsfID, smsTestSmsfURI, true
	return ue, logs
}

// TS 24.501 5.4.5.2.3 b: the container goes to the SMSF byte for byte; nothing goes back to the UE from here.
func TestUplinkSmsIsForwardedToTheSmsf(t *testing.T) {
	f := stubSmsf(t)
	sent := captureDLNAS(t)
	ue, logs := smsActiveUe()

	err := HandleULNASTransport(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, smsULNASTransport(smsTestCpData))
	if err != nil {
		t.Fatalf("HandleULNASTransport() error = %v", err)
	}

	if len(f.uplinks) != 1 || f.uplinks[0].uri != smsTestSmsfURI ||
		f.uplinks[0].anType != models.ACCESSTYPE__3_GPP_ACCESS || !bytes.Equal(f.uplinks[0].payload, smsTestCpData) {
		t.Fatalf("uplinks = %+v, want the CP-DATA as sent, to %s", f.uplinks, smsTestSmsfURI)
	}
	if len(*sent) != 0 {
		t.Fatalf("DL NAS sent: %+v", *sent)
	}
	lines := logs.FilterMessage("Uplink SMS passed to the SMSF").All()
	if len(lines) != 1 || lines[0].ContextMap()["cp"] != "CP-DATA" {
		t.Fatalf("log lines = %+v", lines)
	}
	noRawSupi(t, logs)
}

// TS 24.501 5.4.5.2.5 b: with no SMSF to forward to, the procedure is aborted: no SMSF call, no DL NAS, no error.
func TestUplinkSmsWithoutSmsOverNasIsDropped(t *testing.T) {
	for _, tc := range []struct {
		name    string
		allowed bool
		uri     string
	}{
		{"not allowed", false, smsTestSmsfURI},
		{"no SMSF", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := stubSmsf(t)
			sent := captureDLNAS(t)
			ue, logs := smsTestUe()
			ue.SmsAllowed, ue.SmsfUri = tc.allowed, tc.uri

			for range 2 {
				if err := HandleULNASTransport(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS,
					smsULNASTransport(smsTestCpData)); err != nil {
					t.Fatalf("HandleULNASTransport() error = %v, want nil", err)
				}
			}
			if len(f.uplinks) != 0 || len(*sent) != 0 {
				t.Fatalf("uplinks=%d DL NAS=%d, want none", len(f.uplinks), len(*sent))
			}
			if n := logs.FilterMessage("Uplink SMS dropped: SMS over NAS is not active for the UE").Len(); n != 1 {
				t.Fatalf("%d drop warnings for two messages, want 1", n)
			}
			noRawSupi(t, logs)
		})
	}
}

// A 404 means the SMSF lost the UE's context: it is restored, and the message sent once more -- once only.
func TestUplinkSmsReactivatesOnceWhenTheSmsfLostTheContext(t *testing.T) {
	for _, tc := range []struct {
		name       string
		uplinkErrs []error
	}{
		{"the retry is taken", []error{consumer.ErrSmsContextNotFound, nil}},
		{"the retry is refused too", []error{consumer.ErrSmsContextNotFound, consumer.ErrSmsContextNotFound}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := stubSmsf(t)
			f.uplinkErrs = tc.uplinkErrs
			sent := captureDLNAS(t)
			ue, _ := smsActiveUe()

			if err := HandleULNASTransport(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS,
				smsULNASTransport(smsTestCpData)); err != nil {
				t.Fatalf("HandleULNASTransport() error = %v", err)
			}
			if len(f.activates) != 1 || f.activates[0].uri != smsTestSmsfURI || len(f.uplinks) != 2 {
				t.Fatalf("activates=%+v uplinks=%d, want one activate and one resend", f.activates, len(f.uplinks))
			}
			if !bytes.Equal(f.uplinks[1].payload, smsTestCpData) || len(*sent) != 0 {
				t.Fatalf("resent % x, DL NAS %d", f.uplinks[1].payload, len(*sent))
			}
		})
	}
}

func TestUplinkSmsErrorDropsTheMessage(t *testing.T) {
	f := stubSmsf(t)
	f.uplinkErrs = []error{errors.New("SMSF uplink SMS: status 503")}
	sent := captureDLNAS(t)
	ue, logs := smsActiveUe()

	if err := HandleULNASTransport(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS,
		smsULNASTransport(smsTestCpData)); err != nil {
		t.Fatalf("HandleULNASTransport() error = %v, want nil", err)
	}
	if len(f.uplinks) != 1 || len(f.activates) != 0 || len(*sent) != 0 {
		t.Fatalf("uplinks=%d activates=%d DL NAS=%d, want one try and nothing else", len(f.uplinks),
			len(f.activates), len(*sent))
	}
	if logs.FilterMessage("Uplink SMS not taken by the SMSF: dropped").Len() != 1 {
		t.Fatal("the drop was not logged")
	}
}

// TS 23.502 4.13.3.2: deregistration, by the UE or the network, deactivates the UE at the SMSF.
func TestDeregistrationDeactivatesSms(t *testing.T) {
	disableKafkaForRelayTest(t)

	deregistrations := []struct {
		name string
		run  func(ue *context.AmfUe)
	}{
		{"UE initiated", func(ue *context.AmfUe) {
			req := nasMessage.NewDeregistrationRequestUEOriginatingDeregistration(0)
			req.SetSwitchOff(1)
			req.SetAccessType(nasMessage.AccessType3GPP)
			_ = HandleDeregistrationRequest(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, req)
		}},
		{"network initiated", func(ue *context.AmfUe) {
			delete(ue.RanUe, models.ACCESSTYPE__3_GPP_ACCESS) // idle: deregistered locally
			_ = NetworkInitiatedDeregistrationProcedure(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS)
		}},
	}

	for _, tc := range deregistrations {
		t.Run(tc.name, func(t *testing.T) {
			f := stubSmsf(t)
			ue, _ := smsActiveUe()

			tc.run(ue)

			if d := f.waitDelete(t); d.uri != smsTestSmsfURI || d.supi != smsTestSupi {
				t.Fatalf("DELETE = %+v, want %s for %s", d, smsTestSmsfURI, smsTestSupi)
			}
			if ue.SmsAllowed || ue.SmsfUri != "" || ue.SmsfId != "" {
				t.Fatalf("smsAllowed=%v smsfUri=%q smsfId=%q, want cleared", ue.SmsAllowed, ue.SmsfUri, ue.SmsfId)
			}
		})

		t.Run(tc.name+" with no SMSF", func(t *testing.T) {
			f := stubSmsf(t)
			ue, _ := smsTestUe()

			tc.run(ue)

			f.noDelete(t)
		})
	}
}

// pendingSms is an MT SMS stored while the UE was paged: N1 only, class SMS, no PDU session.
func pendingSms(t *testing.T, cp []byte) *context.N1N2Message {
	t.Helper()
	return &context.N1N2Message{
		Request: models.N1N2MessageTransferRequest{
			JsonData: &models.N1N2MessageTransferReqData{
				N1MessageContainer: models.NewN1MessageContainer(models.N1MESSAGECLASS_SMS,
					models.RefToBinaryData{ContentId: "binaryDataN1Message"}),
			},
			BinaryDataN1Message: tempBinaryFile(t, "sms.bin", cp),
		},
		N1Msg: append([]byte(nil), cp...),
	}
}

func wantSmsDelivered(t *testing.T, ue *context.AmfUe, sent *[]dlNasSent, cp []byte) {
	t.Helper()
	if len(*sent) != 1 {
		t.Fatalf("%d DL NAS transports, want the pending SMS", len(*sent))
	}
	got := (*sent)[0]
	if got.containerType != nasMessage.PayloadContainerTypeSMS || got.pduSessionID != 0 || !bytes.Equal(got.payload, cp) {
		t.Fatalf("DL NAS = type %d pdu %d % x, want SMS, no PDU session, % x", got.containerType, got.pduSessionID,
			got.payload, cp)
	}
	if ue.N1N2Message != nil {
		t.Fatal("the delivered SMS is still pending")
	}
}

// A paged UE may answer with a mobility registration that has no Allowed PDU session status: the pending SMS goes
// out after the accept. The registration also re-activates SMS at the stored SMSF.
func TestPendingSmsDeliveredAfterMobilityRegistration(t *testing.T) {
	disableKafkaForRelayTest(t)
	f := stubSmsf(t)
	sent := captureDLNAS(t)
	mtCp := []byte{0x89, 0x01, 0x03, 0x01, 0x05, 0x00} // CP-DATA, TI flag set by the SMSF

	ue, _ := newRegisteredUeForNilBinaryTests(t)
	ue.Supi = smsTestSupi
	ue.SmsfId, ue.SmsfUri, ue.SmsAllowed = smsTestSmsfID, smsTestStoredURI, true
	capability := nasType.NewCapability5GMM(nasMessage.RegistrationRequestCapability5GMMType)
	capability.SetLen(13)
	ue.RegistrationRequest = &nasMessage.RegistrationRequest{
		Capability5GMM: capability,
		UpdateType5GS:  smsUpdateType(1),
	}
	ue.N1N2Message = pendingSms(t, mtCp)

	if err := HandleMobilityAndPeriodicRegistrationUpdating(ctxt.Background(), ue,
		models.ACCESSTYPE__3_GPP_ACCESS); err != nil {
		t.Fatalf("HandleMobilityAndPeriodicRegistrationUpdating() error = %v", err)
	}

	wantSmsDelivered(t, ue, sent, mtCp)
	if len(f.activates) != 1 || f.activates[0].uri != smsTestStoredURI || !ue.SmsAllowed {
		t.Fatalf("activates=%+v smsAllowed=%v, want SMS refreshed at the stored SMSF", f.activates, ue.SmsAllowed)
	}
}

// A UE answers paging with a Service Request of type signalling and no Uplink data status: paging is stopped, so
// the pending SMS goes out after the Service Accept or never.
func TestPendingSmsDeliveredAfterSignallingServiceRequest(t *testing.T) {
	disableKafkaForRelayTest(t)
	sent := captureDLNAS(t)
	mtCp := []byte{0x89, 0x01, 0x03, 0x01, 0x05, 0x00}

	self := context.AMF_Self()
	originalGuamis := self.ServedGuamiList
	t.Cleanup(func() { self.ServedGuamiList = originalGuamis })
	self.ServedGuamiList = []models.Guami{{PlmnId: models.PlmnIdNid{Mcc: "001", Mnc: "01"}, AmfId: "cafe00"}}

	ue := newMTServiceUeForNilBinaryTests(t)
	// What the Initial Context Setup Request carrying the accept is built from.
	ue.Kamf = strings.Repeat("00", 32)
	ue.PlmnId = models.PlmnId{Mcc: "001", Mnc: "01"}
	ue.UESecurityCapability.SetLen(2)
	ue.UESecurityCapability.Buffer = []uint8{0xe0, 0xe0}
	ue.AmPolicyAssociation = &models.PolicyAssociation{}
	ue.N1N2Message = pendingSms(t, mtCp)

	req := nasMessage.NewServiceRequest(0)
	req.SetServiceTypeValue(nasMessage.ServiceTypeSignalling)

	if err := HandleServiceRequest(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, req); err != nil {
		t.Fatalf("HandleServiceRequest() error = %v", err)
	}

	wantSmsDelivered(t, ue, sent, mtCp)
}

// A paged UE may answer with service type data, high priority access, or signalling with an Uplink data status; the
// waiting SMS is delivered in every case (it used to be dropped at the end of the handler).
func TestPendingSmsDeliveredAfterEveryServiceType(t *testing.T) {
	for _, tc := range []struct {
		name        string
		serviceType uint8
		uplinkData  bool
	}{
		{"data", nasMessage.ServiceTypeData, false},
		{"high priority access", nasMessage.ServiceTypeHighPriorityAccess, false},
		{"signalling with uplink data status", nasMessage.ServiceTypeSignalling, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disableKafkaForRelayTest(t)
			sent := captureDLNAS(t)
			mtCp := []byte{0x89, 0x01, 0x03, 0x01, 0x05, 0x00}

			self := context.AMF_Self()
			originalGuamis := self.ServedGuamiList
			t.Cleanup(func() { self.ServedGuamiList = originalGuamis })
			self.ServedGuamiList = []models.Guami{{PlmnId: models.PlmnIdNid{Mcc: "001", Mnc: "01"}, AmfId: "cafe00"}}

			ue := newMTServiceUeForNilBinaryTests(t)
			ue.Kamf = strings.Repeat("00", 32)
			ue.PlmnId = models.PlmnId{Mcc: "001", Mnc: "01"}
			ue.UESecurityCapability.SetLen(2)
			ue.UESecurityCapability.Buffer = []uint8{0xe0, 0xe0}
			ue.AmPolicyAssociation = &models.PolicyAssociation{}
			ue.N1N2Message = pendingSms(t, mtCp)

			req := nasMessage.NewServiceRequest(0)
			req.SetServiceTypeValue(tc.serviceType)
			if tc.uplinkData { // names no session this UE has: nothing to re-establish, only the accept
				ie := nasType.NewUplinkDataStatus(nasMessage.ServiceRequestUplinkDataStatusType)
				ie.SetLen(2)
				ie.Buffer = []uint8{0x00, 0x00}
				req.UplinkDataStatus = ie
			}

			if err := HandleServiceRequest(ctxt.Background(), ue, models.ACCESSTYPE__3_GPP_ACCESS, req); err != nil {
				t.Fatalf("HandleServiceRequest() error = %v", err)
			}
			wantSmsDelivered(t, ue, sent, mtCp)
		})
	}
}

// Only an N1-only message is delivered this way: one with N2 information waits for its own procedure.
func TestDeliverPendingN1OnlyLeavesAnN2Message(t *testing.T) {
	sent := captureDLNAS(t)
	ue, _ := smsTestUe()
	pduSessionID := int32(1)
	ue.N1N2Message = &context.N1N2Message{
		Request: models.N1N2MessageTransferRequest{
			JsonData: &models.N1N2MessageTransferReqData{
				PduSessionId: &pduSessionID,
				N1MessageContainer: models.NewN1MessageContainer(models.N1MESSAGECLASS_SM,
					models.RefToBinaryData{ContentId: "n1"}),
				N2InfoContainer: &models.N2InfoContainer{N2InformationClass: models.N2INFORMATIONCLASS_SM},
			},
		},
		N1Msg:  []byte{0x2e},
		N2Info: []byte{0x00},
	}
	pending := ue.N1N2Message

	if err := deliverPendingN1Only(ue, models.ACCESSTYPE__3_GPP_ACCESS, ue.RanUe[models.ACCESSTYPE__3_GPP_ACCESS]); err != nil {
		t.Fatalf("deliverPendingN1Only() error = %v", err)
	}
	if len(*sent) != 0 || ue.N1N2Message != pending {
		t.Fatalf("DL NAS=%d pending=%p, want the message left alone", len(*sent), ue.N1N2Message)
	}
}

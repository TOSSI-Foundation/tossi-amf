// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

/*
 * AMF Statistics exposing to promethus
 *
 */

package metrics

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/TOSSI-Foundation/Tossi-libs/nas/nasMessage"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// AmfStats captures AMF level stats
type AmfStats struct {
	ngapMsg           *prometheus.CounterVec
	gnbSessionProfile *prometheus.GaugeVec
	dbWriteDropped    prometheus.Counter
	unknownSmContext  *prometheus.CounterVec
	ngapAssociations  prometheus.Gauge
	ngapLastMessage   prometheus.Gauge
	registrations     *prometheus.CounterVec
	registrationEnds  *prometheus.CounterVec
	registeredUes     *registeredUesCollector
}

var amfStats *AmfStats

func initAmfStats() *AmfStats {
	return &AmfStats{
		ngapMsg: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ngap_messages_total",
			Help: "ngap interface counters",
		}, []string{"amf_id", "msg_type", "direction", "result", "reason"}),

		gnbSessionProfile: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gnb_session_profile",
			Help: "gNB session Profile",
		}, []string{"id", "ip", "state", "tac"}),

		dbWriteDropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "amf_db_write_dropped_total",
			Help: "Total number of UE context DB writes dropped due to a full write queue.",
		}),

		ngapAssociations: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "amf_ngap_associations",
			Help: "Number of SCTP associations this AMF terminates itself. The listener is " +
				"started in either mode, so in a deployment whose gNBs connect to the SCTP " +
				"load balancer this AMF accepts none and the value stays zero: it counts " +
				"what this process terminates, not what it serves.",
		}),

		ngapLastMessage: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "amf_ngap_last_message_timestamp_seconds",
			Help: "Unix time of the last NGAP message this AMF received and decoded, or zero " +
				"if it has received none. It advances at intake, before the message is " +
				"handled, so a stalled handler behind a live intake still moves it. Exposed " +
				"as a timestamp rather than an age so that staleness is computed at query time.",
		}),

		unknownSmContext: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "amf_ngap_unknown_sm_context_total",
			Help: "PDU sessions named by a RAN message for which this AMF held no SM context. " +
				"Counted per session rather than per message, because one message can name " +
				"several and only some may be unresolvable. The label is 'message' rather " +
				"than 'msg_type' on purpose: it carries the specific NGAP message, where " +
				"ngap_messages_total's msg_type carries procedure names and cannot " +
				"distinguish a UEContextReleaseComplete from a UEContextReleaseRequest.",
		}, []string{"message"}),

		registrations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "amf_registration_attempts_total",
			Help: "Registration Requests the AMF started to handle, by 5GS registration type " +
				"(TS 24.501 9.11.3.7) and requested S-NSSAI. A request naming several S-NSSAIs " +
				"is counted once per distinct S-NSSAI, one naming none under snssai=\"unknown\"; " +
				"an S-NSSAI the AMF does not support is counted under snssai=\"other\".",
		}, []string{"registration_type", "snssai"}),

		registrationEnds: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "amf_registration_outcomes_total",
			Help: "Registration Accept and Registration Reject messages built by the AMF. " +
				"An accept is counted once per distinct S-NSSAI of the Allowed NSSAI it carries, " +
				"with cause=\"none\"; a reject once per distinct requested S-NSSAI, with the 5GMM " +
				"cause (TS 24.501 9.11.3.2). A registration with no S-NSSAI to count is counted " +
				"under snssai=\"unknown\". Registrations ended by an Authentication Reject are " +
				"not counted, since no Registration Reject is sent for them.",
		}, []string{"registration_type", "result", "cause", "snssai"}),

		registeredUes: newRegisteredUesCollector(),
	}
}

func (ps *AmfStats) register() error {
	prometheus.Unregister(ps.ngapMsg)

	if err := prometheus.Register(ps.ngapMsg); err != nil {
		return err
	}
	if err := prometheus.Register(ps.gnbSessionProfile); err != nil {
		return err
	}
	prometheus.Unregister(ps.dbWriteDropped)
	if err := prometheus.Register(ps.dbWriteDropped); err != nil {
		return err
	}
	prometheus.Unregister(ps.ngapAssociations)
	if err := prometheus.Register(ps.ngapAssociations); err != nil {
		return err
	}
	prometheus.Unregister(ps.ngapLastMessage)
	if err := prometheus.Register(ps.ngapLastMessage); err != nil {
		return err
	}
	prometheus.Unregister(ps.unknownSmContext)
	if err := prometheus.Register(ps.unknownSmContext); err != nil {
		return err
	}
	prometheus.Unregister(ps.registrations)
	if err := prometheus.Register(ps.registrations); err != nil {
		return err
	}
	prometheus.Unregister(ps.registrationEnds)
	if err := prometheus.Register(ps.registrationEnds); err != nil {
		return err
	}
	prometheus.Unregister(ps.registeredUes)
	if err := prometheus.Register(ps.registeredUes); err != nil {
		return err
	}
	return nil
}

func init() {
	amfStats = initAmfStats()

	if err := amfStats.register(); err != nil {
		logger.AppLog.Errorw("AMF Stats register failed", "error", err)
	}
}

// HealthHandler answers a liveness probe from check, which reports whether the element
// can serve and why not when it cannot. The check is passed in rather than read from here,
// because the state it describes belongs to the NGAP layer and this package must stay
// importable from it.
func HealthHandler(check func() (bool, string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		healthy, reason := check()

		body := "ok: " + reason + "\n"
		if !healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
			body = "unhealthy: " + reason + "\n"
		}

		if _, err := io.WriteString(w, body); err != nil {
			logger.AppLog.Errorw("Could not write health response", "error", err)
		}
	})
}

// RegisterHealth publishes the liveness endpoint on the same mux and port as /metrics, so
// no new listener is involved.
func RegisterHealth(check func() (bool, string)) {
	http.Handle("/healthz", HealthHandler(check))
}

// InitMetrics initialises AMF stats
func InitMetrics() {
	http.Handle("/metrics", promhttp.Handler())
	if err := http.ListenAndServe(":9089", nil); err != nil {
		logger.InitLog.Errorw("Could not open metrics port", "error", err)
	}
}

// Values of the result label of ngap_messages_total. A SuccessfulOutcome PDU is counted with
// "success" and an UnsuccessfulOutcome PDU with "failure"; an InitiatingMessage has no outcome
// and keeps the empty value it always had. The reason label is left empty.
const (
	NgapResultSuccess = "success"
	NgapResultFailure = "failure"
)

// IncrementNgapMsgStats increments message level stats
func IncrementNgapMsgStats(amfID, msgType, direction, result, reason string) {
	amfID = sanitizeLabelValue(amfID)
	msgType = sanitizeLabelValue(msgType)
	direction = sanitizeLabelValue(direction)
	result = sanitizeLabelValue(result)
	reason = sanitizeLabelValue(reason)
	amfStats.ngapMsg.WithLabelValues(amfID, msgType, direction, result, reason).Inc()
}

// sanitizeLabelValue ensures a string is valid UTF-8 for use as Prometheus label value
func sanitizeLabelValue(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	// If not valid UTF-8, convert to hex representation with prefix
	// to make it clear this is sanitized data
	return "hex:" + hex.EncodeToString([]byte(s))
}

// SetGnbSessProfileStats maintains Session profile info
func SetGnbSessProfileStats(id, ip, state, tac string, count uint64) {
	id = sanitizeLabelValue(id)
	ip = sanitizeLabelValue(ip)
	state = sanitizeLabelValue(state)
	tac = sanitizeLabelValue(tac)
	amfStats.gnbSessionProfile.WithLabelValues(id, ip, state, tac).Set(float64(count))
}

// DeleteGnbSessProfileStats removes one series rather than giving it a value. A gauge that is
// only ever Set holds its last sample once nothing writes it again, so a tracking area the gNB
// has stopped broadcasting cannot be corrected by writing zero from a loop that no longer
// visits it - the series has to go, because the condition it describes no longer exists.
func DeleteGnbSessProfileStats(id, ip, state, tac string) {
	id = sanitizeLabelValue(id)
	ip = sanitizeLabelValue(ip)
	state = sanitizeLabelValue(state)
	tac = sanitizeLabelValue(tac)
	amfStats.gnbSessionProfile.DeleteLabelValues(id, ip, state, tac)
}

// SetNgapAssociations records how many SCTP associations the AMF currently terminates.
// An AMF that has lost every association is indistinguishable from an idle one in its
// logs, which is what this makes visible from outside the pod.
func SetNgapAssociations(count int) {
	amfStats.ngapAssociations.Set(float64(count))
}

// SetNgapLastMessage records that an NGAP message has just been received and decoded.
// Paired with the association count, a timestamp that stops advancing while the count is
// non-zero is a different fault from the count going to zero, and the two are worth
// telling apart.
func SetNgapLastMessage() {
	amfStats.ngapLastMessage.SetToCurrentTime()
}

// IncrementUnknownSmContext counts one PDU session that a RAN message named and this AMF could
// not resolve to an SM context.
func IncrementUnknownSmContext(message string) {
	amfStats.unknownSmContext.WithLabelValues(sanitizeLabelValue(message)).Inc()
}

// IncrementDbWriteDropped increments the counter of UE context writes dropped
// because the async write queue was full.
func IncrementDbWriteDropped() {
	amfStats.dbWriteDropped.Inc()
}

// Label values of the registration metrics. Every value comes from a fixed set or, for
// snssai, from the slices the AMF itself supports; none identifies a UE.
const (
	RegistrationResultAccept = "accept"
	RegistrationResultReject = "reject"
	RegistrationCauseNone    = "none"
	SnssaiLabelUnknown       = "unknown"
	SnssaiLabelOther         = "other"
)

// RegistrationTypeLabel names a 5GS registration type value (TS 24.501 9.11.3.7). Values the
// specification leaves unused are interpreted as initial registration, as the specification
// says and as the AMF does when it handles the request.
func RegistrationTypeLabel(registrationType uint8) string {
	switch registrationType {
	case nasMessage.RegistrationType5GSMobilityRegistrationUpdating:
		return "mobility_updating"
	case nasMessage.RegistrationType5GSPeriodicRegistrationUpdating:
		return "periodic_updating"
	case nasMessage.RegistrationType5GSEmergencyRegistration:
		return "emergency"
	default:
		return "initial"
	}
}

// Cause5GMMLabel names a 5GMM cause value with the nas library's TS 24.501 9.11.3.2 text and
// number, e.g. "Tracking area not allowed (12)". A value the library does not name is
// rendered as "Unknown (n)", so the set stays bounded by the 256 values of the octet.
func Cause5GMMLabel(cause uint8) string {
	if name := nasMessage.Cause5GMMToString(cause); name != "" {
		return name
	}
	return fmt.Sprintf("Unknown (%d)", cause)
}

// SnssaiLabel renders an S-NSSAI as "SST" or "SST-SD", with SD as 6 lowercase hexadecimal
// digits. A value that is not a valid S-NSSAI (TS 23.003 28.4.2) is rendered as "other".
func SnssaiLabel(sst int32, sd string) string {
	if sst < 0 || sst > 255 {
		return SnssaiLabelOther
	}
	if sd == "" {
		return strconv.Itoa(int(sst))
	}
	sd = strings.ToLower(sd)
	if len(sd) != 6 || strings.Trim(sd, "0123456789abcdef") != "" {
		return SnssaiLabelOther
	}
	return strconv.Itoa(int(sst)) + "-" + sd
}

// distinctSnssaiLabels removes repeated labels, and stands "unknown" for an empty list, so
// that one registration adds at most one to each series.
func distinctSnssaiLabels(snssais []string) []string {
	if len(snssais) == 0 {
		return []string{SnssaiLabelUnknown}
	}
	out := make([]string, 0, len(snssais))
	for _, s := range snssais {
		s = sanitizeLabelValue(s)
		if s == "" {
			s = SnssaiLabelUnknown
		}
		found := false
		for _, o := range out {
			if o == s {
				found = true
				break
			}
		}
		if !found {
			out = append(out, s)
		}
	}
	return out
}

// IncrementRegistrationAttempts counts one Registration Request of the given 5GS registration
// type, once per distinct requested S-NSSAI label.
func IncrementRegistrationAttempts(registrationType uint8, snssais []string) {
	regType := RegistrationTypeLabel(registrationType)
	for _, s := range distinctSnssaiLabels(snssais) {
		amfStats.registrations.WithLabelValues(regType, s).Inc()
	}
}

// IncrementRegistrationAccept counts one Registration Accept, once per distinct allowed
// S-NSSAI label.
func IncrementRegistrationAccept(registrationType uint8, snssais []string) {
	regType := RegistrationTypeLabel(registrationType)
	for _, s := range distinctSnssaiLabels(snssais) {
		amfStats.registrationEnds.WithLabelValues(regType, RegistrationResultAccept, RegistrationCauseNone, s).Inc()
	}
}

// IncrementRegistrationReject counts one Registration Reject with its 5GMM cause, once per
// distinct requested S-NSSAI label.
func IncrementRegistrationReject(registrationType uint8, cause5GMM uint8, snssais []string) {
	regType := RegistrationTypeLabel(registrationType)
	cause := Cause5GMMLabel(cause5GMM)
	for _, s := range distinctSnssaiLabels(snssais) {
		amfStats.registrationEnds.WithLabelValues(regType, RegistrationResultReject, cause, s).Inc()
	}
}

// registeredUesCollector exposes amf_registered_ues, computed at scrape time from a source
// the context package provides, so that no increment or decrement can drift from the UE pool.
type registeredUesCollector struct {
	desc   *prometheus.Desc
	mu     sync.RWMutex
	source func() map[string]int
}

const registeredUesHelp = "UEs in the 5GMM-REGISTERED state on an access whose Allowed NSSAI for " +
	"that access holds the S-NSSAI. A UE allowed several S-NSSAIs is counted under each, so the " +
	"series do not sum to the number of registered UEs. Computed from the UE context pool at " +
	"scrape time; slices the AMF supports are exposed with zero when unused."

func newRegisteredUesCollector() *registeredUesCollector {
	return &registeredUesCollector{
		desc: prometheus.NewDesc("amf_registered_ues", registeredUesHelp, []string{"snssai"}, nil),
	}
}

func (c *registeredUesCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

func (c *registeredUesCollector) Collect(ch chan<- prometheus.Metric) {
	c.mu.RLock()
	source := c.source
	c.mu.RUnlock()
	if source == nil {
		return
	}
	for snssai, n := range source() {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(n), sanitizeLabelValue(snssai))
	}
}

// SetRegisteredUesSource names the function amf_registered_ues reads at each scrape: it
// returns the number of registered UEs per S-NSSAI label (see SnssaiLabel).
func SetRegisteredUesSource(source func() map[string]int) {
	amfStats.registeredUes.mu.Lock()
	amfStats.registeredUes.source = source
	amfStats.registeredUes.mu.Unlock()
}

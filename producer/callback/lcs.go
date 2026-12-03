// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package callback

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/TOSSI-Foundation/tossi-amf/consumer"
	amf_context "github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
)

// Content IDs of the binary parts. MultipartEncode names each part after its
// field, and the JSON part must reference that same Content-ID.
const (
	contentIDN1Message      = "binaryDataN1Message"
	contentIDN2Information  = "binaryDataN2Information"
	contentIDNonUeN2InfoOne = "binaryDataN2Information1"
)

// Uplink positioning messages are notified off the NGAP and NAS goroutines,
// but in arrival order for each UE and LMF pair (LPP and NRPPa transactions
// span several messages).
var lcsQueue = newSerialQueue(256, 30*time.Second)

// Function variables so tests can observe or replace the delivery.
var (
	lmfN1NotifyURI = consumer.LmfN1NotifyURI
	lmfN2NotifyURI = consumer.LmfN2NotifyURI
	postMultipart  = postCallbackMultipart
)

// SendLppN1MessageNotify forwards an uplink LPP message to the LMF of its
// LCS session with Namf_Communication_N1MessageNotify (TS 23.273 clause
// 6.11.1 step 7, TS 29.518 clause 5.2.2.3.5.3).
func SendLppN1MessageNotify(ue *amf_context.AmfUe, session *amf_context.LcsSession, lpp []byte) {
	payload := append([]byte(nil), lpp...)
	key := "n1/" + session.LmfInstanceID + "/" + session.Supi
	queued := lcsQueue.run(key, func() {
		uri, subscriptionID := explicitN1Subscription(ue, models.N1MESSAGECLASS_LPP, session.LmfInstanceID)
		if uri == "" {
			var err error
			uri, err = lmfN1NotifyURI(context.Background(), session.LmfInstanceID, session.ServiceInstanceID, models.N1MESSAGECLASS_LPP)
			if err != nil {
				logger.CallbackLog.Errorw("LPP not forwarded to the LMF", "supi", amf_context.MaskID(session.Supi), "error", err)
				return
			}
		}
		tmpFile, err := createTempBinaryFile(payload)
		if err != nil {
			logger.CallbackLog.Errorw("LPP not forwarded to the LMF", "supi", amf_context.MaskID(session.Supi), "error", err)
			return
		}
		defer cleanupTempBinaryFile(tmpFile)

		jsonData := models.N1MessageNotification{
			N1MessageContainer: models.N1MessageContainer{
				N1MessageClass:   models.N1MESSAGECLASS_LPP,
				N1MessageContent: models.RefToBinaryData{ContentId: contentIDN1Message},
			},
		}
		jsonData.SetLcsCorrelationId(session.CorrelationID)
		jsonData.SetSupi(session.Supi)
		if subscriptionID != "" {
			jsonData.SetN1NotifySubscriptionId(subscriptionID)
		}
		request := models.NewN1MessageNotifyRequest()
		request.SetJsonData(jsonData)
		request.SetBinaryDataN1Message(tmpFile)
		deliver(uri, request, session.LmfInstanceID)
	})
	if !queued {
		logger.CallbackLog.Errorw("LPP dropped: notification queue full", "supi", amf_context.MaskID(session.Supi))
	}
}

// SendNrppaN2InfoNotify forwards an uplink UE associated NRPPa PDU to the LMF
// with Namf_Communication_N2InfoNotify (TS 23.273 clause 6.11.2 step 6,
// TS 29.518 clause 5.2.2.3.6.3).
func SendNrppaN2InfoNotify(ue *amf_context.AmfUe, session *amf_context.LcsSession, ranNodeID *models.GlobalRanNodeId,
	nrppaPdu []byte,
) {
	payload := append([]byte(nil), nrppaPdu...)
	key := "n2/" + session.LmfInstanceID + "/" + session.Supi
	queued := lcsQueue.run(key, func() {
		uri, subscriptionID := explicitN2Subscription(ue, models.N2INFORMATIONCLASS_NRPPA, session.LmfInstanceID)
		if uri == "" {
			var err error
			uri, err = lmfN2NotifyURI(context.Background(), session.LmfInstanceID, session.ServiceInstanceID, models.N2INFORMATIONCLASS_NRPPA)
			if err != nil {
				logger.CallbackLog.Errorw("NRPPa not forwarded to the LMF", "supi", amf_context.MaskID(session.Supi), "error", err)
				return
			}
			// Implicit subscription: the correlation ID is what lets the LMF
			// relate the notification to its positioning session.
			subscriptionID = session.CorrelationID
		}
		tmpFile, err := createTempBinaryFile(payload)
		if err != nil {
			logger.CallbackLog.Errorw("NRPPa not forwarded to the LMF", "supi", amf_context.MaskID(session.Supi), "error", err)
			return
		}
		defer cleanupTempBinaryFile(tmpFile)

		jsonData := models.N2InformationNotification{
			N2NotifySubscriptionId: subscriptionID,
			N2InfoContainer:        nrppaContainer(session.LmfInstanceID, contentIDN2Information),
		}
		jsonData.SetLcsCorrelationId(session.CorrelationID)
		if ranNodeID != nil {
			jsonData.SetRanNodeId(*ranNodeID)
		}
		request := models.NewN2InfoNotifyRequest()
		request.SetJsonData(jsonData)
		request.SetBinaryDataN2Information(tmpFile)
		deliver(uri, request, session.LmfInstanceID)
	})
	if !queued {
		logger.CallbackLog.Errorw("NRPPa dropped: notification queue full", "supi", amf_context.MaskID(session.Supi))
	}
}

// SendNrppaNonUeN2InfoNotify forwards an uplink non UE associated NRPPa PDU
// to the LMF named by its Routing ID with
// Namf_Communication_NonUeN2InfoNotify (TS 23.273 clause 6.11.3, TS 29.518
// clause 5.2.2.4.4.2).
func SendNrppaNonUeN2InfoNotify(lmfInstanceID string, ranNodeID *models.GlobalRanNodeId, nrppaPdu []byte) {
	payload := append([]byte(nil), nrppaPdu...)
	key := "non-ue/" + lmfInstanceID
	queued := lcsQueue.run(key, func() {
		var uri, subscriptionID string
		if id, data, ok := amf_context.AMF_Self().FindNonUeN2Subscription(models.N2INFORMATIONCLASS_NRPPA, lmfInstanceID,
			ranNodeID); ok {
			uri, subscriptionID = data.N2NotifyCallbackUri, id
		} else {
			var err error
			uri, err = lmfN2NotifyURI(context.Background(), lmfInstanceID, "", models.N2INFORMATIONCLASS_NRPPA)
			if err != nil {
				logger.CallbackLog.Errorw("Non UE NRPPa not forwarded to the LMF", "lmf", lmfInstanceID, "error", err)
				return
			}
		}
		tmpFile, err := createTempBinaryFile(payload)
		if err != nil {
			logger.CallbackLog.Errorw("Non UE NRPPa not forwarded to the LMF", "lmf", lmfInstanceID, "error", err)
			return
		}
		defer cleanupTempBinaryFile(tmpFile)

		jsonData := models.N2InformationNotification{
			N2NotifySubscriptionId: subscriptionID,
			N2InfoContainer:        nrppaContainer(lmfInstanceID, contentIDNonUeN2InfoOne),
		}
		if ranNodeID != nil {
			jsonData.SetRanNodeId(*ranNodeID)
		}
		request := models.NewNonUeN2InfoNotifyRequest()
		request.SetJsonData(jsonData)
		request.SetBinaryDataN2Information1(tmpFile)
		deliver(uri, request, lmfInstanceID)
	})
	if !queued {
		logger.CallbackLog.Errorw("Non UE NRPPa dropped: notification queue full", "lmf", lmfInstanceID)
	}
}

func nrppaContainer(lmfInstanceID, contentID string) *models.N2InfoContainer {
	ieType := models.NGAPIETYPE_NRPPA_PDU
	return &models.N2InfoContainer{
		N2InformationClass: models.N2INFORMATIONCLASS_NRPPA,
		NrppaInfo: &models.NrppaInformation{
			NfId: lmfInstanceID,
			NrppaPdu: models.N2InfoContent{
				NgapIeType: &ieType,
				NgapData:   models.RefToBinaryData{ContentId: contentID},
			},
		},
	}
}

func deliver(uri string, request any, lmfInstanceID string) {
	httpResponse, err := postMultipart(context.Background(), uri, request)
	defer closeCallbackResponseBody(httpResponse)
	if err != nil || httpResponse == nil || httpResponse.StatusCode >= 300 {
		// The callback may have moved; look the profile up again next time.
		consumer.ForgetLmfProfile(lmfInstanceID)
	}
	logCallbackResponseError(httpResponse, err)
}

// explicitN1Subscription returns an N1N2MessageSubscribe subscription of the
// UE for the class, made by this LMF or by an unnamed NF.
func explicitN1Subscription(ue *amf_context.AmfUe, class models.N1MessageClass, lmfInstanceID string) (string, string) {
	var uri, id string
	ue.N1N2MessageSubscription.Range(func(key, value any) bool {
		s := value.(models.UeN1N2InfoSubscriptionCreateData)
		if s.GetN1MessageClass() != class || s.GetN1NotifyCallbackUri() == "" {
			return true
		}
		if s.GetNfId() != "" && s.GetNfId() != lmfInstanceID {
			return true
		}
		uri, id = s.GetN1NotifyCallbackUri(), strconv.FormatInt(key.(int64), 10)
		return false
	})
	return uri, id
}

// explicitN2Subscription is explicitN1Subscription for N2 information.
func explicitN2Subscription(ue *amf_context.AmfUe, class models.N2InformationClass, lmfInstanceID string) (string, string) {
	var uri, id string
	ue.N1N2MessageSubscription.Range(func(key, value any) bool {
		s := value.(models.UeN1N2InfoSubscriptionCreateData)
		if s.GetN2InformationClass() != class || s.GetN2NotifyCallbackUri() == "" {
			return true
		}
		if s.GetNfId() != "" && s.GetNfId() != lmfInstanceID {
			return true
		}
		uri, id = s.GetN2NotifyCallbackUri(), strconv.FormatInt(key.(int64), 10)
		return false
	})
	return uri, id
}

// serialQueue runs jobs in submission order per key, one worker goroutine per
// active key. A worker exits after being idle for idleTimeout.
type serialQueue struct {
	mu          sync.Mutex
	workers     map[string]chan func()
	depth       int
	idleTimeout time.Duration
}

func newSerialQueue(depth int, idleTimeout time.Duration) *serialQueue {
	return &serialQueue{workers: make(map[string]chan func()), depth: depth, idleTimeout: idleTimeout}
}

// run queues job under key. It never blocks; it returns false when the key's
// queue is full.
func (q *serialQueue) run(key string, job func()) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	ch, ok := q.workers[key]
	if !ok {
		ch = make(chan func(), q.depth)
		q.workers[key] = ch
		go q.work(key, ch)
	}
	select {
	case ch <- job:
		return true
	default:
		return false
	}
}

func (q *serialQueue) work(key string, ch chan func()) {
	idle := time.NewTimer(q.idleTimeout)
	defer idle.Stop()
	for {
		select {
		case job := <-ch:
			runJob(key, job)
			idle.Reset(q.idleTimeout)
		case <-idle.C:
			q.mu.Lock()
			if len(ch) == 0 {
				delete(q.workers, key)
				q.mu.Unlock()
				return
			}
			q.mu.Unlock()
			idle.Reset(q.idleTimeout)
		}
	}
}

func runJob(key string, job func()) {
	defer func() {
		if r := recover(); r != nil {
			logger.CallbackLog.Errorw("LCS notification failed", "key", key, "panic", fmt.Sprint(r))
		}
	}()
	job()
}

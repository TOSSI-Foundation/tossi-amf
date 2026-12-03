// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TOSSI-Foundation/Tossi-libs/openapi/models"
	"github.com/google/uuid"
)

// lcsSessionIdleTimeout bounds how long an LCS session is kept after its last
// use. Positioning sessions last seconds; deferred location uses its own
// correlation per event report.
const lcsSessionIdleTimeout = 10 * time.Minute

// LcsSession binds an LCS correlation ID to the LMF serving it and to the
// target UE (TS 23.273 clause 6.11, TS 29.518 clause 5.2.2.3).
type LcsSession struct {
	CorrelationID     string
	LmfInstanceID     string
	ServiceInstanceID string
	Supi              string
	lastUsed          atomic.Int64
}

func (s *LcsSession) touch() { s.lastUsed.Store(time.Now().UnixNano()) }

func (s *LcsSession) idle(now time.Time) bool {
	return now.Sub(time.Unix(0, s.lastUsed.Load())) > lcsSessionIdleTimeout
}

var (
	lcsSessions sync.Map // correlation ID -> *LcsSession

	nonUeN2Subscriptions  sync.Map // subscription ID -> models.NonUeN2InfoSubscriptionCreateData
	nonUeN2SubscriptionID atomic.Int64
)

// StoreLcsSession records or refreshes the LMF serving a correlation ID.
func (context *AMFContext) StoreLcsSession(correlationID, lmfInstanceID, serviceInstanceID, supi string) *LcsSession {
	now := time.Now()
	lcsSessions.Range(func(key, value any) bool {
		if value.(*LcsSession).idle(now) {
			lcsSessions.Delete(key)
		}
		return true
	})
	s := &LcsSession{
		CorrelationID:     correlationID,
		LmfInstanceID:     lmfInstanceID,
		ServiceInstanceID: serviceInstanceID,
		Supi:              supi,
	}
	s.touch()
	lcsSessions.Store(correlationID, s)
	return s
}

// LcsSessionByCorrelationID returns the session of an LCS correlation ID.
func (context *AMFContext) LcsSessionByCorrelationID(correlationID string) (*LcsSession, bool) {
	value, ok := lcsSessions.Load(correlationID)
	if !ok {
		return nil, false
	}
	s := value.(*LcsSession)
	if s.idle(time.Now()) {
		lcsSessions.Delete(correlationID)
		return nil, false
	}
	s.touch()
	return s, true
}

// LcsSessionForUeAndLmf returns the most recently used session between a UE
// and an LMF instance. Used for uplink NRPPa, which carries the LMF Routing ID
// but no correlation ID.
func (context *AMFContext) LcsSessionForUeAndLmf(supi, lmfInstanceID string) (*LcsSession, bool) {
	var found *LcsSession
	now := time.Now()
	lcsSessions.Range(func(_, value any) bool {
		s := value.(*LcsSession)
		if s.Supi != supi || s.LmfInstanceID != lmfInstanceID || s.idle(now) {
			return true
		}
		if found == nil || s.lastUsed.Load() > found.lastUsed.Load() {
			found = s
		}
		return true
	})
	if found == nil {
		return nil, false
	}
	found.touch()
	return found, true
}

// RemoveLcsSessionsForUe drops every session of a UE, e.g. on deregistration.
func (context *AMFContext) RemoveLcsSessionsForUe(supi string) {
	lcsSessions.Range(func(key, value any) bool {
		if value.(*LcsSession).Supi == supi {
			lcsSessions.Delete(key)
		}
		return true
	})
}

// AllocateLcsCorrelationID returns a new LCS correlation ID. TS 29.572 types it
// as a string of 1 to 255 characters; a UUID keeps it unique across AMF sets.
func (context *AMFContext) AllocateLcsCorrelationID() string {
	return uuid.NewString()
}

// RoutingIDFromNfInstanceID encodes an LMF NF instance ID as the NGAP Routing
// ID: the 16 octets of the UUID (TS 38.413 clause 9.3.3.13, TS 29.518 table
// 6.1.6.2.29-1 nfId).
func RoutingIDFromNfInstanceID(nfInstanceID string) ([]byte, error) {
	id, err := uuid.Parse(nfInstanceID)
	if err != nil {
		return nil, fmt.Errorf("nf instance id %q is not a UUID: %w", nfInstanceID, err)
	}
	b := id
	return b[:], nil
}

// NfInstanceIDFromRoutingID decodes an NGAP Routing ID back to the NF
// instance ID it was built from.
func NfInstanceIDFromRoutingID(routingID []byte) (string, error) {
	id, err := uuid.FromBytes(routingID)
	if err != nil {
		return "", fmt.Errorf("routing id of %d octets is not a UUID: %w", len(routingID), err)
	}
	return id.String(), nil
}

// AddNonUeN2Subscription stores a NonUeN2InfoSubscribe request and returns
// its subscription ID (TS 29.518 clause 5.2.2.4.2).
func (context *AMFContext) AddNonUeN2Subscription(data models.NonUeN2InfoSubscriptionCreateData) string {
	id := strconv.FormatInt(nonUeN2SubscriptionID.Add(1), 10)
	nonUeN2Subscriptions.Store(id, data)
	return id
}

// RemoveNonUeN2Subscription deletes a subscription; false if it is unknown.
func (context *AMFContext) RemoveNonUeN2Subscription(id string) bool {
	_, ok := nonUeN2Subscriptions.LoadAndDelete(id)
	return ok
}

// FindNonUeN2Subscription returns the subscription matching an N2 information
// class, the subscribing NF instance and the sending RAN node. Subscriptions
// without a node list match any node.
func (context *AMFContext) FindNonUeN2Subscription(class models.N2InformationClass, nfInstanceID string,
	ranNodeID *models.GlobalRanNodeId,
) (string, models.NonUeN2InfoSubscriptionCreateData, bool) {
	var (
		foundID   string
		foundData models.NonUeN2InfoSubscriptionCreateData
		found     bool
	)
	nonUeN2Subscriptions.Range(func(key, value any) bool {
		data := value.(models.NonUeN2InfoSubscriptionCreateData)
		if data.N2InformationClass != class {
			return true
		}
		if nfInstanceID != "" && data.GetNfId() != nfInstanceID {
			return true
		}
		if len(data.GlobalRanNodeList) > 0 && !ranNodeInList(ranNodeID, data.GlobalRanNodeList) {
			return true
		}
		foundID, foundData, found = key.(string), data, true
		return false
	})
	return foundID, foundData, found
}

// NgRanNodes returns the connected NG-RAN nodes (gNB, ng-eNB) that match the
// list, or every connected NG-RAN node when the list is empty. The pool can
// hold one RAN under several keys, so results are de-duplicated.
func (context *AMFContext) NgRanNodes(list []models.GlobalRanNodeId) []*AmfRan {
	seen := make(map[*AmfRan]bool)
	var rans []*AmfRan
	context.AmfRanPool.Range(func(_, value any) bool {
		ran := value.(*AmfRan)
		if seen[ran] || ran.RanId == nil || (ran.RanId.GNbId == nil && ran.RanId.NgeNbId == nil) {
			return true
		}
		if len(list) > 0 && !ranNodeInList(ran.RanId, list) {
			return true
		}
		seen[ran] = true
		rans = append(rans, ran)
		return true
	})
	return rans
}

func ranNodeInList(id *models.GlobalRanNodeId, list []models.GlobalRanNodeId) bool {
	if id == nil {
		return false
	}
	for i := range list {
		if SameRanNode(id, &list[i]) {
			return true
		}
	}
	return false
}

// SameRanNode compares two global RAN node IDs by value. Hex strings are
// compared without regard to case (TS 29.571 clause 5.4.4.28).
func SameRanNode(a, b *models.GlobalRanNodeId) bool {
	if a.PlmnId.Mcc != b.PlmnId.Mcc || a.PlmnId.Mnc != b.PlmnId.Mnc {
		return false
	}
	switch {
	case a.GNbId != nil && b.GNbId != nil:
		return a.GNbId.BitLength == b.GNbId.BitLength && strings.EqualFold(a.GNbId.GNBValue, b.GNbId.GNBValue)
	case a.NgeNbId != nil && b.NgeNbId != nil:
		return strings.EqualFold(*a.NgeNbId, *b.NgeNbId)
	case a.N3IwfId != nil && b.N3IwfId != nil:
		return strings.EqualFold(*a.N3IwfId, *b.N3IwfId)
	}
	return false
}

// RemoveLcsSession drops one session, e.g. when its location request ends.
func (context *AMFContext) RemoveLcsSession(correlationID string) {
	lcsSessions.Delete(correlationID)
}

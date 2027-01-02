package manager

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"reflect"
	"sort"
	"time"

	"github.com/illmouse/wgoctopus/internal/state"
)

// ErrBoundPlanRefused means execution was refused before any mutation.
var ErrBoundPlanRefused = errors.New("bound plan refused before execution")

// BoundPlan describes the complete supported transaction, not general Apply.
// Unsupported or unowned resource effects fail closed during compilation.
type BoundPlan struct {
	Operations       []ReviewedOperation `json:"operations"`
	ID               string              `json:"plan_id"`
	ExpiresAt        time.Time           `json:"expires_at"`
	Scope            string              `json:"scope"`
	DesiredRevision  uint64              `json:"desired_revision"`
	DesiredChecksum  string              `json:"desired_checksum"`
	ObservedRevision int64               `json:"observed_revision"`
	ObservedChecksum string              `json:"observed_checksum"`
	Interfaces       []DevicePreview     `json:"interfaces"`
	Effects          []string            `json:"effects"`
}

type retainedPlan struct {
	envelope planEnvelope
	version  managerVersion
	expires  time.Time
}

// CompileBoundPlan freezes a server-owned plan. Unsupported effects are refused,
// rather than silently delegated to the legacy Apply implementation.
func (m *Manager) CompileBoundPlan(v state.State) (BoundPlan, error) {
	return m.CompileBoundPlanContext(context.Background(), v)
}

// CompileBoundPlanContext checks cancellation before retaining a plan.
func (m *Manager) CompileBoundPlanContext(ctx context.Context, v state.State) (BoundPlan, error) {
	if err := ctx.Err(); err != nil {
		return BoundPlan{}, err
	}
	if err := lockContext(ctx, &m.mu); err != nil {
		return BoundPlan{}, err
	}
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return BoundPlan{}, err
	}
	if m.stopped {
		return BoundPlan{}, ErrBoundPlanRefused
	}
	if err := m.retireFrozenMarker(); err != nil {
		return BoundPlan{}, err
	}
	e, err := m.collectPlanLocked(v)
	if err != nil {
		return BoundPlan{}, err
	}
	normalizeBoundObservation(&e)
	if err := m.validateBoundDomains(&e); err != nil {
		return BoundPlan{}, err
	}
	now := time.Now()
	for id, p := range m.boundPlans {
		if !p.expires.After(now) {
			delete(m.boundPlans, id)
		}
	}
	if len(m.boundPlans) >= 128 {
		return BoundPlan{}, errors.New("plan capacity exhausted")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return BoundPlan{}, err
	}
	id := hex.EncodeToString(nonce[:])
	expiry := now.Add(120 * time.Second)
	version := m.planVersionWithHook(m.beforeBoundPlanVersion)
	if err := ctx.Err(); err != nil {
		return BoundPlan{}, err
	}
	if m.boundPlans == nil {
		m.boundPlans = make(map[string]retainedPlan)
	}
	m.boundPlans[id] = retainedPlan{e, version, expiry}
	return BoundPlan{ID: id, ExpiresAt: expiry, Scope: "frozen_node_operations_v1", DesiredRevision: e.desiredRevision, DesiredChecksum: e.desiredChecksum, ObservedRevision: e.appliedRevision, ObservedChecksum: e.appliedChecksum, Interfaces: e.devices, Effects: []string{"daemon", "link", "uapi", "firewall", "routing", "hop", "store"}, Operations: reviewedOperations(e)}, nil
}

// ExecuteBoundPlan consumes before checking freshness; failures cannot be retried
// with the same plan. No planning or silent refresh happens after consumption.
func (m *Manager) ExecuteBoundPlan(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.boundPlans[id]
	delete(m.boundPlans, id)
	if m.stopped || !ok || !p.expires.After(time.Now()) || m.checkFrozenMarker() != nil || m.planVersion() != p.version {
		return ErrBoundPlanRefused
	}
	fresh, err := m.collectPlanLocked(p.envelope.desired)
	normalizeBoundObservation(&fresh)
	if err != nil || m.validateBoundDomains(&fresh) != nil || !reflect.DeepEqual(fresh, p.envelope) {
		return ErrBoundPlanRefused
	}
	err = m.executeFrozenLocked(p.envelope, p.version)
	if err != nil && !m.frozenPartial {
		return ErrBoundPlanRefused
	}
	return err
}

// Traffic counters and handshake timestamps do not affect configuration. Endpoint
// roaming remains a freshness conflict because an endpoint can be overwritten.
func normalizeBoundObservation(e *planEnvelope) {
	for i := range e.devices {
		sort.Strings(e.devices[i].Dangerous)
	}
	for i := range e.observations {
		sort.Strings(e.observations[i].plan.Dangerous)
		for key, peer := range e.observations[i].live.Peers {
			peer.RxBytes, peer.TxBytes = 0, 0
			peer.LastHandshakeSec, peer.LastHandshakeNSec = 0, 0
			e.observations[i].live.Peers[key] = peer
		}
	}
}

package manager

import (
	"errors"
	"github.com/illmouse/wgoctopus/internal/reconcile"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

type deviceObservation struct {
	name string
	live uapi.Live
	plan reconcile.PlanResult
}

func (deviceObservation) String() string   { return "[redacted]" }
func (deviceObservation) GoString() string { return "[redacted]" }

type planDomain struct {
	domain   string
	complete bool
	reasons  []string
}

// planEnvelope owns secret-bearing inputs and is not executable.
type planEnvelope struct {
	desired         state.State
	desiredRevision uint64
	desiredChecksum string
	appliedRevision int64
	appliedChecksum string
	lifecycle       lifecycleSnapshot
	intents         desiredOperations
	devices         []DevicePreview
	observations    []deviceObservation
	domains         []planDomain
	authoritative   bool
}

func (planEnvelope) String() string   { return "[redacted]" }
func (planEnvelope) GoString() string { return "[redacted]" }

type managerVersion struct {
	revision        int64
	checksum        string
	desiredChecksum string
	hopApplied      bool
}

func (m *Manager) planVersion() managerVersion {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	return managerVersion{m.appliedRevision, m.checksum, m.desired.Checksum(), m.hopWasApplied}
}

// The manager lock does not prevent external changes to observed state.
func (m *Manager) collectPlanLocked(v state.State) (planEnvelope, error) {
	v = cloneOperationState(v)
	intents, err := compileDesiredOperations(v)
	if err != nil {
		return planEnvelope{}, errors.New("invalid desired state")
	}
	before := m.planVersion()
	lifecycle, err := m.snapshotLifecycleLocked()
	if err != nil {
		return planEnvelope{}, errors.New("lifecycle snapshot unavailable")
	}
	var observations []deviceObservation
	devices, err := m.previewDevicesLocked(v, &observations)
	if err != nil {
		return planEnvelope{}, errors.New("device snapshot unavailable")
	}
	after := m.planVersion()
	if before != after {
		return planEnvelope{}, errors.New("manager state changed during planning")
	}
	e := planEnvelope{desired: v, desiredRevision: uint64(v.Revision), desiredChecksum: v.Checksum(), appliedRevision: before.revision, appliedChecksum: before.checksum, lifecycle: lifecycle, intents: intents, devices: devices, observations: observations}
	e.domains = []planDomain{
		{domain: "daemon", reasons: []string{"readiness_unknown", "removal_inventory_incomplete"}},
		{domain: "store", reasons: []string{"save_effect_not_planned"}},
		{domain: "uapi", reasons: []string{"removed_devices_not_observed", "external_state_not_atomic"}},
		{domain: "link", reasons: []string{"link_effects_not_planned", "removal_inventory_incomplete"}},
		{domain: "firewall", reasons: []string{"effects_not_composed"}},
		{domain: "routing", reasons: []string{"ownership_unverified", "effects_not_composed"}},
		{domain: "hop", reasons: []string{"effects_not_composed"}},
	}
	e.authoritative = true
	for _, domain := range e.domains {
		if !domain.complete {
			e.authoritative = false
		}
	}
	return e, nil
}

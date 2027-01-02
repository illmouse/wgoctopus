package manager

import (
	"errors"
	"github.com/illmouse/wgoctopus/internal/reconcile"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

type deviceObservation struct {
	name   string
	absent bool
	live   uapi.Live
	plan   reconcile.PlanResult
}

func (deviceObservation) String() string   { return "[redacted]" }
func (deviceObservation) GoString() string { return "[redacted]" }

type planDomain struct {
	domain         string
	complete       bool
	reasons        []string
	plannedEffects []string
}

// planEnvelope owns secret-bearing inputs and is not executable.
type planEnvelope struct {
	sequence        []frozenOperation
	desired         state.State
	desiredRevision uint64
	desiredChecksum string
	appliedRevision int64
	appliedChecksum string
	lifecycle       lifecycleSnapshot
	intents         desiredOperations
	devices         []DevicePreview
	observations    []deviceObservation
	daemonEffects   []daemonEffect
	storeEffect     storeEffect
	firewall        firewallObservation
	links           linkObservation
	routing         routingObservation
	hop             hopObservation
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
	return m.planVersionWithHook(nil)
}

func (m *Manager) planVersionWithHook(hook func()) managerVersion {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()
	if hook != nil {
		hook()
	}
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
	fileStore := m.Store.(FileStore) // snapshotLifecycleLocked verified this concrete type.
	storeEffect, err := planStoreEffect(v, lifecycle.persisted, fileStore.Store.Dir)
	if err != nil {
		return planEnvelope{}, errors.New("store effect unavailable")
	}
	daemonEffects := planDaemonEffects(v, lifecycle.processes)
	var observations []deviceObservation
	devices, err := m.previewDevicesLocked(v, lifecycle.processes, &observations)
	if err != nil {
		return planEnvelope{}, errors.New("device snapshot unavailable")
	}
	firewall := m.planFirewall(v, lifecycle.processes)
	links := m.planLinks(v, lifecycle.processes, devices, firewall)
	routing := m.planRouting(v, lifecycle.processes, firewall)
	hop := m.planHop(v, before.hopApplied, firewall)
	after := m.planVersion()
	if before != after {
		return planEnvelope{}, errors.New("manager state changed during planning")
	}
	e := planEnvelope{desired: v, desiredRevision: uint64(v.Revision), desiredChecksum: v.Checksum(), appliedRevision: before.revision, appliedChecksum: before.checksum, lifecycle: lifecycle, intents: intents, devices: devices, observations: observations, daemonEffects: daemonEffects, storeEffect: storeEffect, firewall: firewall, links: links, routing: routing, hop: hop}
	planReplacementLinks(&e)
	if err := composeHopFinish(&e); err != nil {
		return planEnvelope{}, err
	}
	e.sequence = buildFrozenSequence(e)
	e.domains = []planDomain{
		{domain: "daemon", plannedEffects: []string{"ensure_calls", "managed_start_needed", "managed_removal_candidates"}, reasons: []string{"readiness_unknown", "unmanaged_socket_device_unknown", "removal_inventory_incomplete"}},
		{domain: "store", plannedEffects: []string{"save_bytes_and_modes"}, reasons: []string{"filesystem_metadata_unobserved", "external_state_not_atomic"}},
		{domain: "uapi", reasons: []string{"removed_devices_not_observed", "external_state_not_atomic"}},
		{domain: "link", plannedEffects: linkStageNames(e.links.stages), reasons: e.links.reasons},
		{domain: "firewall", plannedEffects: firewallStageNames(firewall.stages), reasons: firewall.reasons},
		{domain: "routing", reasons: routing.reasons},
		{domain: "hop", complete: hop.complete, reasons: hop.reasons},
	}
	e.authoritative = true
	for _, domain := range e.domains {
		if !domain.complete {
			e.authoritative = false
		}
	}
	return e, nil
}

package manager

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"reflect"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

// executeFrozen serializes a complete, server-owned envelope with manager mutations.
func (m *Manager) executeFrozen(e planEnvelope, expected managerVersion) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.executeFrozenLocked(e, expected)
}

// executeFrozenLocked executes a consumed server-owned reviewed plan.
// The caller must own m.mu and consume a server-owned, identity-bound approval
// before calling it. All preflight validation precedes the first mutation.
func (m *Manager) executeFrozenLocked(e planEnvelope, expected managerVersion) (result error) {
	if m.stopped {
		return ErrBoundPlanRefused
	}
	started := false
	defer func() {
		if result != nil && started && !m.frozenPartial {
			m.recordFrozenFailure("sequence")
		}
		if started || m.frozenPartial {
			m.notifyBoot(result)
		}
	}()
	if err := m.checkFrozenMarker(); err != nil {
		return err
	}
	if err := validateFrozenSequence(e); err != nil {
		return err
	}
	if !e.authoritative || len(e.domains) == 0 {
		return errors.New("incomplete plan")
	}
	for _, domain := range e.domains {
		if !domain.complete {
			return errors.New("incomplete plan")
		}
		// Other domains need their own exact executor before they are enabled.
		if domain.domain != "uapi" && domain.domain != "store" && domain.domain != "link" && domain.domain != "firewall" && domain.domain != "daemon" && domain.domain != "routing" && domain.domain != "hop" {
			return errors.New("unsupported plan domain")
		}
	}
	if m.planVersion() != expected || e.appliedRevision != expected.revision || e.appliedChecksum != expected.checksum || e.desired.Checksum() != e.desiredChecksum {
		return errors.New("stale plan")
	}
	fileStore, ok := m.Store.(FileStore)
	if !ok {
		return errors.New("store snapshot unavailable")
	}
	if err := validateStoreEffect(e, fileStore); err != nil {
		return err
	}
	persisted, err := fileStore.snapshot()
	if err != nil || !reflect.DeepEqual(persisted, e.lifecycle.persisted) {
		return errors.New("stale store")
	}
	if m.Firewall != nil {
		if err := m.preflightFirewall(e); err != nil {
			return err
		}
	}
	if err := m.preflightHop(e); err != nil {
		return err
	}
	if err := m.preflightDomains(e); err != nil {
		return err
	}
	linkCovered := false
	for _, op := range e.sequence {
		if op.kind == frozenLink {
			linkCovered = true
			if err := m.preflightLink(e, op); err != nil {
				return err
			}
		}
	}
	if m.Links != nil && !linkCovered {
		return errors.New("configured link backend has no frozen coverage")
	}
	devices := make(map[string]uapi.Device, len(e.observations))
	for _, observation := range e.observations {
		var device uapi.Device = uapi.Client{Socket: filepath.Join(m.socketDir(), observation.name+".sock")}
		if m.Device != nil {
			device = m.Device(observation.name)
		}
		absenceConfirmed := false
		if observation.absent {
			for _, op := range e.sequence {
				if op.kind == frozenDaemon && op.target == observation.name && op.launch != nil {
					absenceConfirmed = true
				}
			}
		}
		if !absenceConfirmed {
			live, err := device.Get()
			current := planEnvelope{observations: []deviceObservation{{live: live}}}
			normalizeBoundObservation(&current)
			if err != nil || !reflect.DeepEqual(current.observations[0].live, observation.live) {
				return errors.New("stale device")
			}
		}
		if _, exists := devices[observation.name]; exists {
			return errors.New("ambiguous device target")
		}
		devices[observation.name] = device
	}
	for _, op := range e.sequence {
		if op.kind == frozenUAPI && (op.uapi == nil || devices[op.target] == nil) {
			return errors.New("invalid frozen device payload")
		}
		if op.kind == frozenStore && op.store == nil {
			return errors.New("invalid frozen store payload")
		}
	}
	if err := createFrozenMarker(fileStore.Store.Dir); err != nil {
		m.frozenPartial = true
		m.stateMu.Lock()
		m.runtimeVerified = false
		m.applyVerified = false
		m.stateMu.Unlock()
		return errors.New("cannot persist execution marker")
	}
	// External writers can race after preflight; manager locking is process-local.
	m.stateMu.Lock()
	m.runtimeVerified = false
	m.applyVerified = false
	m.runtimeGeneration++
	m.applyGeneration++
	m.restartEligible = nil
	m.stateMu.Unlock()
	started = true
	runner := &checkedFrozenRunner{manager: m, envelope: e, devices: devices, fileStore: fileStore, firewallState: e.firewall.initial}
	if err := runFrozenSequence(e.sequence, runner); err != nil {
		return err
	}
	if err := removeFrozenMarker(fileStore.Store.Dir); err != nil {
		return errors.New("cannot durably remove execution marker")
	}
	m.stateMu.Lock()
	m.mutationUncertain = false
	m.failedSaveChecksum = ""
	m.desired = cloneOperationState(e.desired)
	m.hopWasApplied = e.desired.Hop != nil
	m.appliedRevision = int64(e.desired.Revision)
	m.checksum = e.desiredChecksum
	m.processEvidence = runner.evidence
	m.applyVerified = true
	for name, token := range m.restartEligible {
		if snapshot, ok := runner.evidence[name]; ok && snapshot.ExitGeneration >= token {
			delete(m.restartEligible, name)
		}
	}
	m.runtimeVerified = len(m.restartEligible) == 0
	m.stateMu.Unlock()
	return nil
}

func validateStoreEffect(e planEnvelope, s FileStore) error {
	effect := e.storeEffect
	persisted := e.lifecycle.persisted
	invalid := errors.New("invalid frozen store effect")
	if s.Store.Dir == "" || effect.path != filepath.Join(s.Store.Dir, "state.json") ||
		effect.directoryMode != 0700 || effect.fileMode != 0600 ||
		effect.existed != persisted.exists || effect.version != persisted.version {
		return invalid
	}
	content, err := json.Marshal(e.desired)
	if err != nil || e.desired.Validate() != nil || !bytes.Equal(content, effect.content) {
		return invalid
	}
	changed := !persisted.exists || sha256.Sum256(effect.content) != persisted.version
	if effect.contentChanged != changed {
		return invalid
	}
	return nil
}

// An operation can change state even when it reports failure.
func (m *Manager) recordFrozenFailure(domain string) {
	m.stateMu.Lock()
	m.runtimeVerified = false
	m.applyVerified = false
	m.stateMu.Unlock()
	m.frozenPartial = true
	m.warnings = append(m.warnings, "frozen execution failed; live state may be partially changed")
	slog.Error("frozen execution failed with uncertain effects", "domain", domain)
}

type checkedFrozenRunner struct {
	manager        *Manager
	envelope       planEnvelope
	devices        map[string]uapi.Device
	fileStore      FileStore
	firewallState  netsetup.FirewallSnapshot
	evidence       map[string]daemon.LifecycleSnapshot
	saveSerialized func([]byte) error
}

func (r *checkedFrozenRunner) launcher() frozenLauncher {
	return r.manager.Daemons.(*daemon.Supervisor)
}
func (r *checkedFrozenRunner) checkLaunch(op frozenOperation) error {
	return r.manager.preflightFrozenLaunch(op, r.manager.Daemons.(*daemon.Supervisor))
}

func (r *checkedFrozenRunner) run(op frozenOperation, receipts map[string]daemon.LaunchReceipt) error {
	switch op.kind {
	case frozenHop:
		var err error
		r.firewallState, err = r.manager.dispatchHop(r.envelope, op, r.firewallState)
		if err != nil {
			return err
		}
	case frozenDaemon:
		if err := r.manager.dispatchDaemon(op); err != nil {
			return err
		}
	case frozenRouting:
		if err := r.manager.dispatchRouting(op); err != nil {
			return err
		}
	case frozenFirewall:
		backend := r.manager.Firewall.(netsetup.IPTables)
		if err := backend.ApplyFrozenFirewall(r.firewallState, *op.firewall); err != nil {
			r.manager.recordFrozenFailure("firewall")
			return err
		}
		r.firewallState, _ = netsetup.ValidateFrozenFirewall(r.firewallState, *op.firewall)
	case frozenLink:
		if err := r.manager.dispatchLink(r.envelope, op, receipts); err != nil {
			return err
		}
	case frozenUAPI:
		if op.requiresLaunchReceipt {
			if _, ok := receipts[op.target]; !ok {
				return errors.New("replacement launch receipt unavailable")
			}
		}
		if len(op.uapi.Fields) != 0 || len(op.uapi.Peers) != 0 {
			device := r.devices[op.target]
			if receipt, ok := receipts[op.target]; ok {
				supervisor := r.manager.Daemons.(*daemon.Supervisor)
				device = uapi.Client{Socket: filepath.Join(r.manager.socketDir(), op.target+".sock"), ValidateConn: func(conn *net.UnixConn) error { return supervisor.ValidateLaunchConn(receipt, conn) }}
			}
			if err := device.Set(*op.uapi); err != nil {
				r.manager.recordFrozenFailure("uapi")
				return err
			}
		}
	case frozenStore:
		if err := r.verifyRuntime(receipts); err != nil {
			return err
		}
		save := r.saveSerialized
		if save == nil {
			save = r.fileStore.Store.SaveSerialized
		}
		if err := save(op.store.content); err != nil {
			r.manager.failedSaveChecksum = r.envelope.desired.Checksum()
			r.manager.recordFrozenFailure("store")
			return err
		}
		if provider, ok := r.manager.Daemons.(snapshotProvider); ok {
			for name, evidence := range r.evidence {
				current := provider.LifecycleSnapshot(name)
				if !liveSnapshot(current) || current.ProcessGeneration != evidence.ProcessGeneration || current.ExitGeneration != evidence.ExitGeneration {
					return errors.New("daemon changed while saving reviewed runtime state")
				}
			}
		}
	}
	return nil
}

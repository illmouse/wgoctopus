package manager

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"reflect"

	"github.com/illmouse/wgoctopus/internal/uapi"
)

// executeFrozen serializes a complete, server-owned envelope with manager mutations.
func (m *Manager) executeFrozen(e planEnvelope, expected managerVersion) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.executeFrozenLocked(e, expected)
}

// executeFrozenLocked is the mutation primitive for a future complete plan.
// The caller must own m.mu and consume a server-owned, identity-bound approval
// before calling it. The current collector never produces an authoritative
// envelope, so no existing endpoint can reach these mutations.
func (m *Manager) executeFrozenLocked(e planEnvelope, expected managerVersion) error {
	if m.frozenPartial {
		return errors.New("previous frozen execution has uncertain effects")
	}
	if err := validateFrozenSequence(e); err != nil {
		return err
	}
	// This primitive cannot stand in for the side effects of configured managers.
	if m.Daemons != nil || m.Links != nil || m.Firewall != nil || m.Router != nil || m.Hop != nil {
		return errors.New("unsupported manager effects")
	}
	if !e.authoritative || len(e.domains) == 0 {
		return errors.New("incomplete plan")
	}
	for _, domain := range e.domains {
		if !domain.complete {
			return errors.New("incomplete plan")
		}
		// Other domains need their own exact executor before they are enabled.
		if domain.domain != "uapi" && domain.domain != "store" {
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
	devices := make([]uapi.Device, len(e.observations))
	for i, observation := range e.observations {
		var device uapi.Device = uapi.Client{Socket: filepath.Join(m.socketDir(), observation.name+".sock")}
		if m.Device != nil {
			device = m.Device(observation.name)
		}
		live, err := device.Get()
		if err != nil || !reflect.DeepEqual(live, observation.live) {
			return errors.New("stale device")
		}
		devices[i] = device
	}
	// External UAPI or filesystem writers can race after these reads. The
	// manager lock serializes manager mutations, not external processes.
	for i, observation := range e.observations {
		ops := observation.plan.Ops
		if len(ops.Fields) != 0 || len(ops.Peers) != 0 {
			if err := devices[i].Set(ops); err != nil {
				m.recordFrozenFailure("uapi")
				return err
			}
		}
	}
	if err := fileStore.Store.SaveSerialized(e.storeEffect.content); err != nil {
		m.recordFrozenFailure("store")
		return err
	}
	m.stateMu.Lock()
	m.desired = cloneOperationState(e.desired)
	m.hopWasApplied = e.desired.Hop != nil
	m.appliedRevision = int64(e.desired.Revision)
	m.checksum = e.desiredChecksum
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
	m.appliedRevision = -1
	m.checksum = ""
	m.stateMu.Unlock()
	m.frozenPartial = true
	m.warnings = append(m.warnings, "frozen execution failed; live state may be partially changed")
	slog.Error("frozen execution failed with uncertain effects", "domain", domain)
}

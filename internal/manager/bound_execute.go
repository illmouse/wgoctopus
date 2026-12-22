package manager

import (
	"errors"
	"path/filepath"
	"reflect"

	"github.com/illmouse/wgoctopus/internal/uapi"
)

// Caller owns m.mu and has consumed and revalidated the retained plan. External
// writers are not locked; the contract refuses observed drift, not kernel CAS.
func (m *Manager) executeBoundUAPI(e planEnvelope) error {
	fileStore, ok := m.Store.(FileStore)
	if !ok {
		return errors.New("unsupported store")
	}
	if err := validateStoreEffect(e, fileStore); err != nil {
		return err
	}
	persisted, err := fileStore.snapshot()
	if err != nil || !reflect.DeepEqual(persisted, e.lifecycle.persisted) {
		return errors.New("stale store")
	}
	devices := make(map[string]uapi.Device)
	for _, observation := range e.observations {
		var device uapi.Device = uapi.Client{Socket: filepath.Join(m.socketDir(), observation.name+".sock")}
		if m.Device != nil {
			device = m.Device(observation.name)
		}
		live, err := device.Get()
		current := planEnvelope{observations: []deviceObservation{{live: live}}}
		normalizeBoundObservation(&current)
		if err != nil || !reflect.DeepEqual(current.observations[0].live, observation.live) {
			return errors.New("stale device")
		}
		devices[observation.name] = device
	}
	// Validate the whole sequence before the first device mutation.
	for i, op := range e.sequence {
		if op.reason != "" {
			return errors.New("unresolved bound operation")
		}
		switch op.kind {
		case frozenUAPI:
			if op.uapi == nil || devices[op.target] == nil {
				return errors.New("invalid device payload")
			}
		case frozenStore:
			if op.store == nil || i != len(e.sequence)-1 || !reflect.DeepEqual(*op.store, e.storeEffect) {
				return errors.New("invalid store payload")
			}
		default:
			return errors.New("unsupported bound operation")
		}
	}
	for _, op := range e.sequence {
		switch op.kind {
		case frozenUAPI:
			if op.uapi == nil || devices[op.target] == nil {
				return errors.New("invalid device payload")
			}
			if len(op.uapi.Fields) != 0 || len(op.uapi.Peers) != 0 {
				if err := devices[op.target].Set(*op.uapi); err != nil {
					m.recordFrozenFailure("uapi")
					return errors.New("UAPI execution failed; recovery required")
				}
			}
		case frozenStore:
			if err := fileStore.Store.SaveSerialized(op.store.content); err != nil {
				m.recordFrozenFailure("store")
				return errors.New("state persistence failed; recovery required")
			}
		default:
			return errors.New("unsupported bound operation")
		}
	}
	m.stateMu.Lock()
	m.desired = cloneOperationState(e.desired)
	m.appliedRevision = int64(e.desired.Revision)
	m.checksum = e.desiredChecksum
	m.stateMu.Unlock()
	return nil
}

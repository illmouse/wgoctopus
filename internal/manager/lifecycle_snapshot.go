package manager

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/state"
)

// lifecycleSnapshot is a partial node observation, not an apply plan.
// The secret-bearing persisted state and content version remain package-private.
type lifecycleSnapshot struct {
	processes []daemon.ProcessSnapshot
	persisted persistedSnapshot
}

type persistedSnapshot struct {
	exists  bool
	version [sha256.Size]byte
	desired state.State
}

func (lifecycleSnapshot) String() string   { return "[redacted]" }
func (lifecycleSnapshot) GoString() string { return "[redacted]" }
func (persistedSnapshot) String() string   { return "[redacted]" }
func (persistedSnapshot) GoString() string { return "[redacted]" }

// snapshotLifecycle serializes with manager mutations; external writers and
// supervisor restarts can change state immediately after observation.
func (m *Manager) snapshotLifecycle() (lifecycleSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLifecycleLocked()
}

func (m *Manager) snapshotLifecycleLocked() (lifecycleSnapshot, error) {
	supervisor, ok := m.Daemons.(*daemon.Supervisor)
	if !ok || supervisor == nil {
		return lifecycleSnapshot{}, errors.New("daemon snapshot unavailable")
	}
	processes, err := supervisor.Snapshot()
	if err != nil {
		return lifecycleSnapshot{}, err
	}
	fileStore, ok := m.Store.(FileStore)
	if !ok {
		return lifecycleSnapshot{}, errors.New("store snapshot unavailable")
	}
	persisted, err := fileStore.snapshot()
	if err != nil {
		return lifecycleSnapshot{}, err
	}
	return lifecycleSnapshot{processes: processes, persisted: persisted}, nil
}

// snapshot decodes the same bytes it versions and does not expose parse errors.
func (s FileStore) snapshot() (persistedSnapshot, error) {
	data, err := os.ReadFile(filepath.Join(s.Store.Dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return persistedSnapshot{}, nil
	}
	if err != nil {
		return persistedSnapshot{}, errors.New("store snapshot unavailable")
	}
	var desired state.State
	if err := json.Unmarshal(data, &desired); err != nil {
		return persistedSnapshot{}, errors.New("store snapshot unavailable")
	}
	if err := desired.Validate(); err != nil {
		return persistedSnapshot{}, errors.New("store snapshot unavailable")
	}
	return persistedSnapshot{exists: true, version: sha256.Sum256(data), desired: desired}, nil
}

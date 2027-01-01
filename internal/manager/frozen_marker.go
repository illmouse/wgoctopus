package manager

import (
	"errors"
	"os"
	"path/filepath"
)

const frozenMarkerName = ".frozen-uncertain"

// The marker records uncertainty, not a replayable plan.
func (m *Manager) checkFrozenMarker() error {
	if m.frozenPartial {
		return errors.New("execution requires recovery")
	}
	s, ok := m.Store.(FileStore)
	if !ok {
		return nil
	}
	if s.Store.Dir == "" {
		return errors.New("store directory unavailable")
	}
	_, err := os.Lstat(filepath.Join(s.Store.Dir, frozenMarkerName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	m.frozenPartial = true
	m.stateMu.Lock()
	m.runtimeVerified = false
	m.applyVerified = false
	m.stateMu.Unlock()
	return errors.New("execution requires recovery")
}

// retireFrozenMarker discards the legacy uncertainty barrier before a recovery
// attempt. Persisted state remains authoritative; filesystem errors still fail.
// The caller holds m.mu.
func (m *Manager) retireFrozenMarker() error {
	s, ok := m.Store.(FileStore)
	if ok {
		if s.Store.Dir == "" {
			return errors.New("store directory unavailable")
		}
		_, err := os.Lstat(filepath.Join(s.Store.Dir, frozenMarkerName))
		if err == nil {
			if err := removeFrozenMarker(s.Store.Dir); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	m.frozenPartial = false
	return nil
}

func syncFrozenDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func createFrozenMarker(dir string) error {
	// The directory must already exist; creating it here would require syncing
	// each newly created ancestor before external mutations can begin.
	f, err := os.OpenFile(filepath.Join(dir, frozenMarkerName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.WriteString("uncertain\n"); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return syncFrozenDirectory(dir)
}

func removeFrozenMarker(dir string) error {
	return removeFrozenMarkerWithSync(dir, syncFrozenDirectory)
}

func removeFrozenMarkerWithSync(dir string, syncDir func(string) error) error {
	if err := os.Remove(filepath.Join(dir, frozenMarkerName)); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		// Unlink already took effect in the running kernel. Recreate the barrier
		// before returning so an ordinary process restart remains fail-closed.
		// A broken filesystem, failed recreation, or a crash before recreation
		// can still lose it; fsync errors provide no crash-durability guarantee.
		if restoreErr := createFrozenMarker(dir); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		return err
	}
	return nil
}

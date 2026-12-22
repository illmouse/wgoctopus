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
	return errors.New("execution requires recovery")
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
	if err := os.Remove(filepath.Join(dir, frozenMarkerName)); err != nil {
		return err
	}
	return syncFrozenDirectory(dir)
}

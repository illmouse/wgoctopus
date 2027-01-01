package manager

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/store"
)

func TestFrozenMarkerUnlinkSyncFailureRestart(t *testing.T) {
	dir := t.TempDir()
	if err := createFrozenMarker(dir); err != nil {
		t.Fatal(err)
	}
	syncErr := errors.New("injected directory sync failure")
	if err := removeFrozenMarkerWithSync(dir, func(string) error {
		if _, err := os.Lstat(filepath.Join(dir, frozenMarkerName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("sync called before unlink: %v", err)
		}
		return syncErr
	}); !errors.Is(err, syncErr) {
		t.Fatalf("remove: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, frozenMarkerName)); err != nil {
		t.Fatalf("marker not restored: %v", err)
	}
	m := &Manager{Store: FileStore{Store: store.Store{Dir: dir}}}
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, frozenMarkerName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker: %v", err)
	}
}

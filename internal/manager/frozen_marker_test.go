package manager

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/store"
)

func TestFrozenMarkerRestartRecovery(t *testing.T) {
	dir := t.TempDir()
	saved := store.Store{Dir: dir}
	desired := state.State{Revision: 7}
	if err := saved.Save(desired); err != nil {
		t.Fatal(err)
	}
	if err := createFrozenMarker(dir); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Store: FileStore{Store: saved}, frozenPartial: true}
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	_, revision, _ := m.StateSnapshot()
	if revision != int64(desired.Revision) {
		t.Fatalf("revision = %d", revision)
	}
	if _, err := os.Stat(filepath.Join(dir, frozenMarkerName)); !os.IsNotExist(err) {
		t.Fatalf("marker: %v", err)
	}
	if m.frozenPartial {
		t.Fatal("partial state remains")
	}
}

func TestFrozenMarkerRefusesUnexpectedCheckError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(dir, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Store: FileStore{Store: store.Store{Dir: dir}}}
	if err := m.Boot(context.Background(), time.Second); err == nil {
		t.Fatal("boot accepted failed marker check")
	}
	if err := m.retireFrozenMarker(); err == nil {
		t.Fatal("failed check accepted")
	}
}

func TestFrozenMarkerLifecycle(t *testing.T) {
	dir := t.TempDir()
	if err := createFrozenMarker(dir); err != nil {
		t.Fatal(err)
	}
	if err := createFrozenMarker(dir); err == nil {
		t.Fatal("existing marker overwritten")
	}
	if err := removeFrozenMarker(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, frozenMarkerName)); !os.IsNotExist(err) {
		t.Fatalf("marker remains: %v", err)
	}
}

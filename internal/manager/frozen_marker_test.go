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

func TestFrozenMarkerRestartGuard(t *testing.T) {
	dir := t.TempDir()
	if err := createFrozenMarker(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, frozenMarkerName))
	if err != nil || string(data) != "uncertain\n" {
		t.Fatalf("marker: %q, %v", data, err)
	}
	m := &Manager{Store: FileStore{Store: store.Store{Dir: dir}}}
	if err := m.Boot(context.Background(), time.Second); err == nil {
		t.Fatal("boot accepted uncertain execution")
	}
	if err := m.Apply(state.State{}, true); err == nil {
		t.Fatal("apply accepted uncertain execution")
	}
	if _, err := m.CompileBoundPlan(state.State{}); err == nil {
		t.Fatal("plan accepted uncertain execution")
	}
	if _, err := os.Stat(filepath.Join(dir, frozenMarkerName)); err != nil {
		t.Fatal(err)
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
	if !m.frozenPartial {
		t.Fatal("failed check not latched")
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

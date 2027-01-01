package manager

import (
	"context"
	"errors"
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/store"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

type revisionApplyStore struct {
	FileStore
	fail           error
	failAfterWrite bool
}

func (s *revisionApplyStore) Save(v state.State) error {
	if s.fail != nil && !s.failAfterWrite {
		return s.fail
	}
	if err := s.FileStore.Save(v); err != nil {
		return err
	}
	return s.fail
}

func TestApplyRevisionConvergesAfterFailedWriteAndRestart(t *testing.T) {
	m, sup, dev, _ := bindManager()
	saved := &revisionApplyStore{FileStore: FileStore{Store: store.Store{Dir: t.TempDir()}}}
	m.Store = saved
	desired := bindState("")
	desired.Revision = 8
	failure := errors.New("injected failure")
	m.Device = func(string) uapi.Device { return reapplyFailDevice{dev, failure} }
	if err := m.ApplyRevision(desired); !errors.Is(err, failure) {
		t.Fatalf("UAPI failure = %v", err)
	}
	if _, revision, ok := m.StateSnapshot(); ok || revision != 0 || !sup.running {
		t.Fatalf("partial runtime was confirmed: revision=%d verified=%v running=%v", revision, ok, sup.running)
	}
	m.Device = func(string) uapi.Device { return dev }
	saved.fail = failure
	if err := m.ApplyRevision(desired); !errors.Is(err, failure) {
		t.Fatalf("save failure = %v", err)
	}
	if _, revision, ok := m.StateSnapshot(); ok || revision != 0 || dev.live.PrivateKey == "" {
		t.Fatalf("runtime applied but not saved: revision=%d verified=%v", revision, ok)
	}
	saved.failAfterWrite = true
	if err := m.ApplyRevision(desired); !errors.Is(err, failure) {
		t.Fatalf("post-write save failure = %v", err)
	}
	if _, rev, ok := m.StateSnapshot(); rev != 0 || ok {
		t.Fatalf("unconfirmed save advertised: revision=%d verified=%v", rev, ok)
	}
	saved.fail = nil
	if err := m.ApplyRevision(desired); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyRevision(desired); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("retry after lost response = %v", err)
	}
	if _, rev, ok := m.StateSnapshot(); rev != 8 || !ok {
		t.Fatalf("committed runtime: revision=%d verified=%v", rev, ok)
	}
	if got := len(dev.sets); got != 1 {
		t.Fatalf("expected one successful UAPI write, got %d", got)
	}
	restarted, _, restartedDevice, _ := bindManager()
	restarted.Store = saved
	old := desired
	old.Revision--
	if err := restarted.ApplyRevision(old); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("stale before boot = %v", err)
	}
	if err := restarted.Boot(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if _, rev, ok := restarted.StateSnapshot(); rev != 8 || !ok || restartedDevice.live.PrivateKey != dev.live.PrivateKey {
		t.Fatalf("recovered runtime: revision=%d verified=%v", rev, ok)
	}
}

package manager

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/state"
)

func TestBootRestoresSameRevisionAfterPartialPUT(t *testing.T) {
	old := state.State{Revision: 42}
	storage := &bootRaceStore{value: old}
	h := &partiallyAppliedHop{}
	waiting := make(chan struct{})
	retry := make(chan time.Time, 1)
	m := &Manager{Store: storage, Hop: h, Firewall: &issue38Inventory{err: errors.New("injected boot failure")}, After: func(time.Duration) <-chan time.Time { close(waiting); return retry }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Boot(ctx, time.Hour) }()
	waitBootSignal(t, waiting)
	candidate := state.State{Revision: 43, Hop: &state.Hop{WANInterface: "eth0", HopIP: "192.0.2.1", Routes: []state.HopRoute{{ListenPort: 1234, BackendIP: "192.0.2.2", BackendPort: 1234}}}}
	if err := m.ApplyRevision(candidate); !errors.Is(err, errPartialHop) || !h.installed {
		t.Fatalf("PUT: err=%v partial rule=%t", err, h.installed)
	}
	if _, rev, ok := m.StateSnapshot(); rev != 42 || ok || m.TryKeep(func() {}) {
		t.Fatalf("partial state: rev=%d verified=%t", rev, ok)
	}
	if err := m.ApplyRevision(old); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("same revision PUT: %v", err)
	}
	retry <- time.Time{}
	if err := waitBootResult(t, done); err != nil {
		t.Fatal(err)
	}
	if _, rev, ok := m.StateSnapshot(); rev != 42 || !ok || h.installed || !m.TryKeep(func() {}) {
		t.Fatalf("recovery: rev=%d verified=%t partial rule=%t", rev, ok, h.installed)
	}
	if storage.saves != 0 || storage.value.Checksum() != old.Checksum() {
		t.Fatal("recovered the wrong state")
	}
}

var errPartialHop = errors.New("injected hop failure after mutation")

type partiallyAppliedHop struct{ installed bool }

func (h *partiallyAppliedHop) Apply(_ context.Context, want *state.Hop) (hop.Result, error) {
	h.installed = want != nil
	if h.installed {
		return hop.Result{}, errPartialHop
	}
	return hop.Result{}, nil
}

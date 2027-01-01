package manager

import (
	"context"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/state"
)

func TestPeriodicReconcileAbsentStateClearsUncertainty(t *testing.T) {
	rules := &issue38Hop{rule: true}
	m := &Manager{Store: &bootRaceStore{noFound: true}, Hop: rules, mutationUncertain: true, failedSaveChecksum: "failed", desired: state.State{Revision: 42}, appliedRevision: 42, checksum: "old", runtimeVerified: true}
	m.mu.Lock()
	err := m.reconcilePersistedLocked(context.Background())
	m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	got, revision, verified := m.StateSnapshot()
	if rules.rule || m.mutationUncertain || m.failedSaveChecksum != "" || got.Revision != 0 || revision != 0 || verified || m.Checksum() != "" {
		t.Fatalf("cleanup: rule=%t uncertain=%t state=%+v revision=%d verified=%t checksum=%q", rules.rule, m.mutationUncertain, got, revision, verified, m.Checksum())
	}
}

func TestPeriodicReconcileRestoresDrift(t *testing.T) {
	m, _, dev, _ := bindManager()
	v := bindState("")
	v.Revision = 42
	m.Store = &persistedRuntimeStore{value: v}
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	dev.live.PrivateKey = ""
	delete(dev.live.Fields, "private_key")
	m.mu.Lock()
	err := m.reconcilePersistedLocked(context.Background())
	m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if dev.live.PrivateKey == "" {
		t.Fatal("private key drift not restored")
	}
	if m.AppliedRevision() != 42 {
		t.Fatal("revision changed")
	}
}

func TestPeriodicReconcileRestoresHopAndStops(t *testing.T) {
	v := state.State{Revision: 1, Hop: &state.Hop{WANInterface: "eth0", HopIP: "192.0.2.1", Routes: []state.HopRoute{{ListenPort: 1234, BackendIP: "192.0.2.2", BackendPort: 1234}}}}
	rules := &issue38Hop{}
	m := &Manager{Store: &persistedRuntimeStore{value: v}, Hop: rules}
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	rules.rule = false
	m.mu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); m.ReconcilePeriodically(context.Background(), time.Millisecond) }()
	deadline := time.After(time.Second)
	for {
		m.mu.Lock()
		restored := rules.rule
		m.mu.Unlock()
		if restored {
			break
		}
		select {
		case <-deadline:
			t.Fatal("hop drift not restored")
		case <-time.After(time.Millisecond):
		}
	}
	if err := m.Shutdown(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("loop did not stop")
	}
}

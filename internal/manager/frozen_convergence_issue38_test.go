package manager

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestFrozenPartialBackgroundConvergence(t *testing.T) {
	m, _, dev, _ := bindManager()
	v := bindState("")
	v.Revision = 42
	store := &periodicRecoveryStore{value: v, found: true}
	m.Store = store
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.frozenPartial = true
	m.mutationUncertain = true
	store.failLoad = true
	dev.live.PrivateKey = ""
	delete(dev.live.Fields, "private_key")
	m.mu.Unlock()
	m.stateMu.Lock()
	m.restartEligible = map[string]uint64{"wg0": 7}
	m.stateMu.Unlock()
	m.mu.Lock()
	err := m.reconcilePersistedLocked(context.Background())
	m.mu.Unlock()
	if !errors.Is(err, errPeriodicInjected) {
		t.Fatalf("recovery: %v", err)
	}
	if m.TryKeep(func() { t.Error("keeper ran during uncertainty") }) {
		t.Fatal("keeper admitted")
	}
	admitted := false
	m.admitRestart("wg0", 7, func(func() error) { admitted = true })
	if admitted {
		t.Fatal("restart admitted during uncertainty")
	}
	m.mu.Lock()
	store.failLoad = false
	m.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.ReconcilePeriodically(ctx, time.Millisecond) }()
	defer func() { cancel(); <-done }()
	deadline := time.After(2 * time.Second)
	for {
		m.mu.Lock()
		recovered := !m.frozenPartial && !m.mutationUncertain && dev.live.PrivateKey != ""
		m.mu.Unlock()
		if recovered {
			break
		}
		select {
		case <-deadline:
			t.Fatal("background recovery did not converge")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	<-done
	if _, rev, verified := m.StateSnapshot(); rev != 42 || !verified {
		t.Fatalf("revision=%d verified=%t", rev, verified)
	}
	if !m.TryKeep(func() {}) {
		t.Fatal("keeper not admitted after recovery")
	}
	m.stateMu.Lock()
	m.restartEligible = map[string]uint64{"wg0": 7}
	m.stateMu.Unlock()
	var reapplyErr error
	m.admitRestart("wg0", 7, func(reapply func() error) { admitted = true; reapplyErr = reapply() })
	if !admitted || reapplyErr != nil {
		t.Fatalf("restart admitted=%t reapply=%v", admitted, reapplyErr)
	}
}

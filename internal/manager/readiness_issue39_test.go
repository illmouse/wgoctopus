package manager

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/daemon"
)

func TestReadinessPersistedAndRecovery(t *testing.T) {
	v := bindState("192.0.2.1")
	v.Revision = 7
	s := &bootRaceStore{value: v}
	m, base, _, _ := bindManager()
	m.Links = &readinessLinks{}
	m.Daemons = &evidenceSupervisor{bindSupervisor: base, snapshot: daemon.LifecycleSnapshot{Present: true, Running: true, Ready: true, ProcessGeneration: 1}}
	m.Store = s
	if m.Ready() {
		t.Fatal("ready before boot")
	}
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if !m.Ready() {
		t.Fatal("not ready after boot")
	}
	s.value.Revision = 8
	if m.Ready() {
		t.Fatal("accepted stale state")
	}
	m.mu.Lock()
	err := m.reconcilePersistedLocked(context.Background())
	m.mu.Unlock()
	if err != nil || !m.Ready() {
		t.Fatalf("reconcile: %v", err)
	}
	s.loadErr = errors.New("load failure")
	if m.Ready() {
		t.Fatal("accepted load failure")
	}
	s.loadErr = nil
	if m.Ready() {
		t.Fatal("accepted stale evidence after load failure")
	}
	m.mu.Lock()
	err = m.reconcilePersistedLocked(context.Background())
	m.mu.Unlock()
	if err != nil || !m.Ready() {
		t.Fatalf("retry: %v", err)
	}
	if err := m.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if m.Ready() {
		t.Fatal("ready after shutdown")
	}
}

func TestReadinessAbsentStateFailsClosed(t *testing.T) {
	m := &Manager{Store: &bootRaceStore{noFound: true}}
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if m.Ready() {
		t.Fatal("unverified empty runtime ready")
	}
}

package manager

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestUncertainApplyBlocksAutomaticMutationUntilApply(t *testing.T) {
	m, supervisor, _, _ := bindManager()
	old := bindState("192.0.2.1")
	s := &bootRaceStore{value: old}
	m.Store = s
	if err := m.Apply(old, true); err != nil {
		t.Fatal(err)
	}
	s.failAfterWrite = true
	newer := old
	newer.Revision++
	if err := m.Apply(newer, true); err == nil {
		t.Fatal("expected uncertain save")
	}
	before := len(supervisor.events)
	called := false
	if m.TryKeep(func() { called = true }) || called {
		t.Fatal("keeper ran during uncertainty")
	}
	m.OnRestart("wg0")
	if len(supervisor.events) != before {
		t.Fatal("restart mutated uncertain state")
	}
	if err := m.Apply(newer, true); err != nil {
		t.Fatal(err)
	}
	if !m.TryKeep(func() { called = true }) || !called {
		t.Fatal("recovery did not admit keeper")
	}
}

func TestShutdownSupersedesBlockedBootLoad(t *testing.T) {
	m, supervisor, _, _ := bindManager()
	s := &bootRaceStore{value: bindState("192.0.2.1"), entered: make(chan struct{}), release: make(chan struct{})}
	m.Store = s
	done := make(chan error, 1)
	go func() { done <- m.Boot(context.Background(), time.Hour) }()
	waitBootSignal(t, s.entered)
	if err := m.Shutdown(); err != nil {
		t.Fatal(err)
	}
	close(s.release)
	if err := waitBootResult(t, done); !errors.Is(err, ErrBootStopped) {
		t.Fatalf("boot: %v", err)
	}
	if len(supervisor.events) != 0 || s.saves != 0 {
		t.Fatal("boot mutated after shutdown")
	}
}

func TestFrozenPartialBlocksAutomaticMutation(t *testing.T) {
	m, supervisor, _, _ := bindManager()
	if err := m.Apply(bindState("192.0.2.1"), true); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.frozenPartial = true
	m.mu.Unlock()
	before := len(supervisor.events)
	if m.TryKeep(func() { t.Error("keeper ran") }) {
		t.Fatal("keeper accepted")
	}
	m.OnRestart("wg0")
	if len(supervisor.events) != before {
		t.Fatal("restart ran")
	}
}

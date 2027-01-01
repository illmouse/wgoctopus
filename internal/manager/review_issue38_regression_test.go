package manager

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
)

type issue38Hop struct{ rule bool }

func (h *issue38Hop) Apply(_ context.Context, desired *state.Hop) (hop.Result, error) {
	h.rule = desired != nil
	return hop.Result{}, nil
}

func TestNewRevisionClearsHopRulesFromFailedSave(t *testing.T) {
	old := state.State{Revision: 1}
	storage := &bootRaceStore{value: old, fail: true}
	rules := &issue38Hop{}
	m := &Manager{Store: storage, Hop: rules}
	candidate := state.State{Revision: 2, Hop: &state.Hop{WANInterface: "eth0", HopIP: "192.0.2.1", Routes: []state.HopRoute{{ListenPort: 1234, BackendIP: "192.0.2.2", BackendPort: 1234}}}}
	if err := m.ApplyRevision(candidate); err == nil || !rules.rule {
		t.Fatalf("err=%v rule=%t", err, rules.rule)
	}
	if err := m.ApplyRevision(state.State{Revision: 3}); err != nil || rules.rule {
		t.Fatalf("err=%v rule=%t", err, rules.rule)
	}
}

type issue38Inventory struct{ err error }

func (f *issue38Inventory) OwnedInterfaces() ([]string, error) {
	err := f.err
	f.err = nil
	return nil, err
}
func (*issue38Inventory) Ensure(netsetup.FirewallSpec) error { return nil }
func (*issue38Inventory) Remove(string) error                { return nil }

func TestBootContinuesAfterCompetingPUTFailsReadOnlyPreflight(t *testing.T) {
	old := state.State{Revision: 1}
	storage := &bootRaceStore{value: old}
	firewall := &issue38Inventory{err: errors.New("injected boot failure")}
	waiting := make(chan struct{})
	retry := make(chan time.Time, 1)
	m := &Manager{Store: storage, Firewall: firewall, After: func(time.Duration) <-chan time.Time { close(waiting); return retry }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Boot(ctx, time.Hour) }()
	waitBootSignal(t, waiting)
	injected := errors.New("read-only inventory failed")
	firewall.err = injected
	if err := m.ApplyRevision(state.State{Revision: 2}); !errors.Is(err, injected) {
		t.Fatalf("PUT: %v", err)
	}
	retry <- time.Now()
	if err := waitBootResult(t, done); err != nil {
		t.Fatalf("boot: %v", err)
	}
	if _, rev, verified := m.StateSnapshot(); rev != 1 || !verified || !m.TryKeep(func() {}) {
		t.Fatalf("rev=%d verified=%t", rev, verified)
	}
}

func TestReviewedPlanRefusedAfterShutdown(t *testing.T) {
	m := &Manager{boundPlans: map[string]retainedPlan{"approved": {expires: time.Now().Add(time.Minute)}}}
	if err := m.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CompileBoundPlan(state.State{Revision: 1}); !errors.Is(err, ErrBoundPlanRefused) {
		t.Fatalf("compile: %v", err)
	}
	if err := m.ExecuteBoundPlan("approved"); !errors.Is(err, ErrBoundPlanRefused) {
		t.Fatalf("execute: %v", err)
	}
	if len(m.boundPlans) != 0 {
		t.Fatal("approval survived refusal")
	}
}

func TestBootWithoutSavedStateClearsUncommittedHop(t *testing.T) {
	storage := &bootRaceStore{noFound: true}
	rules := &issue38Hop{rule: true}
	m := &Manager{Store: storage, Hop: rules}
	if err := m.Boot(context.Background(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if rules.rule || storage.saves != 0 {
		t.Fatalf("boot left uncommitted hop or published absent state: rule=%t saves=%d", rules.rule, storage.saves)
	}
}

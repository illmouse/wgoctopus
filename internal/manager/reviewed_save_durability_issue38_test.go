package manager

import (
	"encoding/json"
	"errors"
	"github.com/illmouse/wgoctopus/internal/state"
	"testing"
)

func TestReviewedSaveErrorRequiresDurableRetry(t *testing.T) {
	RunReviewedSaveDurabilityScenario(t, func(string, *Manager) {})
}

func RunReviewedSaveDurabilityScenario(t *testing.T, check func(string, *Manager)) {
	t.Helper()
	old := state.State{Revision: 1}
	desired := state.State{Revision: 2}
	s := &periodicRecoveryStore{value: old, found: true, failSave: true, writeBeforeError: true}
	m := &Manager{Store: s, desired: old, appliedRevision: 1, checksum: old.Checksum(), runtimeVerified: true, applyVerified: true}
	content, err := json.Marshal(desired)
	if err != nil {
		t.Fatal(err)
	}
	runner := &checkedFrozenRunner{manager: m, envelope: planEnvelope{desired: desired}, saveSerialized: func(b []byte) error {
		var v state.State
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		return s.Save(v)
	}}
	check("before", m)
	m.mu.Lock()
	err = runner.run(frozenOperation{kind: frozenStore, store: &storeEffect{content: content}}, nil)
	m.mu.Unlock()
	if !errors.Is(err, errPeriodicInjected) || s.value.Revision != 2 {
		t.Fatalf("reviewed save: %v, stored revision %d", err, s.value.Revision)
	}
	check("save-failed", m)
	if err := periodicRecoveryRun(m); !errors.Is(err, errPeriodicInjected) {
		t.Fatalf("retry: %v", err)
	}
	if _, rev, verified := m.StateSnapshot(); rev != 1 || verified {
		t.Fatalf("failed retry: revision=%d verified=%t", rev, verified)
	}
	check("retry-failed", m)
	s.failSave = false
	if err := periodicRecoveryRun(m); err != nil {
		t.Fatalf("successful retry: %v", err)
	}
	check("committed", m)
	if _, rev, verified := m.StateSnapshot(); rev != 2 || !verified {
		t.Fatalf("successful retry: revision=%d verified=%t", rev, verified)
	}
}

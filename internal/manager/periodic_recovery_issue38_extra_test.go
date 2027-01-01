package manager

import (
	"context"
	"errors"
	"testing"

	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/state"
)

var errPeriodicInjected = errors.New("injected recovery failure")

type periodicRecoveryStore struct {
	value                                       state.State
	found, writeBeforeError, failSave, failLoad bool
}

func (s *periodicRecoveryStore) Load() (state.State, bool, error) {
	if s.failLoad {
		return state.State{}, false, errPeriodicInjected
	}
	return s.value, s.found, nil
}
func (s *periodicRecoveryStore) Save(v state.State) error {
	if !s.failSave || s.writeBeforeError {
		s.value, s.found = v, true
	}
	if s.failSave {
		return errPeriodicInjected
	}
	return nil
}

type periodicRecoveryHop struct{ rule, fail bool }

func (h *periodicRecoveryHop) Apply(_ context.Context, desired *state.Hop) (hop.Result, error) {
	h.rule = desired != nil
	if h.fail {
		h.fail = false
		return hop.Result{}, errPeriodicInjected
	}
	return hop.Result{}, nil
}
func periodicRecoveryRun(m *Manager) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reconcilePersistedLocked(context.Background())
}
func periodicRecoveryCandidate() state.State {
	return state.State{Revision: 2, Hop: &state.Hop{WANInterface: "eth0", HopIP: "192.0.2.1", Routes: []state.HopRoute{{ListenPort: 1234, BackendIP: "192.0.2.2", BackendPort: 1234}}}}
}

func TestPeriodicRecoveryAmbiguousSaveRereadsStore(t *testing.T) {
	for _, afterWrite := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-write", true: "after-write"}[afterWrite], func(t *testing.T) {
			s := &periodicRecoveryStore{value: state.State{Revision: 1}, found: true, failSave: true, writeBeforeError: afterWrite}
			h := &periodicRecoveryHop{}
			m := &Manager{Store: s, Hop: h}
			if err := m.ApplyRevision(periodicRecoveryCandidate()); !errors.Is(err, errPeriodicInjected) || !h.rule {
				t.Fatalf("apply: %v rule=%t", err, h.rule)
			}
			s.failLoad = true
			if err := periodicRecoveryRun(m); !errors.Is(err, errPeriodicInjected) || !h.rule {
				t.Fatalf("failed reread: %v rule=%t", err, h.rule)
			}
			s.failLoad = false
			if afterWrite {
				if err := periodicRecoveryRun(m); !errors.Is(err, errPeriodicInjected) {
					t.Fatalf("failed save retry: %v", err)
				}
				_, rev, verified := m.StateSnapshot()
				if rev == 2 || verified || !m.mutationUncertain {
					t.Fatalf("uncommitted revision=%d verified=%t uncertain=%t", rev, verified, m.mutationUncertain)
				}
				s.failSave = false
			}
			if err := periodicRecoveryRun(m); err != nil {
				t.Fatal(err)
			}
			_, rev, verified := m.StateSnapshot()
			want := int64(1)
			if afterWrite {
				want = 2
			}
			if rev != want || !verified || h.rule != afterWrite || m.mutationUncertain {
				t.Fatalf("revision=%d verified=%t rule=%t uncertain=%t", rev, verified, h.rule, m.mutationUncertain)
			}
		})
	}
}

func TestPeriodicRecoveryPartialApplyRetriesPersistedState(t *testing.T) {
	s := &periodicRecoveryStore{value: state.State{Revision: 1}, found: true}
	h := &periodicRecoveryHop{fail: true}
	m := &Manager{Store: s, Hop: h}
	if err := m.ApplyRevision(periodicRecoveryCandidate()); !errors.Is(err, errPeriodicInjected) || !h.rule {
		t.Fatalf("partial apply: %v rule=%t", err, h.rule)
	}
	h.fail = true
	if err := periodicRecoveryRun(m); !errors.Is(err, errPeriodicInjected) || !m.mutationUncertain {
		t.Fatalf("failed recovery: %v uncertain=%t", err, m.mutationUncertain)
	}
	if err := periodicRecoveryRun(m); err != nil {
		t.Fatal(err)
	}
	_, rev, verified := m.StateSnapshot()
	if h.rule || rev != 1 || !verified || m.mutationUncertain {
		t.Fatalf("rule=%t revision=%d verified=%t uncertain=%t", h.rule, rev, verified, m.mutationUncertain)
	}
}

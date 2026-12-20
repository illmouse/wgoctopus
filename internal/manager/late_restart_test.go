package manager

import (
	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/state"
	"testing"
)

type tokenSupervisor struct {
	*evidenceSupervisor
	exit, restart func(string, uint64)
}

func (s *tokenSupervisor) SetLifecycleCallbacks(exit, restart func(string, uint64)) {
	s.exit, s.restart = exit, restart
}
func TestRestartCallbackEnteringAfterApply(t *testing.T) {
	for _, removed := range []bool{false, true} {
		t.Run(map[bool]string{false: "retained", true: "removed"}[removed], func(t *testing.T) {
			m, base, d, _ := bindManager()
			supervisor := &tokenSupervisor{evidenceSupervisor: &evidenceSupervisor{bindSupervisor: base, snapshot: daemon.LifecycleSnapshot{Present: true, Running: true, Ready: true, ProcessGeneration: 1}}}
			m.Daemons = supervisor
			m.RegisterRestartHandler()
			if supervisor.exit == nil || supervisor.restart == nil {
				t.Fatal("token callbacks not registered")
			}
			v1 := bindState("192.0.2.1")
			v1.Revision = 1
			if err := m.Apply(v1, true); err != nil {
				t.Fatal(err)
			}
			supervisor.snapshot.ExitGeneration = 1
			supervisor.snapshot.ProcessGeneration = 2
			supervisor.exit("wg0", 1)
			v2 := bindState("192.0.2.2")
			v2.Revision = 2
			if removed {
				v2 = state.State{Revision: 2}
			}
			if err := m.Apply(v2, true); err != nil {
				t.Fatal(err)
			}
			staleRestartSnapshot(t, m, v2, true)
			sets := len(d.sets)
			supervisor.restart("wg0", 1)
			if len(d.sets) != sets {
				t.Fatal("stale callback touched runtime")
			}
			staleRestartSnapshot(t, m, v2, true)
		})
	}
}

func TestOldTokenDoesNotConsumeNewExit(t *testing.T) {
	m, base, d, _ := bindManager()
	supervisor := &tokenSupervisor{evidenceSupervisor: &evidenceSupervisor{bindSupervisor: base, snapshot: daemon.LifecycleSnapshot{Present: true, Running: true, Ready: true, ProcessGeneration: 1}}}
	m.Daemons = supervisor
	m.RegisterRestartHandler()
	if base.callback != nil {
		t.Fatal("legacy restart callback registered")
	}
	v := bindState("192.0.2.1")
	if err := m.Apply(v, true); err != nil {
		t.Fatal(err)
	}
	supervisor.snapshot.ExitGeneration = 2
	supervisor.snapshot.ProcessGeneration = 3
	supervisor.exit("wg0", 2)
	supervisor.exit("wg0", 1)
	sets := len(d.sets)
	supervisor.restart("wg0", 1)
	if len(d.sets) != sets {
		t.Fatal("old restart touched runtime")
	}
	if _, _, verified := m.StateSnapshot(); verified {
		t.Fatal("old restart recovered readiness")
	}
	supervisor.restart("wg0", 2)
	if _, _, verified := m.StateSnapshot(); !verified {
		t.Fatal("new restart did not recover readiness")
	}
}

package manager

import (
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
)

func staleRestartSnapshot(t *testing.T, m *Manager, want state.State, verified bool) {
	t.Helper()
	got, revision, ready := m.StateSnapshot()
	if revision != int64(want.Revision) || got.Checksum() != want.Checksum() || ready != verified {
		t.Fatalf("snapshot: revision=%d checksum=%s verified=%v", revision, got.Checksum(), ready)
	}

}

func TestStaleRestartCannotChangeRevisionTwoEvidence(t *testing.T) {
	for _, exitDuringApply := range []bool{false, true} {
		name := "verified"
		if exitDuringApply {
			name = "new-exit-after-readback"
		}
		t.Run(name, func(t *testing.T) {
			m, _, d, _ := bindManager()
			v1 := bindState("192.0.2.1")
			v1.Revision = 1
			if err := m.Apply(v1, true); err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			m.restartBarrier = func() { close(entered); <-release }
			m.onDaemonExit("wg0")
			done := make(chan struct{})
			go func() { m.OnRestart("wg0"); close(done) }()
			<-entered
			v2 := bindState("192.0.2.2")
			v2.Revision = 2
			if exitDuringApply {
				store := &lifecycleStore{entered: make(chan struct{}), release: make(chan struct{})}
				m.Store = store
				applied := make(chan error, 1)
				go func() { applied <- m.Apply(v2, true) }()
				<-store.entered
				m.onDaemonExit("wg0")
				close(store.release)
				if err := <-applied; err != nil {
					t.Fatal(err)
				}
			} else if err := m.Apply(v2, true); err != nil {
				t.Fatal(err)
			}
			staleRestartSnapshot(t, m, v2, !exitDuringApply)
			sets := len(d.sets)
			close(release)
			<-done
			if len(d.sets) != sets {
				t.Fatal("stale callback touched the revision 2 runtime")
			}
			staleRestartSnapshot(t, m, v2, !exitDuringApply)
		})
	}
}

func TestStaleRestartOfRemovedInterfaceDoesNotBlockRevisionTwo(t *testing.T) {
	m, _, d, _ := bindManager()
	v1 := bindState("192.0.2.1")
	v1.Revision = 1
	if err := m.Apply(v1, true); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	m.restartBarrier = func() { close(entered); <-release }
	m.onDaemonExit("wg0")
	done := make(chan struct{})
	go func() { m.OnRestart("wg0"); close(done) }()
	<-entered
	v2 := state.State{Revision: 2}
	store := &lifecycleStore{entered: make(chan struct{}), release: make(chan struct{})}
	m.Store = store
	applied := make(chan error, 1)
	go func() { applied <- m.Apply(v2, true) }()
	<-store.entered
	m.onDaemonExit("wg0")
	close(store.release)
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	staleRestartSnapshot(t, m, v2, true)
	sets := len(d.sets)
	close(release)
	<-done
	if len(d.sets) != sets {
		t.Fatal("stale callback touched the removed interface")
	}
	staleRestartSnapshot(t, m, v2, true)
}

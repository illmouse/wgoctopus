package manager

import (
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
	"sync"
	"testing"
)

type lifecycleStore struct{ entered, release chan struct{} }

func (*lifecycleStore) Load() (state.State, bool, error) { return state.State{}, false, nil }
func (s *lifecycleStore) Save(state.State) error         { close(s.entered); <-s.release; return nil }

func lifecycleReady(t *testing.T, m *Manager, want bool) {
	t.Helper()
	_, _, got := m.StateSnapshot()
	if got != want {
		t.Fatalf("verified=%v, want %v", got, want)
	}
}

type lifecycleBlockedDevice struct {
	uapi.Device
	entered, release chan struct{}
	once             sync.Once
}

func (d *lifecycleBlockedDevice) Get() (uapi.Live, error) {
	d.once.Do(func() { close(d.entered); <-d.release })
	return d.Device.Get()
}

func TestLifecycleRestartStartedBeforeApply(t *testing.T) {
	m, _, d, _ := bindManager()
	v := bindState("192.0.2.1")
	v.Revision = 42
	if err := m.Apply(v, true); err != nil {
		t.Fatal(err)
	}
	blocked := &lifecycleBlockedDevice{Device: d, entered: make(chan struct{}), release: make(chan struct{})}
	m.Device = func(string) uapi.Device { return blocked }
	m.onDaemonExit("wg0")
	done := make(chan struct{})
	go func() { m.OnRestart("wg0"); close(done) }()
	<-blocked.entered
	lifecycleReady(t, m, false)
	applyDone := make(chan error, 1)
	go func() { applyDone <- m.Apply(v, true) }()
	close(blocked.release)
	<-done
	if err := <-applyDone; err != nil {
		t.Fatal(err)
	}
	lifecycleReady(t, m, true)
}

func TestLifecycleExitOrdersAndRetry(t *testing.T) {
	for _, first := range []string{"wg0", "wg1"} {
		for _, fail := range []bool{false, true} {
			t.Run(first+map[bool]string{true: "-retry", false: "-success"}[fail], func(t *testing.T) {
				m, _, d, _ := bindManager()
				v := bindState("192.0.2.1")
				v.Revision = 42
				second := v.Interfaces[0]
				second.Name = "wg1"
				second.Address = "10.11.0.1/24"
				second.ListenPort++
				v.Interfaces = append(v.Interfaces, second)
				ds := map[string]*bindDevice{"wg0": d, "wg1": {live: uapi.Live{Fields: map[string]string{"bind_ip": "192.0.2.1"}, Peers: map[string]uapi.Peer{}}}}
				m.Device = func(n string) uapi.Device { return ds[n] }
				if err := m.Apply(v, true); err != nil {
					t.Fatal(err)
				}
				other := "wg0"
				if first == other {
					other = "wg1"
				}
				m.onDaemonExit(first)
				m.onDaemonExit(other)
				lifecycleReady(t, m, false)
				if fail {
					ds[first].override = true
					ds[first].readback = "192.0.2.2"
				}
				done := make(chan struct{})
				go func() { m.OnRestart(first); close(done) }()
				<-done
				lifecycleReady(t, m, false)
				m.OnRestart(other)
				lifecycleReady(t, m, !fail)
				if fail {
					ds[first].override = false
					m.OnRestart(first)
					lifecycleReady(t, m, true)
				}
				_, rev, _ := m.StateSnapshot()
				if rev != 42 {
					t.Fatalf("revision=%d", rev)
				}
			})
		}
	}
}

func TestLifecycleExitAfterReadbackBeforeCommit(t *testing.T) {
	m, _, _, _ := bindManager()
	v := bindState("192.0.2.1")
	v.Revision = 42
	if err := m.Apply(v, true); err != nil {
		t.Fatal(err)
	}
	s := &lifecycleStore{make(chan struct{}), make(chan struct{})}
	m.Store = s
	done := make(chan error, 1)
	go func() { done <- m.Apply(v, true) }()
	<-s.entered
	m.onDaemonExit("wg0")
	lifecycleReady(t, m, false)
	close(s.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	lifecycleReady(t, m, false)
	m.OnRestart("wg0")
	lifecycleReady(t, m, true)
}

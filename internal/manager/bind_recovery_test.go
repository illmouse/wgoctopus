package manager

import (
	"errors"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

type recoveryStore struct {
	fail  bool
	saves int
}

func (*recoveryStore) Load() (state.State, bool, error) { return state.State{}, false, nil }
func (s *recoveryStore) Save(state.State) error {
	s.saves++
	if s.fail {
		return errors.New("save failed")
	}
	return nil
}

type recoveryDevice struct {
	*bindDevice
	fail     bool
	failOnce bool
}

func (d *recoveryDevice) Set(ops uapi.Ops) error {
	if d.fail || d.failOnce {
		d.failOnce = false
		return errors.New("set failed")
	}
	return d.bindDevice.Set(ops)
}

func TestFailedBindTransitionRecovery(t *testing.T) {
	for _, failure := range []string{"reconcile", "save", "other interface"} {
		t.Run(failure, func(t *testing.T) {
			m, supervisor, base, _ := bindManager()
			device := &recoveryDevice{bindDevice: base}
			store := &recoveryStore{}
			m.Store = store
			m.Device = func(name string) uapi.Device {
				if name == "wg1" {
					return &recoveryDevice{bindDevice: &bindDevice{live: uapi.Live{Fields: map[string]string{}, Peers: map[string]uapi.Peer{}}}, fail: true}
				}
				return device
			}
			old := bindState("192.0.2.1")
			old.Revision = 1
			if err := m.Apply(old, true); err != nil {
				t.Fatal(err)
			}
			checksum := m.Checksum()
			next := bindState("192.0.2.2")
			next.Revision = 2
			if failure == "reconcile" {
				device.failOnce = true
			}
			if failure == "save" {
				store.fail = true
			}
			if failure == "other interface" {
				second := next.Interfaces[0]
				second.Name = "wg1"
				second.Address = "10.11.0.1/24"
				second.ListenPort++
				next.Interfaces = append(next.Interfaces, second)
			}
			if err := m.Apply(next, true); err == nil {
				t.Fatal("expected failure")
			}
			if m.AppliedRevision() != 1 || m.Checksum() != checksum || m.Applied().Interfaces[0].BindIP != old.Interfaces[0].BindIP {
				t.Fatal("failed apply changed persisted metadata")
			}
			if store.saves != 1 && (failure != "save" || store.saves != 2) {
				t.Fatalf("unexpected saves: %d", store.saves)
			}
			if !supervisor.running || base.live.Fields["bind_ip"] != old.Interfaces[0].BindIP || base.live.PrivateKey == "" {
				t.Fatalf("recovery failed: %+v %v", base.live, supervisor.events)
			}
		})
	}
}

func TestBindRecoveryFailureJoinsErrors(t *testing.T) {
	m, _, base, _ := bindManager()
	device := &recoveryDevice{bindDevice: base}
	store := &recoveryStore{}
	m.Store = store
	m.Device = func(string) uapi.Device { return device }
	old := bindState("192.0.2.1")
	if err := m.Apply(old, true); err != nil {
		t.Fatal(err)
	}
	store.fail = true
	device.fail = true
	next := bindState("192.0.2.2")
	err := m.Apply(next, true)
	if err == nil || !strings.Contains(err.Error(), "set failed") || !strings.Contains(err.Error(), "bind recovery") {
		t.Fatalf("expected apply and recovery errors: %v", err)
	}
}

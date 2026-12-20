package manager

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/reconcile"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

type bindDevice struct {
	sets          []uapi.Ops
	live          uapi.Live
	readback      string
	override      bool
	clearReadback bool
	bindAfterPort string
}

func (d *bindDevice) Get() (uapi.Live, error) {
	l := d.live
	if d.override {
		l.Fields = map[string]string{}
		for k, v := range d.live.Fields {
			l.Fields[k] = v
		}
		l.Fields["bind_ip"] = d.readback
	}
	return l, nil
}
func (d *bindDevice) Set(ops uapi.Ops) error {
	d.sets = append(d.sets, ops)
	if _, ok := ops.Fields["listen_port"]; ok && d.bindAfterPort != "" {
		d.override = true
		d.readback = d.bindAfterPort
	}
	for k, v := range ops.Fields {
		d.live.Fields[k] = v
		if k == "private_key" {
			d.live.PrivateKey = v
		}
	}
	return nil
}

type bindSupervisor struct {
	d        *bindDevice
	running  bool
	events   []string
	callback func(string)
}

func (s *bindSupervisor) Start(ctx context.Context, name string) error {
	return s.StartBound(ctx, name, "")
}
func (s *bindSupervisor) StartBound(_ context.Context, _ string, bind string) error {
	s.events = append(s.events, "start:"+bind)
	if !s.running {
		s.running = true
		s.d.live = uapi.Live{Fields: map[string]string{"bind_ip": bind}, Peers: map[string]uapi.Peer{}}
		if bind == "" {
			s.d.live.Fields["bind_ip"] = "0.0.0.0"
			if s.d.clearReadback {
				s.d.live.Fields["bind_ip"] = ""
			}
		}
	}
	return nil
}
func (s *bindSupervisor) Stop(string) error {
	s.events = append(s.events, "stop")
	s.running = false
	return nil
}
func (*bindSupervisor) StopAll() error { return nil }
func (s *bindSupervisor) Names() []string {
	if s.running {
		return []string{"wg0"}
	}
	return nil
}
func (*bindSupervisor) Restarts(string) uint64        { return 0 }
func (s *bindSupervisor) SetOnRestart(f func(string)) { s.callback = f }

// Explicitly expose only the legacy Supervisor methods.
type legacyOnly struct{ s *bindSupervisor }

func (s legacyOnly) Start(c context.Context, n string) error { return s.s.Start(c, n) }
func (s legacyOnly) Stop(n string) error                     { return s.s.Stop(n) }
func (s legacyOnly) StopAll() error                          { return nil }
func (s legacyOnly) Names() []string                         { return s.s.Names() }
func (s legacyOnly) Restarts(string) uint64                  { return 0 }
func (s legacyOnly) SetOnRestart(f func(string))             { s.s.callback = f }

type bindStore struct{ saves int }

func (*bindStore) Load() (state.State, bool, error) { return state.State{}, false, nil }
func (s *bindStore) Save(state.State) error         { s.saves++; return nil }
func bindState(bind string) state.State {
	return state.State{Interfaces: []state.Interface{{Name: "wg0", Address: "10.10.0.1/24", ListenPort: 51820, BindIP: bind, PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Obfuscation: state.Obfuscation{H1: "1", H2: "2", H3: "3", H4: "4"}}}}
}
func bindManager() (*Manager, *bindSupervisor, *bindDevice, *bindStore) {
	d := &bindDevice{}
	s := &bindSupervisor{d: d}
	store := &bindStore{}
	return &Manager{Daemons: s, Device: func(string) uapi.Device { return d }, Store: store}, s, d, store
}
func TestBindChangeAndClear(t *testing.T) {
	m, s, _, store := bindManager()
	if err := m.Apply(bindState(""), false); err != nil {
		t.Fatal(err)
	}
	desired := bindState("192.0.2.1")
	desired.Interfaces[0].ListenPort = 51821
	err := m.Apply(desired, false)
	var dangerous *reconcile.DangerousError
	if !errors.As(err, &dangerous) || !strings.Contains(err.Error(), "bind_ip") || !strings.Contains(err.Error(), "listen_port") {
		t.Fatalf("dangerous: %v", err)
	}
	if !reflect.DeepEqual(s.events, []string{"start:"}) || store.saves != 1 {
		t.Fatalf("events %v saves %d", s.events, store.saves)
	}
	if err = m.Apply(desired, true); err != nil {
		t.Fatal(err)
	}
	if err = m.Apply(desired, false); err != nil {
		t.Fatal(err)
	}
	desired.Interfaces[0].BindIP = ""
	if err = m.Apply(desired, true); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.events, []string{"start:", "stop", "start:192.0.2.1", "start:192.0.2.1", "stop", "start:"}) {
		t.Fatal(s.events)
	}
}
func TestBindReadbackAndLegacy(t *testing.T) {
	for _, readback := range []string{"", "192.0.2.2"} {
		m, _, d, store := bindManager()
		d.override = true
		d.readback = readback
		if err := m.Apply(bindState("192.0.2.1"), false); err == nil || store.saves != 0 {
			t.Fatalf("readback %q: %v saves %d", readback, err, store.saves)
		}
	}
	m, s, _, store := bindManager()
	m.Daemons = legacyOnly{s}
	if err := m.Apply(bindState("192.0.2.1"), false); err == nil || len(s.events) != 0 || store.saves != 0 {
		t.Fatalf("legacy: %v %v", err, s.events)
	}
	if err := m.Apply(bindState(""), false); err != nil {
		t.Fatal(err)
	}
}
func TestBindClearRequiresWildcardReadback(t *testing.T) {
	m, _, d, store := bindManager()
	if err := m.Apply(bindState("192.0.2.1"), false); err != nil {
		t.Fatal(err)
	}
	// Keep the old readback during preflight, then simulate an unsupported readback after restart.
	d.clearReadback = true
	if err := m.Apply(bindState(""), true); err == nil || store.saves != 1 {
		t.Fatalf("clear: %v, saves %d", err, store.saves)
	}
	if err := m.Apply(bindState(""), true); err == nil || store.saves != 1 {
		t.Fatalf("retry: %v, saves %d", err, store.saves)
	}
}

func TestBindReadbackAfterPortOpensSocket(t *testing.T) {
	m, _, d, _ := bindManager()
	d.override = true
	d.bindAfterPort = "192.0.2.1"
	if err := m.Apply(bindState("192.0.2.1"), false); err != nil {
		t.Fatal(err)
	}
	if len(d.sets) < 2 || !reflect.DeepEqual(d.sets[0].Fields, map[string]string{"listen_port": "51820"}) || d.live.PrivateKey == "" {
		t.Fatalf("unexpected operations: %+v", d.sets)
	}
}

func TestOldDaemonDoesNotReceiveCredentials(t *testing.T) {
	m, s, d, store := bindManager()
	d.override = true
	desired := bindState("192.0.2.1")
	desired.Interfaces[0].Peers = []state.Peer{{PublicKey: base64.StdEncoding.EncodeToString([]byte("12345678901234567890123456789012")), AllowedIPs: []string{"10.10.0.2/32"}}}
	if err := m.Apply(desired, false); err == nil {
		t.Fatal("expected unsupported bind error")
	}
	if !reflect.DeepEqual(s.events, []string{"start:192.0.2.1", "stop"}) || s.running {
		t.Fatalf("daemon cleanup: %v", s.events)
	}
	if store.saves != 0 {
		t.Fatalf("unexpected saves: %d", store.saves)
	}
	if len(d.sets) != 1 || len(d.sets[0].Peers) != 0 || !reflect.DeepEqual(d.sets[0].Fields, map[string]string{"listen_port": "51820"}) {
		t.Fatalf("unexpected operations: %+v", d.sets)
	}
}

func TestBindRestartReapplies(t *testing.T) {
	m, s, d, _ := bindManager()
	desired := bindState("192.0.2.1")
	if err := m.Apply(desired, false); err != nil {
		t.Fatal(err)
	}
	m.RegisterRestartHandler()
	d.live = uapi.Live{Fields: map[string]string{"bind_ip": ""}, Peers: map[string]uapi.Peer{}}
	// A newly started socket has no bound UDP address until configuration is applied.
	d.override = true
	d.readback = "192.0.2.1"
	s.callback("wg0")
	if d.live.PrivateKey == "" || len(s.events) != 2 {
		t.Fatalf("reapply: %+v %v", d.live, s.events)
	}
}

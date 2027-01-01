package manager

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/reconcile"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

type backoffRunner func() (daemon.Process, error)

func (r backoffRunner) Start(string, []string, []string) (daemon.Process, error) { return r() }

type backoffProcess struct {
	listener net.Listener
	exited   chan struct{}
	once     sync.Once
}

func (p *backoffProcess) PID() int               { return os.Getpid() }
func (p *backoffProcess) Wait() error            { <-p.exited; return nil }
func (p *backoffProcess) Signal(os.Signal) error { return p.Kill() }
func (p *backoffProcess) Kill() error {
	p.once.Do(func() { _ = p.listener.Close(); close(p.exited) })
	return nil
}

type blockedBackoff struct{ entered, canceled chan struct{} }

func (b blockedBackoff) Sleep(ctx context.Context, _ time.Duration) error {
	close(b.entered)
	<-ctx.Done()
	close(b.canceled)
	return ctx.Err()
}

type backoffDevice struct {
	bindDevice
	path string
}

func (d *backoffDevice) Get() (uapi.Live, error) {
	if _, err := os.Stat(d.path); err != nil {
		return uapi.Live{}, err
	}
	return d.bindDevice.Get()
}

func TestApplyRecoversConfirmedExitInRestartBackoff(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failLaunch bool
	}{{"apply_in_backoff", false}, {"retry_after_launch_failure", true}} {
		t.Run(tc.name, func(t *testing.T) {
			const iface = "wg0"
			dir := t.TempDir()
			backoff := blockedBackoff{make(chan struct{}), make(chan struct{})}
			s := &daemon.Supervisor{Config: daemon.Config{SockDir: dir, Sleeper: backoff}}
			dev := &backoffDevice{path: filepath.Join(dir, iface+".sock")}
			var p *backoffProcess
			attempts := 0
			launchErr := errors.New("replacement launch failed")
			s.Runner = backoffRunner(func() (daemon.Process, error) {
				attempts++
				if tc.failLaunch && attempts == 2 {
					return nil, launchErr
				}
				listener, err := net.Listen("unix", dev.path)
				if err != nil {
					return nil, err
				}
				dev.live = uapi.Live{Fields: map[string]string{}}
				p = &backoffProcess{listener: listener, exited: make(chan struct{})}
				return p, nil
			})
			store := &bindStore{}
			m := &Manager{Daemons: s, Store: store, Device: func(string) uapi.Device { return dev }}
			m.RegisterRestartHandler()
			t.Cleanup(func() {
				if err := m.Shutdown(); err != nil {
					t.Error(err)
				}
			})
			v := bindState("")
			v.Revision = 1
			if err := m.Apply(v, false); err != nil {
				t.Fatal(err)
			}
			initial := s.LifecycleSnapshot(iface)
			_ = p.Kill()
			waitBootSignal(t, backoff.entered)
			exited := s.LifecycleSnapshot(iface)
			if names := s.Names(); len(names) != 1 || names[0] != iface || exited.Running || exited.ExitGeneration <= initial.ExitGeneration {
				t.Fatalf("expected managed entry in backoff: names=%v, snapshot=%+v", names, exited)
			}
			if _, _, ok := m.StateSnapshot(); ok {
				t.Fatal("runtime verified after exit")
			}
			v.Revision++
			if tc.failLaunch {
				if err := m.Apply(v, false); !errors.Is(err, launchErr) {
					t.Fatalf("first apply = %v, want launch failure", err)
				}
				if _, rev, ok := m.StateSnapshot(); rev != 1 || ok || store.saves != 1 {
					t.Fatalf("failed apply: revision=%d verified=%v saves=%d", rev, ok, store.saves)
				}
			}
			changed := bindState("192.0.2.1")
			changed.Revision = v.Revision
			changed.Interfaces[0].ListenPort++
			before := s.LifecycleSnapshot(iface)
			var danger *reconcile.DangerousError
			if err := m.Apply(changed, false); !errors.As(err, &danger) || len(danger.Reasons) != 2 || danger.Reasons[0] != "bind_ip" || danger.Reasons[1] != "listen_port" {
				t.Fatalf("apply of dangerous changes during recovery: %v", err)
			}
			if current := s.LifecycleSnapshot(iface); current != before || store.saves != 1 {
				t.Fatalf("rejected apply changed the lifecycle or saved state: snapshot=%+v saves=%d", current, store.saves)
			}
			if err := m.Apply(v, false); err != nil {
				t.Fatalf("recovering apply: %v", err)
			}
			waitBootSignal(t, backoff.canceled)
			replacement := s.LifecycleSnapshot(iface)
			if !replacement.Ready || replacement.ProcessGeneration <= initial.ProcessGeneration || replacement.ExitGeneration != exited.ExitGeneration {
				t.Fatalf("replacement: %+v", replacement)
			}
			if _, rev, ok := m.StateSnapshot(); rev != 2 || !ok || store.saves != 2 || dev.live.Fields["listen_port"] != "51820" {
				t.Fatalf("recovery: revision=%d verified=%v saves=%d port=%q", rev, ok, store.saves, dev.live.Fields["listen_port"])
			}
			if err := m.Apply(v, false); err != nil {
				t.Fatalf("repeat apply: %v", err)
			}
			if current := s.LifecycleSnapshot(iface); current != replacement {
				t.Fatalf("repeat apply replaced a healthy daemon: %+v", current)
			}
		})
	}
}

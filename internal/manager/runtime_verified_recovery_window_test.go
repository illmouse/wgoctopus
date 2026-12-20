package manager

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestRuntimeVerifiedNonlocalBootCancellation(t *testing.T) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, addr := range addresses {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil {
			used[ip.String()] = true
		}
	}
	ip := ""
	for i := 1; i < 255; i++ {
		candidate := net.IPv4(192, 0, 2, byte(i)).String()
		if !used[candidate] {
			ip = candidate
			break
		}
	}
	if ip == "" {
		t.Fatal("no unassigned documentation address")
	}
	m, fake, _, _ := bindManager()
	supervisor := &daemon.Supervisor{Config: daemon.Config{SockDir: t.TempDir()}}
	m.Daemons = supervisor
	if err := supervisor.StartBound(context.Background(), "wg0", ip); err == nil || !strings.Contains(err.Error(), "not a local address") {
		t.Fatalf("nonlocal validation: %v", err)
	}
	v := bindState(ip)
	v.Revision = 42
	store := &persistedRuntimeStore{value: v}
	m.Store = store
	waiting := make(chan struct{})
	m.After = func(time.Duration) <-chan time.Time { close(waiting); return make(chan time.Time) }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Boot(ctx, time.Hour) }()
	<-waiting
	got, revision, verified := m.StateSnapshot()
	if verified || revision != 42 || got.Revision != 42 || len(supervisor.Names()) != 0 {
		t.Fatalf("failed restore: %+v %d %v %v", got, revision, verified, supervisor.Names())
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("boot: %v", err)
	}
	_, _, verified = m.StateSnapshot()
	if verified {
		t.Fatal("cancelled boot verified")
	}
	m.Daemons = fake
	if err := m.Apply(v, true); err != nil {
		t.Fatal(err)
	}
	_, _, verified = m.StateSnapshot()
	if !verified {
		t.Fatal("successful apply not verified")
	}
}

func TestRuntimeVerifiedOverlappingDaemonExits(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "both restart", true: "one restart fails"}[fail], func(t *testing.T) {
			m, _, d, _ := bindManager()
			v := bindState("192.0.2.1")
			second := v.Interfaces[0]
			second.Name = "wg1"
			second.Address = "10.11.0.1/24"
			second.ListenPort++
			v.Interfaces = append(v.Interfaces, second)
			devices := map[string]*bindDevice{"wg0": d, "wg1": {live: uapi.Live{Fields: map[string]string{"bind_ip": "192.0.2.1"}, Peers: map[string]uapi.Peer{}}}}
			m.Device = func(name string) uapi.Device { return devices[name] }
			if err := m.Apply(v, true); err != nil {
				t.Fatal(err)
			}
			var exits sync.WaitGroup
			exits.Add(2)
			for _, name := range []string{"wg0", "wg1"} {
				go func(name string) { defer exits.Done(); m.onDaemonExit(name) }(name)
			}
			exits.Wait()
			if fail {
				devices["wg1"].override = true
				devices["wg1"].readback = "192.0.2.2"
			}
			m.OnRestart("wg1")
			_, _, verified := m.StateSnapshot()
			if verified {
				t.Fatal("verified while wg0 is unrestored")
			}
			m.OnRestart("wg0")
			_, _, verified = m.StateSnapshot()
			if verified == fail {
				t.Fatalf("overlapping recovery verified=%v, failed=%v", verified, fail)
			}
			if fail {
				devices["wg1"].override = false
				m.OnRestart("wg1")
				_, _, verified = m.StateSnapshot()
				if !verified {
					t.Fatal("successful retry did not restore evidence")
				}
			}
			devices["wg1"].override = false
			if err := m.Apply(v, true); err != nil {
				t.Fatal(err)
			}
			m.onDaemonExit("wg0")
			m.onDaemonExit("wg1")
			if fail {
				devices["wg1"].override = true
				devices["wg1"].readback = "192.0.2.2"
			}
			var restarts sync.WaitGroup
			restarts.Add(2)
			for _, name := range []string{"wg0", "wg1"} {
				go func(name string) { defer restarts.Done(); m.OnRestart(name) }(name)
			}
			restarts.Wait()
			_, _, verified = m.StateSnapshot()
			if verified == fail {
				t.Fatalf("concurrent recovery verified=%v, failed=%v", verified, fail)
			}
		})
	}
}

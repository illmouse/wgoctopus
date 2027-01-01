//go:build linux

package manager

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/store"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestPeriodicRealDaemonUAPIDriftIsolated(t *testing.T) {
	if os.Getenv("WGOCTOPUS_TEST_PERIODIC_REAL") != "1" {
		t.Skip("requires disposable namespaces and a real daemon")
	}
	if os.Getenv("WGOCTOPUS_PERIODIC_CHILD") != "1" {
		env := append(os.Environ(), "WGOCTOPUS_PERIODIC_CHILD=1")
		for _, kind := range []string{"user", "net", "mnt"} {
			ns, err := os.Readlink("/proc/self/ns/" + kind)
			if err != nil {
				t.Fatal(err)
			}
			env = append(env, "WGOCTOPUS_PERIODIC_PARENT_"+strings.ToUpper(kind)+"="+ns)
		}
		cmd := exec.Command("unshare", "-Urnm", os.Args[0], "-test.run=^TestPeriodicRealDaemonUAPIDriftIsolated$", "-test.v")
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		t.Logf("isolated child: %s", out)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	for _, kind := range []string{"user", "net", "mnt"} {
		ns, err := os.Readlink("/proc/self/ns/" + kind)
		parent := os.Getenv("WGOCTOPUS_PERIODIC_PARENT_" + strings.ToUpper(kind))
		if err != nil || parent == "" || ns == parent {
			t.Fatalf("unsafe %s namespace: %s %v", kind, ns, err)
		}
	}
	mapping, err := os.ReadFile("/proc/self/uid_map")
	fields := strings.Fields(string(mapping))
	if err != nil || len(fields) != 3 || fields[0] != "0" || fields[2] != "1" {
		t.Fatalf("unsafe uid map %q: %v", mapping, err)
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %s: %v", name, args, out, err)
		}
	}
	run("mount", "--make-rprivate", "/")
	run("mount", "-t", "tmpfs", "tmpfs", "/run")
	if err := os.Mkdir("/run/amneziawg", 0700); err != nil {
		t.Fatal(err)
	}
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "uplink0", "type", "dummy")
	run("ip", "link", "set", "uplink0", "up")
	run("ip", "addr", "add", "198.51.100.1/24", "dev", "uplink0")
	binary := os.Getenv("WGOCTOPUS_TEST_REAL_DAEMON")
	if !filepath.IsAbs(binary) {
		t.Fatal("WGOCTOPUS_TEST_REAL_DAEMON must be absolute")
	}
	supervisor := &daemon.Supervisor{Config: daemon.Config{BinPath: binary, SockDir: "/run/amneziawg", OwnedTUN: true, StartTimeout: 10 * time.Second}}
	defer supervisor.StopAll()
	saved := store.Store{Dir: filepath.Join(t.TempDir(), "state")}
	want := state.State{Revision: 42, Interfaces: []state.Interface{{Name: "wgotest0", Address: "192.0.2.1/24", EgressInterface: "uplink0", MTU: 1400, ListenPort: 12345, PrivateKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("1", 32))), Obfuscation: state.Obfuscation{H1: "1", H2: "2", H3: "3", H4: "4"}}}}
	if err := saved.Save(want); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Daemons: supervisor, Links: netsetup.Netlink{}, Firewall: netsetup.IPTables{}, Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}}, Store: FileStore{Store: saved}, SocketDir: "/run/amneziawg"}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := m.Boot(ctx, 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	client := uapi.Client{Socket: "/run/amneziawg/wgotest0.sock"}
	live, err := client.Get()
	if err != nil || live.ListenPort != "12345" {
		t.Fatalf("boot UAPI port=%s err=%v", live.ListenPort, err)
	}
	if err := client.Set(uapi.Ops{Fields: map[string]string{"listen_port": "12346"}}); err != nil {
		t.Fatal(err)
	}
	live, err = client.Get()
	if err != nil || live.ListenPort != "12346" {
		t.Fatalf("external drift port=%s err=%v", live.ListenPort, err)
	}
	periodic, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.ReconcilePeriodically(periodic, 50*time.Millisecond) }()
	defer func() { stop(); <-done }()
	deadline := time.Now().Add(8 * time.Second)
	for {
		live, err = client.Get()
		if err == nil && live.ListenPort == "12345" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("periodic recovery: port=%s err=%v", live.ListenPort, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	stop()
	<-done
	got, err := saved.Load()
	_, revision, verified := m.StateSnapshot()
	if err != nil || got.Checksum() != want.Checksum() || revision != 42 || !verified {
		t.Fatalf("saved/verified revision=%d verified=%t load=%v", revision, verified, err)
	}
	t.Logf("external UAPI port drift 12345 -> 12346 -> 12345; saved revision %d remains verified", revision)
}

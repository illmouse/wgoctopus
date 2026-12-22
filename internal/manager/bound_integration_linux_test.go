//go:build linux

package manager

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/store"
	"github.com/illmouse/wgoctopus/internal/uapi"
	"golang.org/x/sys/unix"
)

func TestBoundClientTUNIsolated(t *testing.T) {
	for i, arg := range os.Args {
		if arg == "--fake-bound-daemon" && i+1 < len(os.Args) {
			fakeBoundDaemon(os.Args[i+1])
			return
		}
	}
	if os.Getenv("WGOCTOPUS_TEST_BOUND_TUN") != "1" {
		t.Skip("requires disposable user and network namespaces")
	}
	for _, kind := range []string{"user", "net", "mnt"} {
		host := os.Getenv("WGOCTOPUS_HOST_" + strings.ToUpper(kind) + "NS")
		current, err := os.Readlink("/proc/self/ns/" + kind)
		if err != nil || host == "" || current == host {
			t.Fatalf("%s namespace not proven distinct: host=%q current=%q error=%v", kind, host, current, err)
		}
	}
	mapping, err := os.ReadFile("/proc/self/uid_map")
	fields := strings.Fields(string(mapping))
	if err != nil || len(fields) != 3 || fields[0] != "0" || fields[2] != "1" {
		t.Fatalf("unexpected user namespace mapping: %q, %v", mapping, err)
	}
	dir := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "fake-daemon")
	socket := filepath.Join(dir, "wgotest0.sock")
	content := "#!/bin/sh\nexec " + strconv.Quote(executable) + " -test.run=^TestBoundClientTUNIsolated$ -- --fake-bound-daemon " + strconv.Quote(socket) + "\n"
	if err := os.WriteFile(script, []byte(content), 0700); err != nil {
		t.Fatal(err)
	}
	bin, socketDir := script, dir
	if real := os.Getenv("WGOCTOPUS_TEST_AWG_BINARY"); real != "" {
		bin, socketDir = real, "/run/amneziawg"
		socket = filepath.Join(socketDir, "wgotest0.sock")
	}
	supervisor := &daemon.Supervisor{Config: daemon.Config{BinPath: bin, SockDir: socketDir, OwnedTUN: true, StartTimeout: 10 * time.Second}}
	defer supervisor.StopAll()
	saved := store.Store{Dir: filepath.Join(dir, "state")}
	before := state.State{Revision: 1}
	if err := saved.Save(before); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Daemons: supervisor, Links: netsetup.Netlink{}, Firewall: netsetup.IPTables{}, Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}}, Store: FileStore{Store: saved}, SocketDir: socketDir, desired: before, appliedRevision: 1, checksum: before.Checksum()}
	desired := state.State{Revision: 2, Interfaces: []state.Interface{{Name: "wgotest0", Mode: "client", Address: "192.0.2.1/32", MTU: 1400, ListenPort: 12345, PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Obfuscation: state.Obfuscation{H1: "1", H2: "2", H3: "3", H4: "4"}}}}
	if os.Getenv("WGOCTOPUS_TEST_BOUND_SERVER") == "1" {
		if err := exec.Command("ip", "link", "add", "uplink0", "type", "dummy").Run(); err != nil {
			t.Fatal(err)
		}
		if err := exec.Command("ip", "link", "set", "uplink0", "up").Run(); err != nil {
			t.Fatal(err)
		}
		desired.Interfaces[0].Mode = ""
		desired.Interfaces[0].EgressInterface = "uplink0"

	}
	disabled := &daemon.Supervisor{Config: daemon.Config{SockDir: socketDir}}
	m.Daemons = disabled
	if _, err := m.CompileBoundPlan(desired); err == nil {
		t.Fatal("disabled owned launch accepted")
	}
	m.Daemons = supervisor
	if os.Getenv("WGOCTOPUS_TEST_BOUND_SERVER") == "1" {
		for _, egress := range []string{"", "wgotest0", "missing0"} {
			desired.Interfaces[0].EgressInterface = egress
			if _, err := m.CompileBoundPlan(desired); err == nil {
				t.Fatalf("unsafe server egress %q accepted", egress)
			}
		}
		desired.Interfaces[0].EgressInterface = "uplink0"
	}
	plan, err := m.CompileBoundPlan(desired)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if err := m.ExecuteBoundPlan(plan.ID); err != nil {
		t.Fatalf("execute: %v", err)
	}
	snapshot, exists, err := (netsetup.Netlink{}).Observe("wgotest0")
	if err != nil || !exists || snapshot.MTU != 1400 || !snapshot.Up || len(snapshot.IPv4Addresses) != 1 || snapshot.IPv4Addresses[0] != "192.0.2.1/32" {
		t.Fatalf("link: %+v exists=%v err=%v", snapshot, exists, err)
	}
	live, err := (uapi.Client{Socket: socket}).Get()
	if err != nil || live.ListenPort != "12345" {
		t.Fatalf("UAPI result: port=%s err=%v", live.ListenPort, err)
	}
	firewall, err := (netsetup.IPTables{}).FirewallSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("WGOCTOPUS_TEST_BOUND_SERVER") == "1" {
		if len(firewall.IPv4Filter.Chains["WGOCT_FWD"]) == 0 {
			t.Fatal("missing server forwarding rules")
		}
	} else {
		for _, table := range []netsetup.FirewallTable{firewall.IPv4Filter, firewall.IPv6Filter} {
			for chain, target := range map[string]string{"FORWARD": "WGOCT_ISO_FWD", "INPUT": "WGOCT_ISO_IN"} {
				rules := table.Chains[chain]
				if len(rules) != 1 || len(rules[0]) != 4 || rules[0][2] != "-j" || rules[0][3] != target {
					t.Fatalf("unexpected %s firewall rules: %v", chain, rules)
				}
			}
		}
	}
	persisted, err := saved.Load()
	if err != nil || persisted.Checksum() != desired.Checksum() || m.Applied().Checksum() != desired.Checksum() {
		t.Fatalf("state persistence: %v", err)
	}
	if err := m.ExecuteBoundPlan(plan.ID); err == nil {
		t.Fatal("plan reused")
	}

	// Change the reviewed live link only inside the verified namespace.
	desired.Revision = 3
	desired.Interfaces[0].MTU = 1300
	driftPlan, err := m.CompileBoundPlan(desired)
	if err != nil {
		t.Fatalf("compile drift plan: %v", err)
	}
	if err := exec.Command("ip", "link", "set", "dev", "wgotest0", "mtu", "1350").Run(); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := m.ExecuteBoundPlan(driftPlan.ID); !errors.Is(err, ErrBoundPlanRefused) {
			t.Fatalf("drift attempt %d: expected refusal, got %v", attempt, err)
		}
	}
	snapshot, exists, err = (netsetup.Netlink{}).Observe("wgotest0")
	if err != nil || !exists || snapshot.MTU != 1350 {
		t.Fatalf("link changed after refusal: %+v exists=%v err=%v", snapshot, exists, err)
	}
	persisted, err = saved.Load()
	if err != nil || persisted.Revision != 2 || m.Applied().Revision != 2 {
		t.Fatalf("state changed after refusal: persisted=%+v applied=%+v err=%v", persisted, m.Applied(), err)
	}
}

func fakeBoundDaemon(path string) {
	req, err := unix.NewIfreq("")
	if err != nil || unix.IoctlIfreq(3, unix.TUNGETIFF, req) != nil || req.Name() != "wgotest0" {
		os.Exit(2)
	}
	if err := exec.Command("ip", "link", "set", "dev", "wgotest0", "mtu", "1420").Run(); err != nil {
		os.Exit(4)
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		os.Exit(3)
	}
	defer listener.Close()
	port := "0"
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		scanner := bufio.NewScanner(conn)
		get := false
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				break
			}
			if line == "get=1" {
				get = true
			}
			if strings.HasPrefix(line, "listen_port=") {
				port = strings.TrimPrefix(line, "listen_port=")
			}
		}
		if get {
			fmt.Fprintf(conn, "listen_port=%s\n", port)
			bind := os.Getenv("WGOCTOPUS_BIND_IP")
			if bind == "" {
				bind = "0.0.0.0"
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(path), "bad-readback")); err == nil {
				bind = "127.0.0.99"
			}
			fmt.Fprintf(conn, "bind_ip=%s\n", bind)
		}
		fmt.Fprint(conn, "errno=0\n\n")
		conn.Close()
	}
}

//go:build linux

package manager

import (
	"encoding/base64"
	"errors"
	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/store"
	"github.com/illmouse/wgoctopus/internal/uapi"
	"github.com/vishvananda/netlink"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFrozenBindTransactionIsolated(t *testing.T) {
	if os.Getenv("WGOCTOPUS_TEST_BOUND_TUN") != "1" {
		t.Skip("requires disposable namespaces")
	}
	if os.Getenv("WGOCTOPUS_TEST_BIND_CHILD") != "1" {
		for _, name := range []string{"true", "false"} {
			cmd := exec.Command("unshare", "-Urnm", os.Args[0], "-test.run=^TestFrozenBindTransactionIsolated$/^"+name+"$", "-test.v")
			cmd.Env = append(os.Environ(), "WGOCTOPUS_TEST_BIND_CHILD=1")
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("isolated case %s: %s: %v", name, output, err)
			}
		}
		return
	}
	for _, kind := range []string{"user", "net", "mnt"} {
		host := os.Getenv("WGOCTOPUS_HOST_" + strings.ToUpper(kind) + "NS")
		current, err := os.Readlink("/proc/self/ns/" + kind)
		if err != nil || host == "" || host == current {
			t.Fatalf("%s namespace not distinct", kind)
		}
	}
	mapping, err := os.ReadFile("/proc/self/uid_map")
	fields := strings.Fields(string(mapping))
	if err != nil || len(fields) != 3 || fields[0] != "0" || fields[2] != "1" {
		t.Fatalf("unsafe uid mapping: %q, %v", mapping, err)
	}
	for _, address := range []string{"192.0.2.10/32", "192.0.2.20/32"} {
		if output, err := exec.Command("ip", "addr", "add", address, "dev", "lo").CombinedOutput(); err != nil {
			t.Fatalf("isolated address: %s: %v", output, err)
		}
	}
	for _, args := range [][]string{{"link", "add", "uplink0", "type", "dummy"}, {"link", "set", "uplink0", "up"}, {"addr", "add", "198.51.100.1/24", "dev", "uplink0"}} {
		if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s: %v", args, output, err)
		}
	}
	for _, fail := range []bool{true, false} {
		t.Run(strconv.FormatBool(fail), func(t *testing.T) {
			dir := t.TempDir()
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			script := filepath.Join(dir, "daemon")
			socket := filepath.Join(dir, "wgotest0.sock")
			content := "#!/bin/sh\nexec " + strconv.Quote(exe) + " -test.run=^TestBoundClientTUNIsolated$ -- --fake-bound-daemon " + strconv.Quote(socket) + "\n"
			if err := os.WriteFile(script, []byte(content), 0700); err != nil {
				t.Fatal(err)
			}
			supervisor := &daemon.Supervisor{Config: daemon.Config{BinPath: script, SockDir: dir, OwnedTUN: true, StartTimeout: 10 * time.Second}}
			defer supervisor.StopAll()
			saved := store.Store{Dir: filepath.Join(dir, "state")}
			before := state.State{Revision: 1}
			if err := saved.Save(before); err != nil {
				t.Fatal(err)
			}
			m := &Manager{Daemons: supervisor, Links: netsetup.Netlink{}, Firewall: netsetup.IPTables{}, Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}}, Store: FileStore{Store: saved}, SocketDir: dir, desired: before, appliedRevision: 1, checksum: before.Checksum(), applyVerified: true, runtimeVerified: true}
			desired := state.State{Revision: 2, Interfaces: []state.Interface{{Name: "wgotest0", Address: "192.0.2.1/24", EgressInterface: "uplink0", SNATIP: "198.51.100.2", EgressGateway: "198.51.100.254", MTU: 1400, ListenPort: 12345, PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Obfuscation: state.Obfuscation{H1: "1", H2: "2", H3: "3", H4: "4"}, BindIP: "192.0.2.10"}}}
			for i, bind := range []string{"192.0.2.10", "192.0.2.20", ""} {
				desired.Revision = uint64(i + 2)
				desired.Interfaces[0].BindIP = bind
				plan, err := m.CompileBoundPlan(desired)
				if err != nil {
					t.Fatalf("compile %d: %v", i, err)
				}
				foundBind := false
				for _, op := range plan.Operations {
					if op.Daemon != nil && op.Daemon.BindIP != nil && *op.Daemon.BindIP == bind {
						foundBind = true
					}
				}
				if !foundBind {
					t.Fatalf("review omitted bind %q", bind)
				}
				stale, err := m.CompileBoundPlan(desired)
				if err != nil {
					t.Fatal(err)
				}
				if fail && i == 0 {
					if err := os.WriteFile(filepath.Join(dir, "bad-readback"), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				err = m.ExecuteBoundPlan(plan.ID)
				if fail && i == 0 {
					if err == nil || !strings.Contains(err.Error(), "bind_ip readback does not match") {
						t.Fatalf("readback error: %v", err)
					}
					if !m.frozenPartial || m.applyVerified || m.runtimeVerified {
						t.Fatal("failure did not revoke verification")
					}
					if _, err := os.Stat(filepath.Join(saved.Dir, frozenMarkerName)); err != nil {
						t.Fatalf("marker: %v", err)
					}
					got, err := saved.Load()
					if err != nil || got.Checksum() != before.Checksum() {
						t.Fatalf("failed transaction saved: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("execute %d: %v", i, err)
				}
				if err := m.ExecuteBoundPlan(stale.ID); !errors.Is(err, ErrBoundPlanRefused) {
					t.Fatalf("stale plan accepted: %v", err)
				}
				snapshot, exists, err := (netsetup.Netlink{}).Observe("wgotest0")
				if err != nil || !exists || snapshot.MTU != 1400 || !snapshot.Up || len(snapshot.IPv4Addresses) != 1 || snapshot.IPv4Addresses[0] != "192.0.2.1/24" {
					t.Fatalf("link after launch %d: %+v exists=%v err=%v", i, snapshot, exists, err)
				}
				assertBindTransactionRouting(t, i)
				live, err := (uapi.Client{Socket: socket}).Get()
				if err != nil || live.ListenPort != "12345" {
					t.Fatalf("UAPI after launch %d: port=%s err=%v", i, live.ListenPort, err)
				}
				got, err := saved.Load()
				if err != nil || got.Checksum() != desired.Checksum() || m.Applied().Checksum() != desired.Checksum() || !m.applyVerified || !m.runtimeVerified {
					t.Fatalf("commit %d: %v", i, err)
				}
				if _, err := os.Stat(filepath.Join(saved.Dir, frozenMarkerName)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("marker after commit: %v", err)
				}
			}
		})
	}
}

func assertBindTransactionRouting(t *testing.T, step int) {
	t.Helper()
	table := netsetup.RouteTable("wgotest0")
	suppress, lookup := netsetup.RoutePriorities(table)
	rules, err := (netsetup.NetlinkRoutes{}).Rules()
	if err != nil {
		t.Fatal(err)
	}
	want := map[netsetup.RouteRule]bool{}
	for _, src := range []string{"192.0.2.0/24", "198.51.100.2/32"} {
		want[netsetup.RouteRule{Priority: suppress, Src: src, Table: 254, SuppressMain: true}] = true
		want[netsetup.RouteRule{Priority: lookup, Src: src, Table: table}] = true
	}
	for _, rule := range rules {
		if rule.Priority == suppress || rule.Priority == lookup {
			if !want[rule] {
				t.Fatalf("step %d: unexpected routing rule: %+v", step, rule)
			}
			delete(want, rule)
		}
	}
	if len(want) != 0 {
		t.Fatalf("step %d: missing routing rules: %v", step, want)
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	uplink, err := netlink.LinkByName("uplink0")
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0].LinkIndex != uplink.Attrs().Index || !routes[0].Gw.Equal(net.ParseIP("198.51.100.254")) || (routes[0].Dst != nil && routes[0].Dst.String() != "0.0.0.0/0") {
		t.Fatalf("step %d: unexpected routing table: %+v", step, routes)
	}
}

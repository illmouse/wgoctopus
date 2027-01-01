//go:build linux

package manager

import (
	"context"
	"encoding/base64"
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
)

// The two phases use separate namespaces and separate state directories.
func TestFrozenRecoveryDrillIsolated(t *testing.T) {
	if os.Getenv("WGOCTOPUS_TEST_BOUND_TUN") != "1" {
		t.Skip("requires disposable namespaces")
	}
	phase := os.Getenv("WGOCTOPUS_RECOVERY_PHASE")
	if phase == "" {
		dir := t.TempDir()
		for _, phase := range []string{"failure", "restore"} {
			cmd := exec.Command("unshare", "-Urnm", os.Args[0], "-test.run=^TestFrozenRecoveryDrillIsolated$", "-test.v")
			cmd.Env = append(os.Environ(), "WGOCTOPUS_RECOVERY_PHASE="+phase, "WGOCTOPUS_RECOVERY_DIR="+dir)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s phase: %s: %v", phase, output, err)
			}
			t.Logf("%s phase: %s", phase, output)
		}
		return
	}
	for _, kind := range []string{"user", "net", "mnt"} {
		host := os.Getenv("WGOCTOPUS_HOST_" + strings.ToUpper(kind) + "NS")
		current, err := os.Readlink("/proc/self/ns/" + kind)
		if err != nil || host == "" || current == host {
			t.Fatalf("%s namespace not distinct", kind)
		}
	}
	mapping, err := os.ReadFile("/proc/self/uid_map")
	fields := strings.Fields(string(mapping))
	if err != nil || len(fields) != 3 || fields[0] != "0" || fields[2] != "1" {
		t.Fatalf("unsafe uid mapping: %q, %v", mapping, err)
	}
	dir := os.Getenv("WGOCTOPUS_RECOVERY_DIR")
	for _, args := range [][]string{{"link", "set", "lo", "up"}, {"link", "add", "uplink0", "type", "dummy"}, {"link", "set", "uplink0", "up"}, {"addr", "add", "198.51.100.1/24", "dev", "uplink0"}, {"addr", "add", "192.0.2.10/32", "dev", "lo"}} {
		if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s: %v", args, output, err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sockDir := filepath.Join(dir, phase+"-sockets")
	if err := os.Mkdir(sockDir, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(sockDir, "wgotest0.sock")
	script := filepath.Join(sockDir, "daemon")
	content := "#!/bin/sh\nexec " + strconv.Quote(exe) + " -test.run=^TestBoundClientTUNIsolated$ -- --fake-bound-daemon " + strconv.Quote(socket) + "\n"
	if err := os.WriteFile(script, []byte(content), 0700); err != nil {
		t.Fatal(err)
	}
	supervisor := &daemon.Supervisor{Config: daemon.Config{BinPath: script, SockDir: sockDir, OwnedTUN: true, StartTimeout: 10 * time.Second}}
	defer supervisor.StopAll()
	saved := store.Store{Dir: filepath.Join(dir, phase+"-state")}
	known := state.State{Revision: 2, Interfaces: []state.Interface{{Name: "wgotest0", Address: "192.0.2.1/24", EgressInterface: "uplink0", SNATIP: "198.51.100.2", EgressGateway: "198.51.100.254", MTU: 1400, ListenPort: 12345, PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Obfuscation: state.Obfuscation{H1: "1", H2: "2", H3: "3", H4: "4"}}}}
	if phase == "failure" {
		if err := saved.Save(known); err != nil {
			t.Fatal(err)
		}
		image, err := os.ReadFile(filepath.Join(saved.Dir, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "known-good.json"), image, 0600); err != nil {
			t.Fatal(err)
		}
		if err := saved.Save(state.State{Revision: 1}); err != nil {
			t.Fatal(err)
		}
	} else if phase == "restore" {
		if _, err := os.Stat(filepath.Join(dir, "failure-state", frozenMarkerName)); err != nil {
			t.Fatalf("original marker missing: %v", err)
		}
		image, err := os.ReadFile(filepath.Join(dir, "known-good.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := saved.SaveSerialized(image); err != nil {
			t.Fatalf("restore: %v", err)
		}
	} else {
		t.Fatal("unknown phase")
	}
	m := &Manager{Daemons: supervisor, Links: netsetup.Netlink{}, Firewall: netsetup.IPTables{}, Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}}, Store: FileStore{Store: saved}, SocketDir: sockDir}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := m.Boot(ctx, 100*time.Millisecond); err != nil {
		t.Fatalf("boot: %v", err)
	}
	if phase == "restore" {
		snap, exists, err := (netsetup.Netlink{}).Observe("wgotest0")
		if err != nil || !exists || !snap.Up || snap.MTU != 1400 || len(snap.IPv4Addresses) != 1 || snap.IPv4Addresses[0] != "192.0.2.1/24" {
			t.Fatalf("TUN: %+v %v %v", snap, exists, err)
		}
		live, err := (uapi.Client{Socket: socket}).Get()
		if err != nil || live.ListenPort != "12345" || live.Fields["bind_ip"] != "0.0.0.0" {
			t.Fatalf("UAPI: %+v %v", live, err)
		}
		assertBindTransactionRouting(t, 0)
		persisted, err := saved.Load()
		_, revision, verified := m.StateSnapshot()
		if err != nil || persisted.Checksum() != known.Checksum() || m.Applied().Checksum() != known.Checksum() || revision != int64(known.Revision) || !verified {
			t.Fatalf("state: revision=%d verified=%v err=%v", revision, verified, err)
		}
	}
	if phase == "failure" {
		desired := known
		desired.Interfaces = append([]state.Interface(nil), known.Interfaces...)
		desired.Interfaces[0].BindIP = "192.0.2.10"
		plan, err := m.CompileBoundPlan(desired)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sockDir, "bad-readback"), nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := m.ExecuteBoundPlan(plan.ID); err == nil || !strings.Contains(err.Error(), "bind_ip readback does not match") {
			t.Fatalf("failure injection: %v", err)
		}
		if _, err := os.Stat(filepath.Join(saved.Dir, frozenMarkerName)); err != nil {
			t.Fatal(err)
		}
		restarted := &Manager{Store: FileStore{Store: saved}}
		if err := restarted.Boot(context.Background(), time.Second); err == nil {
			t.Fatal("uncertain boot accepted")
		}
		if _, err := restarted.CompileBoundPlan(known); err == nil {
			t.Fatal("uncertain plan accepted")
		}
		return
	}
	next := known
	next.Revision++
	next.Interfaces = append([]state.Interface(nil), known.Interfaces...)
	next.Interfaces[0].BindIP = "192.0.2.10"
	plan, err := m.CompileBoundPlan(next)
	if err != nil {
		t.Fatalf("fresh plan: %v", err)
	}
	if err := m.ExecuteBoundPlan(plan.ID); err != nil {
		t.Fatalf("execute fresh plan: %v", err)
	}
	if m.Applied().Checksum() != next.Checksum() {
		t.Fatal("fresh plan did not apply")
	}
	assertBindTransactionRouting(t, 0)
	// A new manager has no receipt, even when the live routes match exactly.
	unclaimed := &Manager{Daemons: supervisor, Links: netsetup.Netlink{}, Firewall: netsetup.IPTables{}, Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}}, Store: FileStore{Store: saved}, SocketDir: sockDir}
	spec := netsetup.RouteSpec{Name: "wgotest0", ClientSubnet: "192.0.2.0/24", EgressIface: "uplink0", SNATIP: "198.51.100.2", Gateway: "198.51.100.254"}
	observation, err := netsetup.ObserveRouting(spec, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unclaimed.routingReservations.Compile(observation, spec, true); err == nil {
		t.Fatal("matching unclaimed routing accepted for review")
	}
	foreign := known.Interfaces[0]
	foreign.Name = "wgforeign0"
	table := strconv.Itoa(netsetup.RouteTable(foreign.Name))
	args := []string{"route", "add", "203.0.113.0/24", "dev", "uplink0", "table", table}
	if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("foreign route: %s: %v", output, err)
	}
	spec.Name = foreign.Name
	observation, err = netsetup.ObserveRouting(spec, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unclaimed.routingReservations.Compile(observation, spec, true); err == nil {
		t.Fatal("foreign routing accepted for review")
	}
	output, err := exec.Command("ip", "route", "show", "table", table).CombinedOutput()
	if err != nil || !strings.Contains(string(output), "203.0.113.0/24") {
		t.Fatalf("foreign route changed: %s: %v", output, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "failure-state", frozenMarkerName)); err != nil {
		t.Fatalf("original marker changed: %v", err)
	}
}

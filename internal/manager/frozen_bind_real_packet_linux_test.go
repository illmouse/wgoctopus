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
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFrozenBindRealPacketIsolated(t *testing.T) {
	if os.Getenv("WGOCTOPUS_TEST_REAL_BIND_PACKET") != "1" {
		t.Skip("requires disposable namespaces")
	}
	if os.Getenv("WGOCTOPUS_TEST_BIND_CHILD") != "1" {
		for _, name := range []string{"false"} {
			cmd := exec.Command("unshare", "-Urnm", os.Args[0], "-test.run=^TestFrozenBindRealPacketIsolated$/^"+name+"$", "-test.v")
			cmd.Env = append(os.Environ(), "WGOCTOPUS_TEST_BIND_CHILD=1")
			output, err := cmd.CombinedOutput()
			t.Logf("isolated case %s: %s", name, output)
			if err != nil {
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
	for _, args := range [][]string{{"--make-rprivate", "/"}, {"-t", "tmpfs", "tmpfs", "/run"}} {
		if output, err := exec.Command("mount", args...).CombinedOutput(); err != nil {
			t.Fatalf("mount: %s: %v", output, err)
		}
	}
	firewall := netsetup.IPTables{}
	if _, err := firewall.FirewallSnapshot(); err != nil {
		t.Fatalf("isolated firewall prerequisites (iptables and ip6tables must be on PATH): %v", err)
	}
	if err := os.Mkdir("/run/amneziawg", 0700); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("loopback: %s: %v", output, err)
	}
	for _, address := range []string{"192.0.2.10/32", "192.0.2.20/32", "192.0.2.30/32"} {
		if output, err := exec.Command("ip", "addr", "add", address, "dev", "lo").CombinedOutput(); err != nil {
			t.Fatalf("isolated address: %s: %v", output, err)
		}
	}
	for _, args := range [][]string{{"link", "add", "uplink0", "type", "dummy"}, {"link", "set", "uplink0", "up"}, {"addr", "add", "198.51.100.1/24", "dev", "uplink0"}} {
		if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s: %v", args, output, err)
		}
	}
	for _, fail := range []bool{false} {
		t.Run(strconv.FormatBool(fail), func(t *testing.T) {
			dir := t.TempDir()
			binary := os.Getenv("WGOCTOPUS_TEST_REAL_DAEMON")
			if !filepath.IsAbs(binary) {
				t.Fatal("WGOCTOPUS_TEST_REAL_DAEMON must be an absolute path")
			}
			socket := "/run/amneziawg/wgotest0.sock"
			receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("192.0.2.30")})
			if err != nil {
				t.Fatal(err)
			}
			defer receiver.Close()
			supervisor := &daemon.Supervisor{Config: daemon.Config{BinPath: binary, SockDir: "/run/amneziawg", OwnedTUN: true, StartTimeout: 10 * time.Second}}
			defer supervisor.StopAll()
			saved := store.Store{Dir: filepath.Join(dir, "state")}
			before := state.State{Revision: 1}
			if err := saved.Save(before); err != nil {
				t.Fatal(err)
			}
			m := &Manager{Daemons: supervisor, Links: netsetup.Netlink{}, Firewall: firewall, Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}}, Store: FileStore{Store: saved}, SocketDir: "/run/amneziawg", desired: before, appliedRevision: 1, checksum: before.Checksum(), applyVerified: true, runtimeVerified: true}
			desired := state.State{Revision: 2, Interfaces: []state.Interface{{Name: "wgotest0", Address: "192.0.2.1/24", EgressInterface: "uplink0", SNATIP: "198.51.100.2", EgressGateway: "198.51.100.254", MTU: 1400, ListenPort: 12345, PrivateKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("1", 32))), Obfuscation: state.Obfuscation{H1: "1", H2: "2", H3: "3", H4: "4"}, BindIP: "192.0.2.10", Peers: []state.Peer{{PublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("9", 32))), AllowedIPs: []string{"10.10.0.2/32"}, Endpoint: receiver.LocalAddr().String(), PersistentKeepalive: 1}}}}}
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
				// Drain packets from the previous process before the next reviewed execution.
				if err := receiver.SetReadDeadline(time.Now()); err != nil {
					t.Fatal(err)
				}
				for {
					if _, _, err := receiver.ReadFromUDP(make([]byte, 65535)); err != nil {
						break
					}
				}
				err = m.ExecuteBoundPlan(plan.ID)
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
				if err := receiver.SetReadDeadline(time.Now().Add(8 * time.Second)); err != nil {
					t.Fatal(err)
				}
				packet := make([]byte, 65535)
				n, from, err := receiver.ReadFromUDP(packet)
				if err != nil {
					t.Fatalf("packet %d: %v", i, err)
				}
				expected := bind
				if expected == "" {
					expected = "192.0.2.30"
				}
				t.Logf("bind=%q packet_source=%s bytes=%d", bind, from.IP, n)
				if from.IP.String() != expected {
					t.Fatalf("packet %d source=%s want=%s", i, from.IP, expected)
				}
				live, err := (uapi.Client{Socket: socket}).Get()
				if err != nil || live.ListenPort != "12345" || normalizeBind(live.Fields["bind_ip"]) != bind {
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
			racePUTAgainstReviewedBind(t, m, saved, desired)
		})
	}
}

func racePUTAgainstReviewedBind(t *testing.T, m *Manager, saved store.Store, current state.State) {
	t.Helper()
	put := current
	put.Revision++
	reviewed := cloneOperationState(put)
	reviewed.Interfaces[0].BindIP = "192.0.2.10"
	plan, err := m.CompileBoundPlan(reviewed)
	if err != nil {
		t.Fatalf("compile competing review: %v", err)
	}
	start := make(chan struct{})
	putResult, reviewResult := make(chan error, 1), make(chan error, 1)
	go func() { <-start; putResult <- m.ApplyRevision(put) }()
	go func() { <-start; reviewResult <- m.ExecuteBoundPlan(plan.ID) }()
	close(start)
	putErr, reviewErr := <-putResult, <-reviewResult
	want := put
	switch {
	case putErr == nil && errors.Is(reviewErr, ErrBoundPlanRefused):
	case reviewErr == nil && errors.Is(putErr, ErrStaleRevision):
		want = reviewed
	default:
		t.Fatalf("expected one winning writer: PUT=%v reviewed=%v", putErr, reviewErr)
	}
	got, err := saved.Load()
	_, rev, verified := m.StateSnapshot()
	if err != nil || got.Checksum() != want.Checksum() || m.Applied().Checksum() != want.Checksum() || rev != int64(want.Revision) || !verified {
		t.Fatalf("winning state not saved and verified: revision=%d verified=%v load=%v", rev, verified, err)
	}
	live, err := (uapi.Client{Socket: "/run/amneziawg/wgotest0.sock"}).Get()
	if err != nil || normalizeBind(live.Fields["bind_ip"]) != want.Interfaces[0].BindIP {
		t.Fatalf("winning bind not present in live UAPI: %v", err)
	}
	if err := m.ExecuteBoundPlan(plan.ID); !errors.Is(err, ErrBoundPlanRefused) {
		t.Fatalf("competing review was replayable: %v", err)
	}
	t.Logf("competing revision %d: PUT=%v reviewed=%v", want.Revision, putErr, reviewErr)
}

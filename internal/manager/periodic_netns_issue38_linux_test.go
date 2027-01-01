//go:build linux

package manager

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/netsetup"
)

func TestPeriodicFirewallDriftNetNS(t *testing.T) { periodicKernelDrift(t, false) }
func TestPeriodicRoutingDriftNetNS(t *testing.T)  { periodicKernelDrift(t, true) }

func periodicKernelDrift(t *testing.T, routing bool) {
	t.Helper()
	const key = "WGOCT_PERIODIC_PARENT_NS"
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if parent := os.Getenv(key); parent == "" {
		for _, name := range []string{"unshare", "ip", "iptables", "ip6tables"} {
			if _, err := exec.LookPath(name); err != nil {
				t.Skip(err)
			}
		}
		if out, err := exec.Command("unshare", "-Urn", "true").CombinedOutput(); err != nil {
			t.Skipf("netns unavailable: %v: %s", err, out)
		}
		cmd := exec.Command("unshare", "-Urn", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), key+"="+ns)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated test: %v: %s", err, out)
		}
		t.Logf("%s", out)
		return
	} else if parent == ns {
		t.Fatal("refusing parent namespace")
	}
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v: %s", name, args, err, out)
		}
		return string(out)
	}
	run("ip", "link", "add", "uplink0", "type", "dummy")
	run("ip", "link", "set", "uplink0", "up")
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "uplink0")
	run("ip", "addr", "add", "192.0.2.2/24", "dev", "uplink0")
	want := bindState("")
	want.Revision = 42
	want.Interfaces[0].EgressInterface = "uplink0"
	want.Interfaces[0].SNATIP = "192.0.2.2"
	want.Interfaces[0].EgressGateway = "192.0.2.254"
	// Only the unrelated daemon/UAPI is faked; the backend under test is real.
	m, _, _, _ := bindManager()
	m.Store = &persistedRuntimeStore{value: want}
	var events []string
	m.Links = isolationLinks{events: &events}
	if routing {
		m.Router = netsetup.Router{Ops: netsetup.NetlinkRoutes{}}
	} else {
		m.Firewall = netsetup.IPTables{}
	}
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	table := strconv.Itoa(netsetup.RouteTable("wg0"))
	var snapshot func() string
	if routing {
		snapshot = func() string { return run("ip", "-4", "route", "show", "table", "all") }
		if !strings.Contains(snapshot(), "default via 192.0.2.254 dev uplink0 table "+table) {
			t.Fatal("boot did not create route")
		}
		run("ip", "-4", "route", "del", "default", "table", table)
	} else {
		snapshot = func() string { return run("iptables", "-t", "nat", "-S", "WGOCT_NAT") }
		if !strings.Contains(snapshot(), "wgoct:wg0") {
			t.Fatal("boot did not create NAT rule")
		}
		run("iptables", "-t", "nat", "-F", "WGOCT_NAT")
	}
	expected := "wgoct:wg0"
	if routing {
		expected = "default via 192.0.2.254 dev uplink0 table " + table
	}
	if got := snapshot(); strings.Contains(got, expected) {
		t.Fatalf("drift not applied: %s", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.ReconcilePeriodically(ctx, 50*time.Millisecond) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if strings.Contains(snapshot(), expected) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("periodic reconcile did not restore kernel state: %s", snapshot())
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Logf("kernel state restored in isolated namespace %s", ns)
}

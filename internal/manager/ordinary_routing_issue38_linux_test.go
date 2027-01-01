//go:build linux

package manager

import (
	"context"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/netsetup"
)

func TestOrdinaryPolicyRoutingAndImplicitEgressBoot(t *testing.T) {
	const parentKey = "WGOCT_TEST_ROUTING_PARENT_NS"
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if parent := os.Getenv(parentKey); parent == "" {
		for _, cmd := range []string{"unshare", "ip"} {
			if _, err := exec.LookPath(cmd); err != nil {
				t.Skipf("%s unavailable: %v", cmd, err)
			}
		}
		if out, err := exec.Command("unshare", "-Urn", "true").CombinedOutput(); err != nil {
			t.Skipf("network namespace unavailable: %v: %s", err, out)
		}
		cmd := exec.Command("unshare", "-Urn", os.Args[0], "-test.run=^TestOrdinaryPolicyRoutingAndImplicitEgressBoot$", "-test.v")
		cmd.Env = append(os.Environ(), parentKey+"="+ns)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated routing regression: %v:\n%s", err, out)
		} else {
			t.Logf("%s", out)
		}
		return
	} else if parent == ns {
		t.Fatal("refusing to alter parent namespace")
	}
	ip := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	for _, args := range [][]string{
		{"link", "add", "uplink0", "type", "dummy"},
		{"link", "set", "uplink0", "up"},
		{"addr", "add", "192.0.2.1/24", "dev", "uplink0"},
		{"addr", "add", "192.0.2.2/24", "dev", "uplink0"},
		{"route", "add", "default", "via", "192.0.2.254", "dev", "uplink0"},
	} {
		ip(args...)
	}

	want := bindState("")
	want.Revision = 42
	table := strconv.Itoa(netsetup.RouteTable(want.Interfaces[0].Name))
	_, lookup := netsetup.RoutePriorities(netsetup.RouteTable(want.Interfaces[0].Name))
	foreignRoute := []string{"203.0.113.0/24", "dev", "uplink0", "table", table}
	foreignRule := []string{"priority", strconv.Itoa(lookup), "from", "198.51.100.0/24", "lookup", table}
	ip(append([]string{"route", "add"}, foreignRoute...)...)
	ip(append([]string{"rule", "add"}, foreignRule...)...)
	before := []string{ip("rule", "show"), ip("route", "show", "table", table)}
	for _, mode := range []string{"client", ""} {
		m, _, _, store := bindManager()
		m.Router = netsetup.Router{Ops: netsetup.NetlinkRoutes{}}
		want.Interfaces[0].Mode = mode
		if err := m.ApplyRevision(want); err == nil || !strings.Contains(err.Error(), "unsupported route") {
			t.Fatalf("mode %q: expected unsupported route refusal, got %v", mode, err)
		}
		if store.saves != 0 || !reflect.DeepEqual(before, []string{ip("rule", "show"), ip("route", "show", "table", table)}) {
			t.Fatalf("mode %q: changed foreign routing or saved rejected revision", mode)
		}
	}
	ip(append([]string{"rule", "del"}, foreignRule...)...)
	ip(append([]string{"route", "del"}, foreignRoute...)...)

	want.Interfaces[0].SNATIP = "192.0.2.2"
	m, _, _, _ := bindManager()
	m.Router = netsetup.Router{Ops: netsetup.NetlinkRoutes{}, DefaultEgress: (netsetup.Netlink{}).DefaultRouteInterface}
	m.Store = &bootRaceStore{value: want}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := m.Boot(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	got, revision, verified := m.StateSnapshot()
	if revision != 42 || !verified || got.Checksum() != want.Checksum() {
		t.Fatalf("boot: revision=%d, verified=%t", revision, verified)
	}
	if routes := ip("route", "show", "table", table); !strings.Contains(routes, "default via 192.0.2.254 dev uplink0") {
		t.Fatalf("boot did not restore policy default: %s", routes)
	}

	// A fresh manager has no in-memory routing receipt.
	restarted, _, _, _ := bindManager()
	restarted.Router = netsetup.Router{Ops: netsetup.NetlinkRoutes{}}
	restarted.Store = &bootRaceStore{value: want}
	if err := restarted.Boot(ctx, time.Hour); err != nil {
		t.Fatalf("restart boot: %v", err)
	}
	if err := restarted.removeRouting(want.Interfaces[0].Name); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if routes := ip("route", "show", "table", table); strings.TrimSpace(routes) != "" {
		t.Fatalf("routing cleanup left routes: %s", routes)
	}
}

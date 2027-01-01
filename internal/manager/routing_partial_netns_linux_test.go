//go:build linux

package manager

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/netsetup"
)

// Seed each prefix of the kernel mutations that a terminated apply can leave.
func TestRoutingInterruptedRetryNetNS(t *testing.T) {
	const key = "WGOCT_PARTIAL_PARENT_NS"
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if parent := os.Getenv(key); parent == "" {
		for _, cmd := range []string{"unshare", "ip"} {
			if _, err := exec.LookPath(cmd); err != nil {
				t.Skip(err)
			}
		}
		if out, err := exec.Command("unshare", "-Urn", "true").CombinedOutput(); err != nil {
			t.Skipf("netns unavailable: %v: %s", err, out)
		}
		cmd := exec.Command("unshare", "-Urn", os.Args[0], "-test.run=^TestRoutingInterruptedRetryNetNS$", "-test.v")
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
	ip := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	ip("link", "add", "uplink0", "type", "dummy")
	ip("link", "set", "uplink0", "up")
	ip("addr", "add", "192.0.2.1/24", "dev", "uplink0")
	ip("addr", "add", "192.0.2.2/24", "dev", "uplink0")
	ip("-6", "addr", "add", "2001:db8:1::1/64", "dev", "uplink0", "nodad")
	ip("-6", "addr", "add", "2001:db8:1::2/64", "dev", "uplink0", "nodad")
	for _, family := range []struct{ flag, subnet, snat, gw string }{{"-4", "10.10.0.0/24", "192.0.2.2", "192.0.2.254"}, {"-6", "2001:db8:2::/64", "2001:db8:1::1", "2001:db8:1::fe"}} {
		for stage := 0; stage <= 5; stage++ {
			t.Run(fmt.Sprintf("%s/stage%d", family.flag, stage), func(t *testing.T) {
				spec := netsetup.RouteSpec{Name: "wg0", ClientSubnet: family.subnet, SNATIP: family.snat, EgressIface: "uplink0", Gateway: family.gw}
				table := netsetup.RouteTable(spec.Name)
				sup, lookup := netsetup.RoutePriorities(table)
				tab := strconv.Itoa(table)
				m := &Manager{Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}}}
				if err := m.removeRouting(spec.Name); err != nil {
					t.Fatal(err)
				}
				if stage > 0 {
					ip(family.flag, "route", "add", "default", "via", family.gw, "dev", "uplink0", "table", tab)
				}
				srcs := []string{family.subnet, family.snat}
				count := 0
				for _, src := range srcs {
					for _, rule := range [][]string{{"priority", strconv.Itoa(sup), "from", src, "lookup", "main", "suppress_prefixlength", "0"}, {"priority", strconv.Itoa(lookup), "from", src, "lookup", tab}} {
						count++
						if stage > count {
							ip(append([]string{family.flag, "rule", "add"}, rule...)...)
						}
					}
				}
				if err := m.executeCheckedRouting(spec, true); err != nil {
					t.Fatalf("retry: %v", err)
				}
				restarted := &Manager{Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}}}
				if err := restarted.executeCheckedRouting(spec, true); err != nil {
					t.Fatalf("restart: %v", err)
				}
				if got := ip(family.flag, "route", "show", "table", tab); !strings.Contains(got, family.gw) {
					t.Fatalf("route: %s", got)
				}
				if got := ip(family.flag, "rule", "show"); strings.Count(got, "lookup "+tab) != 2 {
					t.Fatalf("rules: %s", got)
				}
				if err := restarted.removeRouting(spec.Name); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

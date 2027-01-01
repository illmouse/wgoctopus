//go:build linux

package manager

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/store"
)

func TestFirewallPartialBootCleanupNetNS(t *testing.T) {
	const key = "WGOCT_FIREWALL_PARENT_NS"
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if parent := os.Getenv(key); parent == "" {
		for _, name := range []string{"unshare", "iptables", "ip6tables"} {
			if _, err := exec.LookPath(name); err != nil {
				t.Skip(err)
			}
		}
		if out, err := exec.Command("unshare", "-Urn", "true").CombinedOutput(); err != nil {
			t.Skipf("netns unavailable: %v: %s", err, out)
		}
		cmd := exec.Command("unshare", "-Urn", os.Args[0], "-test.run=^TestFirewallPartialBootCleanupNetNS$", "-test.v")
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
	ipt := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("iptables", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("iptables %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	ipt("-t", "nat", "-N", "WGOCT_NAT")
	ipt("-t", "nat", "-A", "WGOCT_NAT", "-s", "10.10.0.0/24", "-m", "comment", "--comment", "wgoct:wg0", "-j", "MASQUERADE")
	ipt("-N", "WGOCT_FWD")
	ipt("-A", "WGOCT_FWD", "-i", "wg0", "-m", "comment", "--comment", "wgoct:wg0", "-j", "ACCEPT")
	dir := t.TempDir()
	if err := createFrozenMarker(dir); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Store: FileStore{Store: store.Store{Dir: dir}}, Firewall: netsetup.IPTables{}, Links: netsetup.Netlink{}}
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if got := ipt("-S", "WGOCT_FWD"); strings.Contains(got, "wgoct:wg0") {
		t.Fatalf("partial rule survived: %s", got)
	}
	if got := ipt("-t", "nat", "-S", "WGOCT_NAT"); strings.Contains(got, "wgoct:wg0") {
		t.Fatalf("partial NAT rule survived: %s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, frozenMarkerName)); !os.IsNotExist(err) {
		t.Fatalf("unexpected marker: %v", err)
	}
}

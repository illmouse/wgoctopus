package netsetup

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Run only in a disposable network namespace: this test owns its firewall.
func TestIsolationKernelRoundTrip(t *testing.T) {
	if os.Getenv("WGOCT_ISOLATION_KERNEL_TEST") != "1" {
		t.Skip("requires disposable network namespace")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	host := os.Getenv("WGOCT_HOST_NETNS")
	if host == "" || self == host {
		t.Fatal("refusing firewall test outside disposable network namespace")
	}
	f := IPTables{Path: "/usr/sbin/iptables", IPv6Path: "/usr/sbin/ip6tables"}
	specs := []FirewallSpec{
		{Name: "public", ClientSubnet: "10.10.0.0/24", EgressIface: "eth0"},
		{Name: "test", ClientSubnet: "10.1.0.0/24", EgressIface: "eth0"},
	}
	for i := 0; i < 2; i++ {
		if err := f.Prepare(specs); err != nil {
			t.Fatal(err)
		}
		for _, spec := range specs {
			if err := f.Ensure(spec); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.Finish(specs); err != nil {
			t.Fatal(err)
		}
	}
	names, err := f.OwnedInterfaces()
	if err != nil || len(names) < 2 {
		t.Fatalf("ownership roundtrip: %v %v", names, err)
	}
	out, err := exec.Command("/usr/sbin/iptables", "-S", "FORWARD").CombinedOutput()
	if err != nil || !strings.HasPrefix(string(out), "-P FORWARD ACCEPT\n-A FORWARD -j WGOCT_ISO_FWD\n") {
		t.Fatalf("hook ordering: %s %v", out, err)
	}
	for _, rule := range [][]string{
		{"-C", "WGOCT_ISO_FWD", "-i", "public", "-o", "test", "-j", "DROP"},
		{"-C", "WGOCT_ISO_IN", "-i", "test", "-d", "10.10.0.0/24", "-j", "DROP"},
	} {
		if err := f.checked(rule...); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Finish(nil); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command("/usr/sbin/iptables", "-S", "WGOCT_ISO_IN").CombinedOutput()
	if err != nil || strings.Contains(string(out), "-A ") {
		t.Fatalf("cleanup: %s %v", out, err)
	}
}

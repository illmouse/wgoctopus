package netsetup

import (
	"fmt"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

type memoryTables struct {
	chains map[string][][]string
	fail   string
	calls  []string
}

func newTables() *memoryTables {
	return &memoryTables{chains: map[string][][]string{"FORWARD": {{"-A", "FORWARD", "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT"}}, "INPUT": {{"-A", "INPUT", "-j", "ACCEPT"}}}}
}
func (m *memoryTables) Run(args []string) (string, int, error) {
	args = args[1:]
	key := strings.Join(args, " ")
	m.calls = append(m.calls, key)
	if m.fail != "" && strings.Contains(key, m.fail) {
		return "injected failure", 2, nil
	}
	if args[0] == "-t" {
		args = args[2:]
	}
	if len(args) == 1 && args[0] == "-S" {
		return "", 0, nil
	}
	op, chain := args[0], args[1]
	rules, exists := m.chains[chain]
	switch op {
	case "-N":
		if exists {
			return "", 1, nil
		}
		m.chains[chain] = nil
	case "-S":
		if !exists {
			return "", 1, nil
		}
		var lines []string
		for _, rule := range rules {
			lines = append(lines, strings.Join(rule, " "))
		}
		return strings.Join(lines, "\n"), 0, nil
	case "-A":
		if !exists {
			return "", 1, nil
		}
		m.chains[chain] = append(rules, append([]string(nil), args...))
	case "-I":
		rule := append([]string{"-A", chain}, args[3:]...)
		m.chains[chain] = append([][]string{rule}, rules...)
	case "-C", "-D":
		if op == "-D" && len(args) == 3 {
			n, err := strconv.Atoi(args[2])
			if err != nil || n < 1 || n > len(rules) {
				return "", 1, nil
			}
			m.chains[chain] = append(rules[:n-1], rules[n:]...)
			return "", 0, nil
		}
		target := append([]string{"-A"}, args[1:]...)
		for i, r := range rules {
			if reflect.DeepEqual(r, target) {
				if op == "-D" {
					m.chains[chain] = append(rules[:i], rules[i+1:]...)
				}
				return "", 0, nil
			}
		}
		return "", 1, nil
	default:
		return "", -1, fmt.Errorf("unsupported %v", args)
	}
	return "", 0, nil
}

func TestIsolationHooksAndLifecycle(t *testing.T) {
	v4, v6 := newTables(), newTables()
	f := IPTables{Exec: v4, Exec6: v6}
	specs := []FirewallSpec{{Name: "public", ClientSubnet: "10.10.0.0/24"}, {Name: "test", ClientSubnet: "10.1.0.0/24"}}
	if err := f.Prepare(specs); err != nil {
		t.Fatal(err)
	}
	for _, tables := range []*memoryTables{v4, v6} {
		for _, parent := range []string{"FORWARD", "INPUT"} {
			if tables.chains[parent][0][3] != map[string]string{"FORWARD": "WGOCT_ISO_FWD", "INPUT": "WGOCT_ISO_IN"}[parent] {
				t.Fatalf("isolation is not first: %v", tables.chains[parent])
			}
		}
	}
	want := []string{"-A", "WGOCT_ISO_IN", "-d", "10.1.0.0/24", "-i", "public", "-j", "DROP"}
	found := false
	for _, rule := range v4.chains["WGOCT_ISO_IN"] {
		if reflect.DeepEqual(rule, want) {
			found = true
		}
	}
	if !found {
		t.Fatal("other server INPUT destination is not blocked")
	}
	before4, before6 := fmt.Sprint(v4.chains), fmt.Sprint(v6.chains)
	if err := f.Prepare(specs); err != nil {
		t.Fatal(err)
	}
	if before4 != fmt.Sprint(v4.chains) || before6 != fmt.Sprint(v6.chains) {
		t.Fatal("repeated prepare changes rules")
	}
	if err := f.Prepare(specs[:1]); err != nil {
		t.Fatal(err)
	}
	if len(v4.chains["WGOCT_ISO_FWD"]) != 4 {
		t.Fatal("prepare prematurely prunes old guards")
	}
	if err := f.Finish(specs[:1]); err != nil {
		t.Fatal(err)
	}
	if len(v4.chains["WGOCT_ISO_FWD"]) != 0 {
		t.Fatal("finish does not remove obsolete guards")
	}
	if err := f.Finish(nil); err != nil {
		t.Fatal(err)
	}
	if len(v6.chains["WGOCT_ISO_FWD"]) != 0 {
		t.Fatal("IPv6 cleanup failed")
	}
}

func TestIsolationFailureAndLegacyOwnership(t *testing.T) {
	v4, v6 := newTables(), newTables()
	v4.chains["WGOCT_NAT"] = [][]string{{"-A", "WGOCT_NAT", "-s", "10.1.0.0/24", "-m", "comment", "--comment", "wgoct:test", "-j", "MASQUERADE"}}
	f := IPTables{Exec: v4, Exec6: v6}
	if err := f.Prepare([]FirewallSpec{{Name: "public", ClientSubnet: "10.10.0.0/24"}}); err != nil {
		t.Fatal(err)
	}
	if len(v4.chains["WGOCT_ISO_FWD"]) != 4 {
		t.Fatal("legacy interface omitted")
	}
	v6.fail = "-I INPUT"
	if err := f.Prepare(nil); err == nil {
		t.Fatal("nonzero command result ignored")
	}
	if len(v4.chains["WGOCT_ISO_FWD"]) != 4 {
		t.Fatal("failure removes existing guards")
	}
}

func TestIsolationOwnershipSurvivesFailureBeforeNAT(t *testing.T) {
	v4, v6 := newTables(), newTables()
	f := IPTables{Exec: v4, Exec6: v6}
	specs := []FirewallSpec{{Name: "public", ClientSubnet: "10.10.0.0/24"}, {Name: "test", ClientSubnet: "10.1.0.0/24"}}
	if err := f.Prepare(specs); err != nil {
		t.Fatal(err)
	}
	// A daemon/link apply fails before NAT exists, and the next request omits it.
	names, err := f.OwnedInterfaces()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(names, []string{"public", "test"}) {
		t.Fatalf("missing durable ownership: %v", names)
	}
	if err := f.Prepare(specs[:1]); err != nil {
		t.Fatal(err)
	}
	if len(v4.chains["WGOCT_ISO_FWD"]) != 4 {
		t.Fatal("retry loses stale interface guards")
	}
}

func TestFirewallEnsurePreservesIsolationAndNAT(t *testing.T) {
	v4, v6 := newTables(), newTables()
	f := IPTables{Exec: v4, Exec6: v6}
	for _, s := range []FirewallSpec{{Name: "public", ClientSubnet: "10.10.0.0/24", EgressIface: "eth0", SNATIP: "192.0.2.3"}, {Name: "test", ClientSubnet: "10.1.0.0/24", EgressIface: "eth0"}} {
		if err := f.Ensure(s); err != nil {
			t.Fatal(err)
		}
	}
	if v4.chains["FORWARD"][0][3] != "WGOCT_ISO_FWD" {
		t.Fatalf("accept jumps bypass isolation: %v", v4.chains["FORWARD"])
	}
	if len(v4.chains["WGOCT_ISO_FWD"]) != 4 {
		t.Fatal("direct Ensure misses other interface")
	}
	if len(v4.chains["WGOCT_NAT"]) != 2 {
		t.Fatal("missing NAT")
	}
	if !strings.Contains(fmt.Sprint(v4.chains["WGOCT_NAT"]), "SNAT --to-source 192.0.2.3") {
		t.Fatal("SNAT policy changed")
	}
	if err := f.Remove("test"); err != nil {
		t.Fatal(err)
	}
	if len(v4.chains["WGOCT_NAT"]) != 1 || !hasComment(v4.chains["WGOCT_NAT"][0], "wgoct:public") {
		t.Fatal("cleanup interferes with another interface")
	}
}

func TestIsolationPacketBoundaries(t *testing.T) {
	v4, v6 := newTables(), newTables()
	f := IPTables{Exec: v4, Exec6: v6}
	if err := f.Prepare([]FirewallSpec{{Name: "public", ClientSubnet: "10.10.0.0/24"}, {Name: "test", ClientSubnet: "10.1.0.0/24"}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, chain, in, out, dst string
		drop                      bool
	}{
		{"new cross instance", "WGOCT_ISO_FWD", "public", "test", "10.1.0.2", true},
		{"established reverse", "WGOCT_ISO_FWD", "test", "public", "10.10.0.2", true},
		{"other server INPUT", "WGOCT_ISO_IN", "public", "", "10.1.0.1", true},
		{"own server INPUT", "WGOCT_ISO_IN", "public", "", "10.10.0.1", false},
		{"internet egress", "WGOCT_ISO_FWD", "public", "eth0", "1.1.1.1", false},
		{"same instance peers", "WGOCT_ISO_FWD", "public", "public", "10.10.0.2", false},
		{"agent probe", "WGOCT_ISO_IN", "eth0", "", "10.1.0.1", false},
		{"unrelated traffic", "WGOCT_ISO_FWD", "docker0", "eth0", "10.1.0.2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drop := false
			for _, rule := range v4.chains[tc.chain] {
				match := true
				target := ""
				for i := 2; i+1 < len(rule); i++ {
					switch rule[i] {
					case "-i":
						match = match && rule[i+1] == tc.in
					case "-o":
						match = match && rule[i+1] == tc.out
					case "-d":
						prefix := netip.MustParsePrefix(rule[i+1])
						match = match && prefix.Contains(netip.MustParseAddr(tc.dst))
					case "-j":
						target = rule[i+1]
					}
				}
				if match && target == "DROP" {
					drop = true
					break
				}
			}
			if drop != tc.drop {
				t.Fatalf("drop=%v want=%v", drop, tc.drop)
			}
		})
	}
}

func TestIsolationCanonicalPrefixesAndExactInterfaces(t *testing.T) {
	v4, v6 := newTables(), newTables()
	f := IPTables{Exec: v4, Exec6: v6}
	if err := f.Prepare([]FirewallSpec{{Name: "public", ClientSubnet: "10.10.0.1/24"}}); err != nil {
		t.Fatal(err)
	}
	if got := v4.chains["WGOCT_ISO_IN"][0][3]; got != "10.10.0.0/24" {
		t.Fatal(got)
	}
	if err := f.Prepare([]FirewallSpec{{Name: "wg+", ClientSubnet: "10.10.0.0/24"}}); err == nil {
		t.Fatal("iptables interface wildcard allowed")
	}
}

package hop

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/netsetup"
)

const natRules = "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P PREROUTING ACCEPT\n-P POSTROUTING ACCEPT\n-N WGOCT_HOP_DNAT\n"
const ownedRule = "-A WGOCT_HOP_DNAT -p udp --dport 16000 -m comment --comment wgoct:hop:16000 -j DNAT --to-destination 192.0.2.2:17000"
const foreignRule = "-A WGOCT_HOP_DNAT -j RETURN"

type cleanupRaceFirewall struct {
	live      netsetup.FirewallSnapshot
	inject    bool
	mutations int
}

func (f *cleanupRaceFirewall) Run(args []string) (string, int, error) {
	if args[3] == "-S" {
		if args[2] == "nat" {
			return natRules + ownedRule, 0, nil
		}
		return "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P FORWARD ACCEPT", 0, nil
	}
	f.mutations++
	if f.inject && f.mutations == 1 {
		f.live.IPv4NAT.Chains[dnatChain] = append(f.live.IPv4NAT.Chains[dnatChain], strings.Fields(foreignRule))
	}
	next, err := netsetup.SimulateFirewallChanges(f.live, []netsetup.FirewallChange{{Args: args[1:]}}, false)
	if err != nil {
		return err.Error(), 1, nil
	}
	f.live = next
	return "", 0, nil
}

func TestHopTeardownLeavesConcurrentForeignRule(t *testing.T) {
	for _, inject := range []bool{false, true} {
		runner := &cleanupRaceFirewall{inject: inject}
		runner.live.IPv4NAT.Chains = map[string][][]string{dnatChain: {strings.Fields(ownedRule)}}
		_, err := New(Deps{Runner: runner}).Apply(context.Background(), nil)
		rules, exists := runner.live.IPv4NAT.Chains[dnatChain]
		if inject {
			if err == nil || !exists || len(rules) != 1 || strings.Join(rules[0], " ") != foreignRule {
				t.Fatalf("cleanup error=%v chain exists=%t rules=%v", err, exists, rules)
			}
		} else if err != nil || exists {
			t.Fatalf("cleanup error=%v chain exists=%t", err, exists)
		}
	}
}

func TestLegacyHopCleanupDoesNotBlockOrdinaryApplyButBlocksReview(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, cleanupName)
	const record = "legacy destination-only intent"
	if err := os.WriteFile(path, []byte(record), 0600); err != nil {
		t.Fatal(err)
	}
	runner := &cleanupRaceFirewall{}
	runner.live.IPv4NAT.Chains = map[string][][]string{dnatChain: {strings.Fields(ownedRule)}}
	f := New(Deps{StateDir: dir, Conntrack: NetlinkConntrack{}, Runner: runner})
	if result, err := f.Apply(context.Background(), nil); err != nil || !result.Changed || result.Flushed != 0 {
		t.Fatalf("ordinary apply result=%+v err=%v", result, err)
	}
	if _, err := f.Snapshot(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "ownership") {
		t.Fatalf("reviewed snapshot err=%v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != record {
		t.Fatalf("intent modified: %s (%v)", got, err)
	}
}

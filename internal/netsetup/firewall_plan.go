package netsetup

import (
	"fmt"
	"net/netip"
	"strings"
)

// FirewallChange is a frozen iptables argv, without the executable or -w.
// These changes are descriptive only and are not an execution contract.
type FirewallChange struct {
	IPv6 bool
	Args []string
}

// PlanIsolationFinish plans the final isolation chains and their first-position
// hooks. It deliberately refuses unfamiliar isolation rules: the existing
// implementation prunes entire chains, so their ownership must be certain.
// It does not plan per-interface forwarding/NAT or full apply.
func PlanIsolationFinish(snapshot FirewallSnapshot, specs []FirewallSpec) ([]FirewallChange, error) {
	var normalized []FirewallSpec
	seen := map[string]bool{}
	for _, spec := range specs {
		if err := validateSpec(spec); err != nil {
			return nil, err
		}
		spec.ClientSubnet = netip.MustParsePrefix(spec.ClientSubnet).Masked().String()
		key := spec.Name + "/" + spec.ClientSubnet
		if !seen[key] {
			normalized = append(normalized, spec)
			seen[key] = true
		}
	}
	var changes []FirewallChange
	for _, family := range []struct {
		ipv6  bool
		table FirewallTable
	}{{true, snapshot.IPv6Filter}, {false, snapshot.IPv4Filter}} {
		for _, hook := range []struct{ parent, chain string }{{"FORWARD", "WGOCT_ISO_FWD"}, {"INPUT", "WGOCT_ISO_IN"}} {
			parentRules, ok := family.table.Chains[hook.parent]
			if !ok || family.table.Policies[hook.parent] == "" {
				return nil, fmt.Errorf("missing %s policy", hook.parent)
			}
			original, exists := family.table.Chains[hook.chain]
			current := make([][]string, len(original))
			for i, rule := range original {
				current[i] = append([]string(nil), rule...)
			}
			if exists {
				if _, builtin := family.table.Policies[hook.chain]; builtin {
					return nil, fmt.Errorf("isolation chain is builtin: %s", hook.chain)
				}
				for _, rule := range current {
					if !supportedIsolationRule(rule, hook.chain, family.ipv6) {
						return nil, fmt.Errorf("unsupported isolation rule: %v", rule)
					}
				}
			} else {
				changes = append(changes, FirewallChange{family.ipv6, []string{"-N", hook.chain}})
			}
			var want [][]string
			for _, a := range normalized {
				if !family.ipv6 && hook.parent == "INPUT" {
					want = append(want, []string{"-A", hook.chain, "-s", a.ClientSubnet, "-i", a.Name, "-m", "comment", "--comment", "wgoct:" + a.Name})
				}
				if family.ipv6 {
					want = append(want, []string{"-A", hook.chain, "-i", a.Name, "-j", "DROP"})
					if hook.parent == "FORWARD" {
						want = append(want, []string{"-A", hook.chain, "-o", a.Name, "-j", "DROP"})
					}
					continue
				}
				for _, b := range normalized {
					if a.Name == b.Name {
						continue
					}
					want = append(want, []string{"-A", hook.chain, "-d", b.ClientSubnet, "-i", a.Name, "-j", "DROP"})
					if hook.parent == "FORWARD" {
						want = append(want, []string{"-A", hook.chain, "-i", a.Name, "-o", b.Name, "-j", "DROP"})
					}
				}
			}
			for _, rule := range want {
				if !containsFirewallRule(current, rule) {
					changes = append(changes, FirewallChange{family.ipv6, append([]string(nil), rule...)})
					current = append(current, rule)
				}
			}
			changes = append(changes, FirewallChange{family.ipv6, []string{"-I", hook.parent, "1", "-j", hook.chain}})
			for i := len(parentRules) - 1; i >= 0; i-- {
				if containsFirewallRule([][]string{parentRules[i]}, []string{"-A", hook.parent, "-j", hook.chain}) {
					changes = append(changes, FirewallChange{family.ipv6, []string{"-D", hook.parent, fmt.Sprint(i + 2)}})
				}
			}
			for _, rule := range current {
				if !containsFirewallRule(want, rule) {
					args := append([]string(nil), rule...)
					args[0] = "-D"
					changes = append(changes, FirewallChange{family.ipv6, args})
				}
			}
		}
	}
	return changes, nil
}

// PlanIsolationPrepare describes Prepare without executing it.
func PlanIsolationPrepare(snapshot FirewallSnapshot, specs []FirewallSpec) ([]FirewallChange, error) {
	allSpecs := append([]FirewallSpec(nil), specs...)
	for _, source := range []struct {
		table FirewallTable
		chain string
	}{{snapshot.IPv4NAT, "WGOCT_NAT"}, {snapshot.IPv4Filter, "WGOCT_ISO_IN"}} {
		for _, rule := range source.table.Chains[source.chain] {
			if len(rule) < 2 || rule[0] != "-A" || rule[1] != source.chain {
				return nil, fmt.Errorf("invalid ownership rule: %v", rule)
			}
			var name, subnet string
			for i := 0; i+1 < len(rule); i++ {
				if rule[i] == "--comment" && strings.HasPrefix(rule[i+1], "wgoct:") {
					name = strings.TrimPrefix(rule[i+1], "wgoct:")
				}
				if rule[i] == "-s" {
					subnet = rule[i+1]
				}
			}
			if name != "" && subnet != "" {
				owned := FirewallSpec{Name: name, ClientSubnet: subnet}
				if err := validateSpec(owned); err != nil {
					return nil, err
				}
				allSpecs = append(allSpecs, owned)
			}
		}
	}
	var normalized []FirewallSpec
	seen := map[string]bool{}
	for _, spec := range allSpecs {
		if err := validateSpec(spec); err != nil {
			return nil, err
		}
		spec.ClientSubnet = netip.MustParsePrefix(spec.ClientSubnet).Masked().String()
		key := spec.Name + "/" + spec.ClientSubnet
		if !seen[key] {
			normalized = append(normalized, spec)
			seen[key] = true
		}
	}
	var changes []FirewallChange
	for _, family := range []struct {
		ipv6  bool
		table FirewallTable
	}{{true, snapshot.IPv6Filter}, {false, snapshot.IPv4Filter}} {
		for _, hook := range []struct{ parent, chain string }{{"FORWARD", "WGOCT_ISO_FWD"}, {"INPUT", "WGOCT_ISO_IN"}} {
			parentRules, ok := family.table.Chains[hook.parent]
			if !ok || family.table.Policies[hook.parent] == "" {
				return nil, fmt.Errorf("missing %s policy", hook.parent)
			}
			original, exists := family.table.Chains[hook.chain]
			current := make([][]string, len(original))
			for i, rule := range original {
				current[i] = append([]string(nil), rule...)
			}
			if exists {
				if _, builtin := family.table.Policies[hook.chain]; builtin {
					return nil, fmt.Errorf("isolation chain is builtin: %s", hook.chain)
				}
				for i, rule := range current {
					canonical, err := canonicalPrepareRule(rule, hook.chain, family.ipv6)
					if err != nil {
						return nil, err
					}
					current[i] = canonical
				}
			} else {
				changes = append(changes, FirewallChange{family.ipv6, []string{"-N", hook.chain}})
			}
			var want [][]string
			for _, a := range normalized {
				if !family.ipv6 && hook.parent == "INPUT" {
					want = append(want, []string{"-A", hook.chain, "-s", a.ClientSubnet, "-i", a.Name, "-m", "comment", "--comment", "wgoct:" + a.Name})
				}
				if family.ipv6 {
					want = append(want, []string{"-A", hook.chain, "-i", a.Name, "-j", "DROP"})
					if hook.parent == "FORWARD" {
						want = append(want, []string{"-A", hook.chain, "-o", a.Name, "-j", "DROP"})
					}
					continue
				}
				for _, b := range normalized {
					if a.Name == b.Name {
						continue
					}
					want = append(want, []string{"-A", hook.chain, "-d", b.ClientSubnet, "-i", a.Name, "-j", "DROP"})
					if hook.parent == "FORWARD" {
						want = append(want, []string{"-A", hook.chain, "-i", a.Name, "-o", b.Name, "-j", "DROP"})
					}
				}
			}
			for _, rule := range want {
				if !containsFirewallRule(current, rule) {
					changes = append(changes, FirewallChange{family.ipv6, append([]string(nil), rule...)})
					current = append(current, rule)
				}
			}
			changes = append(changes, FirewallChange{family.ipv6, []string{"-I", hook.parent, "1", "-j", hook.chain}})
			for i := len(parentRules) - 1; i >= 0; i-- {
				if containsFirewallRule([][]string{parentRules[i]}, []string{"-A", hook.parent, "-j", hook.chain}) {
					changes = append(changes, FirewallChange{family.ipv6, []string{"-D", hook.parent, fmt.Sprint(i + 2)}})
				}
			}
		}
	}
	return changes, nil
}

// canonicalPrepareRule accepts only generated isolation rule shapes. Snapshot
// comment values are already unquoted by splitRule.
func canonicalPrepareRule(rule []string, chain string, ipv6 bool) ([]string, error) {
	if len(rule) < 2 || rule[0] != "-A" || rule[1] != chain || len(rule)%2 != 0 {
		return nil, fmt.Errorf("unsupported isolation rule: %v", rule)
	}
	options := map[string]string{}
	for i := 2; i < len(rule); i += 2 {
		key := rule[i]
		switch key {
		case "-s", "-d", "-i", "-o", "-j", "-m", "--comment":
		default:
			return nil, fmt.Errorf("unsupported isolation rule: %v", rule)
		}
		if _, exists := options[key]; exists {
			return nil, fmt.Errorf("unsupported isolation rule: %v", rule)
		}
		options[key] = rule[i+1]
	}
	canonical := []string{"-A", chain}
	for _, key := range []string{"-s", "-d", "-i", "-o", "-m", "--comment", "-j"} {
		if value, exists := options[key]; exists {
			if key == "-s" || key == "-d" {
				if prefix, err := netip.ParsePrefix(value); err == nil {
					value = prefix.Masked().String()
				}
			}
			canonical = append(canonical, key, value)
		}
	}
	if !supportedIsolationRule(canonical, chain, ipv6) {
		return nil, fmt.Errorf("unsupported isolation rule: %v", rule)
	}
	return canonical, nil
}

func containsFirewallRule(rules [][]string, rule []string) bool {
	for _, candidate := range rules {
		if len(candidate) != len(rule) {
			continue
		}
		equal := true
		for i := range rule {
			if candidate[i] != rule[i] {
				equal = false
				break
			}
		}
		if equal {
			return true
		}
	}
	return false
}

func supportedIsolationRule(rule []string, chain string, ipv6 bool) bool {
	if len(rule) < 2 || rule[0] != "-A" || rule[1] != chain {
		return false
	}
	validIface := func(s string) bool { return validateIface(s) == nil }
	if ipv6 {
		return len(rule) == 6 && (rule[2] == "-i" || (chain == "WGOCT_ISO_FWD" && rule[2] == "-o")) && validIface(rule[3]) && rule[4] == "-j" && rule[5] == "DROP"
	}
	if len(rule) == 10 && chain == "WGOCT_ISO_IN" && rule[2] == "-s" && rule[4] == "-i" && validIface(rule[5]) && rule[6] == "-m" && rule[7] == "comment" && rule[8] == "--comment" && rule[9] == "wgoct:"+rule[5] {
		p, err := netip.ParsePrefix(rule[3])
		return err == nil && p.Addr().Is4()
	}
	if len(rule) != 8 || rule[4] != "-i" || !validIface(rule[5]) || rule[6] != "-j" || rule[7] != "DROP" {
		return len(rule) == 8 && chain == "WGOCT_ISO_FWD" && rule[2] == "-i" && validIface(rule[3]) && rule[4] == "-o" && validIface(rule[5]) && rule[6] == "-j" && rule[7] == "DROP"
	}
	if rule[2] != "-d" {
		return false
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(rule[3]))
	return err == nil && p.Addr().Is4()
}

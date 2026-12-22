package netsetup

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// SimulateFirewallChanges returns an independent snapshot after applying changes.
// Forwarding intent is separate from iptables arguments.
func SimulateFirewallChanges(snapshot FirewallSnapshot, changes []FirewallChange, enableIPv4Forward bool) (FirewallSnapshot, error) {
	result := snapshot
	result.IPv4Filter = cloneFirewallTable(snapshot.IPv4Filter)
	result.IPv4NAT = cloneFirewallTable(snapshot.IPv4NAT)
	result.IPv6Filter = cloneFirewallTable(snapshot.IPv6Filter)
	if enableIPv4Forward {
		if result.IPv4Forward != "0" && result.IPv4Forward != "1" {
			return FirewallSnapshot{}, fmt.Errorf("invalid IPv4 forwarding value %q", result.IPv4Forward)
		}
		result.IPv4Forward = "1"
	}
	for _, change := range changes {
		if err := simulateFirewallChange(&result, change); err != nil {
			return FirewallSnapshot{}, err
		}
	}
	return result, nil
}

func cloneFirewallTable(table FirewallTable) FirewallTable {
	result := FirewallTable{}
	if table.Policies != nil {
		result.Policies = make(map[string]string, len(table.Policies))
		for chain, policy := range table.Policies {
			result.Policies[chain] = policy
		}
	}
	if table.Chains != nil {
		result.Chains = make(map[string][][]string, len(table.Chains))
		for chain, rules := range table.Chains {
			if rules == nil {
				result.Chains[chain] = nil
				continue
			}
			copied := make([][]string, len(rules))
			for i, rule := range rules {
				copied[i] = slices.Clone(rule)
			}
			result.Chains[chain] = copied
		}
	}
	return result
}

func simulateFirewallChange(snapshot *FirewallSnapshot, change FirewallChange) error {
	args := change.Args
	tableName := "filter"
	if len(args) > 0 && args[0] == "-t" {
		if len(args) < 2 {
			return fmt.Errorf("missing firewall table: %v", change.Args)
		}
		tableName, args = args[1], args[2:]
	}
	var table *FirewallTable
	switch {
	case tableName == "filter" && !change.IPv6:
		table = &snapshot.IPv4Filter
	case tableName == "filter" && change.IPv6:
		table = &snapshot.IPv6Filter
	case tableName == "nat" && !change.IPv6:
		table = &snapshot.IPv4NAT
	default:
		return fmt.Errorf("unsupported firewall table: %s", tableName)
	}
	if len(args) < 2 || args[1] == "" || strings.HasPrefix(args[1], "-") {
		return fmt.Errorf("invalid firewall change: %v", change.Args)
	}
	op, chain := args[0], args[1]
	rules, exists := table.Chains[chain]
	if op == "-N" {
		if len(args) != 2 || exists {
			return fmt.Errorf("invalid chain creation: %v", change.Args)
		}
		if table.Chains == nil {
			table.Chains = make(map[string][][]string)
		}
		table.Chains[chain] = nil
		return nil
	}
	if !exists {
		return fmt.Errorf("missing firewall chain %s", chain)
	}
	if op == "-F" {
		if len(args) != 2 || table.Policies[chain] != "" {
			return fmt.Errorf("invalid chain flush")
		}
		table.Chains[chain] = nil
		return nil
	}
	if op == "-X" {
		if len(args) != 2 || table.Policies[chain] != "" || len(rules) != 0 {
			return fmt.Errorf("invalid chain deletion")
		}
		for _, other := range table.Chains {
			for _, rule := range other {
				for i := 2; i+1 < len(rule); i++ {
					if (rule[i] == "-j" || rule[i] == "-g") && rule[i+1] == chain {
						return fmt.Errorf("chain is referenced")
					}
				}
			}
		}
		delete(table.Chains, chain)
		return nil
	}
	if op != "-A" && op != "-I" && op != "-D" {
		return fmt.Errorf("unsupported firewall operation: %v", change.Args)
	}
	rest := args[2:]
	index := 0
	if op == "-I" || (op == "-D" && len(rest) == 1) {
		if len(rest) == 0 {
			return fmt.Errorf("missing rule index: %v", change.Args)
		}
		n, err := strconv.Atoi(rest[0])
		limit := len(rules)
		if op == "-I" {
			limit++
		}
		if err != nil || n < 1 || n > limit || strconv.Itoa(n) != rest[0] {
			return fmt.Errorf("invalid rule index: %v", change.Args)
		}
		index, rest = n-1, rest[1:]
		if op == "-D" {
			table.Chains[chain] = append(rules[:index], rules[index+1:]...)
			return nil
		}
	}
	if len(rest) == 0 || len(rest)%2 != 0 {
		return fmt.Errorf("invalid rule specification: %v", change.Args)
	}
	for i := 0; i < len(rest); i += 2 {
		switch rest[i] {
		case "-s", "-d", "-i", "-o", "-m", "--comment", "--ctstate", "-j", "--to-source", "-p", "--dport", "--sport", "--ctorigdst", "--ctorigdstport", "--to-destination":
		default:
			return fmt.Errorf("unsupported rule option: %s", rest[i])
		}
		if rest[i+1] == "" {
			return fmt.Errorf("empty rule option: %s", rest[i])
		}
	}
	rule := append([]string{"-A", chain}, rest...)
	switch op {
	case "-A":
		table.Chains[chain] = append(rules, rule)
	case "-I":
		rules = append(rules, nil)
		copy(rules[index+1:], rules[index:])
		rules[index] = rule
		table.Chains[chain] = rules
	case "-D":
		for i, existing := range rules {
			if slices.Equal(existing, rule) {
				table.Chains[chain] = append(rules[:i], rules[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("rule not found: %v", change.Args)
	}
	return nil
}

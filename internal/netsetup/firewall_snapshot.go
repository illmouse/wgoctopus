package netsetup

import (
	"fmt"
	"os"
	"strings"
)

// FirewallTable contains all chains and ordered rules of one table.
type FirewallTable struct {
	Policies map[string]string
	Chains   map[string][][]string
}

// FirewallSnapshot covers the tables touched by firewall and isolation. Reads
// are sequential, not atomic; this is not a complete apply snapshot.
type FirewallSnapshot struct {
	IPv4Filter, IPv4NAT, IPv6Filter FirewallTable
	IPv4Forward                     string
}

// FirewallSnapshotReader is independent of the mutation API.
type FirewallSnapshotReader interface {
	FirewallSnapshot() (FirewallSnapshot, error)
}

// FirewallSnapshot reads whole tables to distinguish missing chains from errors
// and preserve unrelated rules and ordering.
func (f IPTables) FirewallSnapshot() (FirewallSnapshot, error) {
	v6 := f
	v6.Exec, v6.Path = f.Exec6, f.IPv6Path
	if v6.Path == "" {
		v6.Path = "ip6tables"
	}
	var result FirewallSnapshot
	var err error
	if result.IPv4Filter, err = f.ReadFirewallTable("filter"); err != nil {
		return FirewallSnapshot{}, err
	}
	if result.IPv4NAT, err = f.ReadFirewallTable("nat"); err != nil {
		return FirewallSnapshot{}, err
	}
	if result.IPv6Filter, err = v6.ReadFirewallTable("filter"); err != nil {
		return FirewallSnapshot{}, err
	}
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return FirewallSnapshot{}, fmt.Errorf("read IPv4 forwarding: %w", err)
	}
	result.IPv4Forward = strings.TrimSpace(string(raw))
	if result.IPv4Forward != "0" && result.IPv4Forward != "1" {
		return FirewallSnapshot{}, fmt.Errorf("invalid IPv4 forwarding value %q", result.IPv4Forward)
	}
	return result, nil
}

// ReadFirewallTable reads a single table.
func (f IPTables) ReadFirewallTable(table string) (FirewallTable, error) {
	out, code, err := f.run("-t", table, "-S")
	if err != nil || code != 0 {
		return FirewallTable{}, fmt.Errorf("read %s table (exit %d): %s: %v", table, code, strings.TrimSpace(out), err)
	}
	result := FirewallTable{Policies: map[string]string{}, Chains: map[string][][]string{}}
	for _, line := range strings.Split(out, "\n") {
		fields, err := splitRule(line)
		if err != nil {
			return FirewallTable{}, err
		}
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "-P":
			if len(fields) != 3 || (fields[2] != "ACCEPT" && fields[2] != "DROP") {
				return FirewallTable{}, fmt.Errorf("unsupported policy: %s", line)
			}
			if _, exists := result.Chains[fields[1]]; exists {
				return FirewallTable{}, fmt.Errorf("duplicate chain: %s", fields[1])
			}
			result.Policies[fields[1]] = fields[2]
			result.Chains[fields[1]] = nil
		case "-N":
			if len(fields) != 2 {
				return FirewallTable{}, fmt.Errorf("invalid chain: %s", line)
			}
			if _, exists := result.Chains[fields[1]]; exists {
				return FirewallTable{}, fmt.Errorf("duplicate chain: %s", fields[1])
			}
			result.Chains[fields[1]] = nil
		case "-A":
			if len(fields) < 3 {
				return FirewallTable{}, fmt.Errorf("invalid rule: %s", line)
			}
			if _, exists := result.Chains[fields[1]]; !exists {
				return FirewallTable{}, fmt.Errorf("rule before chain declaration: %s", line)
			}
			result.Chains[fields[1]] = append(result.Chains[fields[1]], append([]string(nil), fields...))
		default:
			return FirewallTable{}, fmt.Errorf("unsupported iptables output: %s", line)
		}
	}
	required := []string{"INPUT", "FORWARD", "OUTPUT"}
	if table == "nat" {
		required = []string{"PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"}
	}
	for _, chain := range required {
		if _, ok := result.Policies[chain]; !ok {
			return FirewallTable{}, fmt.Errorf("missing %s policy in %s", chain, table)
		}
	}
	return result, nil
}

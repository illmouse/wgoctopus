package netsetup

import (
	"fmt"
	"net/netip"
)

// InterfaceFirewallPlan describes changes without executing them.
type InterfaceFirewallPlan struct {
	Changes           []FirewallChange
	EnableIPv4Forward bool
}

// PlanFirewallEnsure plans per-interface forwarding and NAT after isolation
// preparation. The egress interface must already be resolved.
func PlanFirewallEnsure(snapshot FirewallSnapshot, spec FirewallSpec) (InterfaceFirewallPlan, error) {
	if err := validateSpec(spec); err != nil {
		return InterfaceFirewallPlan{}, err
	}
	if spec.EgressIface == "" {
		return InterfaceFirewallPlan{}, fmt.Errorf("resolved egress interface required")
	}
	if spec.SNATIP != "" {
		ip, _ := netip.ParseAddr(spec.SNATIP)
		if !ip.Is4() {
			return InterfaceFirewallPlan{}, fmt.Errorf("SNAT address must be IPv4")
		}
	}
	if snapshot.IPv4Forward != "0" && snapshot.IPv4Forward != "1" {
		return InterfaceFirewallPlan{}, fmt.Errorf("invalid IPv4 forwarding value %q", snapshot.IPv4Forward)
	}
	spec.ClientSubnet = netip.MustParsePrefix(spec.ClientSubnet).Masked().String()
	tag := "wgoct:" + spec.Name
	filter := [][]string{
		{"-A", "WGOCT_FWD", "-i", spec.Name, "-m", "comment", "--comment", tag, "-j", "ACCEPT"},
		{"-A", "WGOCT_FWD", "-o", spec.Name, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-m", "comment", "--comment", tag, "-j", "ACCEPT"},
		{"-A", "WGOCT_FWD", "-s", spec.ClientSubnet, "-o", spec.EgressIface, "-m", "comment", "--comment", tag, "-j", "ACCEPT"},
	}
	nat := []string{"-A", "WGOCT_NAT", "-s", spec.ClientSubnet, "-o", spec.EgressIface, "-m", "comment", "--comment", tag}
	if spec.SNATIP == "" {
		nat = append(nat, "-j", "MASQUERADE")
	} else {
		nat = append(nat, "-j", "SNAT", "--to-source", spec.SNATIP)
	}
	plan, err := planInterfaceFirewall(snapshot, spec.Name, filter, [][]string{nat}, true)
	if err != nil {
		return InterfaceFirewallPlan{}, err
	}
	plan.EnableIPv4Forward = snapshot.IPv4Forward == "0"
	return plan, nil
}

// PlanFirewallRemove plans removal of only the exact interface-tagged rules.
func PlanFirewallRemove(snapshot FirewallSnapshot, name string) (InterfaceFirewallPlan, error) {
	if err := validateIface(name); err != nil {
		return InterfaceFirewallPlan{}, err
	}
	return planInterfaceFirewall(snapshot, name, nil, nil, false)
}

func planInterfaceFirewall(snapshot FirewallSnapshot, name string, filter, nat [][]string, ensure bool) (InterfaceFirewallPlan, error) {
	var plan InterfaceFirewallPlan
	for _, item := range []struct {
		table         FirewallTable
		parent, chain string
		prefix        []string
		want          [][]string
		position      string
	}{
		{snapshot.IPv4Filter, "FORWARD", "WGOCT_FWD", nil, filter, "2"},
		{snapshot.IPv4NAT, "POSTROUTING", "WGOCT_NAT", []string{"-t", "nat"}, nat, "1"},
	} {
		parent, ok := item.table.Chains[item.parent]
		if !ok || (item.table.Policies[item.parent] != "ACCEPT" && item.table.Policies[item.parent] != "DROP") {
			return InterfaceFirewallPlan{}, fmt.Errorf("missing or invalid %s policy", item.parent)
		}
		rules, exists := item.table.Chains[item.chain]
		if _, builtin := item.table.Policies[item.chain]; builtin {
			return InterfaceFirewallPlan{}, fmt.Errorf("owned chain is builtin: %s", item.chain)
		}
		hook := false
		for _, rule := range parent {
			if len(rule) < 3 || rule[0] != "-A" || rule[1] != item.parent {
				return InterfaceFirewallPlan{}, fmt.Errorf("invalid parent rule: %v", rule)
			}
			for i := 2; i+1 < len(rule); i++ {
				if (rule[i] == "-j" || rule[i] == "-g" || rule[i] == "--jump" || rule[i] == "--goto") && rule[i+1] == item.chain {
					if len(rule) != 4 || rule[2] != "-j" {
						return InterfaceFirewallPlan{}, fmt.Errorf("unsupported hook: %v", rule)
					}
					hook = true
				}
			}
		}
		if !exists && hook {
			return InterfaceFirewallPlan{}, fmt.Errorf("hook references missing chain %s", item.chain)
		}
		var owned, canonical [][]string
		for _, rule := range rules {
			if len(rule) < 3 || rule[0] != "-A" || rule[1] != item.chain {
				return InterfaceFirewallPlan{}, fmt.Errorf("invalid chain rule: %v", rule)
			}
			if !hasComment(rule, "wgoct:"+name) {
				continue
			}
			normalized, err := canonicalInterfaceRule(rule, item.chain, name)
			if err != nil {
				return InterfaceFirewallPlan{}, err
			}
			owned = append(owned, rule)
			canonical = append(canonical, normalized)
		}
		if ensure && !exists {
			plan.Changes = append(plan.Changes, FirewallChange{Args: append(append([]string{}, item.prefix...), "-N", item.chain)})
		}
		if ensure && !hook {
			plan.Changes = append(plan.Changes, FirewallChange{Args: append(append([]string{}, item.prefix...), "-I", item.parent, item.position, "-j", item.chain)})
		}
		if ensure && sameRuleLists(canonical, item.want) {
			continue
		}
		for _, rule := range owned {
			args := append(append([]string{}, item.prefix...), rule...)
			args[len(item.prefix)] = "-D"
			plan.Changes = append(plan.Changes, FirewallChange{Args: args})
		}
		if ensure {
			for _, rule := range item.want {
				plan.Changes = append(plan.Changes, FirewallChange{Args: append(append([]string{}, item.prefix...), rule...)})
			}
		}
	}
	return plan, nil
}

// canonicalInterfaceRule recognizes only generated rule shapes.
func canonicalInterfaceRule(rule []string, chain, name string) ([]string, error) {
	fail := func() ([]string, error) { return nil, fmt.Errorf("unsupported owned rule: %v", rule) }
	if len(rule)%2 != 0 {
		return fail()
	}
	opts := map[string]string{}
	modules := map[string]bool{}
	for i := 2; i < len(rule); i += 2 {
		key, value := rule[i], rule[i+1]
		if key == "-m" {
			if (value != "comment" && value != "conntrack") || modules[value] {
				return fail()
			}
			modules[value] = true
			continue
		}
		switch key {
		case "-s", "-i", "-o", "--comment", "--ctstate", "-j", "--to-source":
		default:
			return fail()
		}
		if _, exists := opts[key]; exists {
			return fail()
		}
		opts[key] = value
	}
	if !modules["comment"] || opts["--comment"] != "wgoct:"+name {
		return fail()
	}
	if subnet, ok := opts["-s"]; ok {
		p, err := netip.ParsePrefix(subnet)
		if err != nil || !p.Addr().Is4() {
			return fail()
		}
		opts["-s"] = p.Masked().String()
	}
	if out, ok := opts["-o"]; ok && validateIface(out) != nil {
		return fail()
	}
	if in, ok := opts["-i"]; ok && validateIface(in) != nil {
		return fail()
	}
	if opts["--ctstate"] == "ESTABLISHED,RELATED" {
		opts["--ctstate"] = "RELATED,ESTABLISHED"
	}
	base := []string{"-A", chain}
	if chain == "WGOCT_FWD" && opts["-j"] == "ACCEPT" {
		switch {
		case len(opts) == 3 && opts["-i"] == name && !modules["conntrack"]:
			base = append(base, "-i", name)
		case len(opts) == 4 && opts["-o"] == name && opts["--ctstate"] == "RELATED,ESTABLISHED" && modules["conntrack"]:
			base = append(base, "-o", name, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED")
		case len(opts) == 4 && opts["-s"] != "" && opts["-o"] != "" && !modules["conntrack"]:
			base = append(base, "-s", opts["-s"], "-o", opts["-o"])
		default:
			return fail()
		}
		return append(base, "-m", "comment", "--comment", opts["--comment"], "-j", "ACCEPT"), nil
	}
	if chain != "WGOCT_NAT" || modules["conntrack"] || opts["-s"] == "" || opts["-o"] == "" {
		return fail()
	}
	base = append(base, "-s", opts["-s"], "-o", opts["-o"], "-m", "comment", "--comment", opts["--comment"], "-j", opts["-j"])
	if opts["-j"] == "MASQUERADE" && len(opts) == 4 {
		return base, nil
	}
	if opts["-j"] == "SNAT" && len(opts) == 5 {
		ip, err := netip.ParseAddr(opts["--to-source"])
		if err == nil && ip.Is4() {
			return append(base, "--to-source", ip.String()), nil
		}
	}
	return fail()
}

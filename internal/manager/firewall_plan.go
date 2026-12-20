package manager

import (
	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
	"net/netip"
	"sort"
	"strings"
)

type firewallStage struct {
	name    string
	target  string
	changes []netsetup.FirewallChange
}
type firewallObservation struct {
	initial                  netsetup.FirewallSnapshot
	simulated                netsetup.FirewallSnapshot
	stages                   []firewallStage
	reasons                  []string
	egress                   []firewallEgressEvidence
	cleanupOwned             []string
	cleanupInventoryObserved bool
	beforeFinish             netsetup.FirewallSnapshot
	beforeFinishObserved     bool
}

type firewallEgressEvidence struct {
	interfaceName string
	route         netsetup.DefaultEgressEvidence
}

func (firewallObservation) String() string   { return "[redacted]" }
func (firewallObservation) GoString() string { return "[redacted]" }

// Composition is conditional on earlier non-firewall operations succeeding.
func (m *Manager) planFirewall(v state.State, processes []daemon.ProcessSnapshot) firewallObservation {
	result := firewallObservation{reasons: []string{"external_state_not_atomic", "iptables_equivalence_unvalidated", "earlier_apply_operations_conditional", "hop_effects_not_composed"}}
	f, ok := m.Firewall.(netsetup.IPTables)
	if !ok || f.Exec != nil || f.Exec6 != nil || (f.Path != "" && f.Path != "iptables") || (f.IPv6Path != "" && f.IPv6Path != "ip6tables") {
		result.reasons = append(result.reasons, "unsupported_firewall_backend")
		return result
	}
	snapshot, err := f.FirewallSnapshot()
	if err != nil {
		result.reasons = append(result.reasons, "firewall_snapshot_unavailable")
		return result
	}
	result.initial = snapshot
	result.simulated = snapshot
	apply := func(name, target string, changes []netsetup.FirewallChange, err error) bool {
		if err != nil {
			result.reasons = append(result.reasons, name+"_unsupported")
			return false
		}
		next, err := netsetup.SimulateFirewallChanges(result.simulated, changes, false)
		if err != nil {
			result.reasons = append(result.reasons, name+"_simulation_failed")
			return false
		}
		result.stages = append(result.stages, firewallStage{name: name, target: target, changes: changes})
		result.simulated = next
		return true
	}
	interfaces := append([]state.Interface(nil), v.Interfaces...)
	sort.Slice(interfaces, func(i, j int) bool { return interfaces[i].Name < interfaces[j].Name })
	var specs []netsetup.FirewallSpec
	wanted := map[string]bool{}
	for _, in := range interfaces {
		wanted[in.Name] = true
		if in.Mode != "client" {
			p, err := netip.ParsePrefix(in.Address)
			if err != nil {
				result.reasons = append(result.reasons, "invalid_server_address")
				return result
			}
			specs = append(specs, netsetup.FirewallSpec{Name: in.Name, ClientSubnet: p.Masked().String()})
		}
	}
	for _, name := range firewallOwned(snapshot) {
		for _, in := range interfaces {
			if in.Name == name && in.Mode == "client" {
				result.reasons = append(result.reasons, "owned_server_to_client_refused")
				return result
			}
		}
	}
	changes, err := netsetup.PlanIsolationPrepare(result.simulated, specs)
	if !apply("outer_prepare", "", changes, err) {
		return result
	}
	for _, in := range interfaces {
		if in.Mode == "client" {
			p, err := netsetup.PlanFirewallRemove(result.simulated, in.Name)
			if !apply("client_remove", in.Name, p.Changes, err) {
				return result
			}
			continue
		}
		prefix, _ := netip.ParsePrefix(in.Address)
		spec := netsetup.FirewallSpec{Name: in.Name, ClientSubnet: prefix.Masked().String(), EgressIface: in.EgressInterface, SNATIP: in.SNATIP}
		if spec.EgressIface == "" {
			if !f.HasTrustedDefaultEgress() {
				result.reasons = append(result.reasons, "default_egress_backend_untrusted")
				return result
			}
			evidence, err := netsetup.SnapshotDefaultEgress()
			if err != nil {
				result.reasons = append(result.reasons, "default_egress_route_unsupported_or_unavailable")
				return result
			}
			result.egress = append(result.egress, firewallEgressEvidence{interfaceName: in.Name, route: evidence})
			spec.EgressIface = evidence.Interface
		}
		changes, err := netsetup.PlanIsolationPrepare(result.simulated, []netsetup.FirewallSpec{spec})
		if !apply("server_prepare", in.Name, changes, err) {
			return result
		}
		p, err := netsetup.PlanFirewallEnsure(result.simulated, spec)
		if !apply("server_ensure", in.Name, p.Changes, err) {
			return result
		}
	}
	names := make([]string, 0, len(processes))
	for _, p := range processes {
		names = append(names, p.Name)
	}
	result.cleanupOwned = firewallOwned(result.simulated)
	result.cleanupInventoryObserved = true
	names = append(names, result.cleanupOwned...)
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] || wanted[name] {
			continue
		}
		seen[name] = true
		p, err := netsetup.PlanFirewallRemove(result.simulated, name)
		if !apply("removed_interface", name, p.Changes, err) {
			return result
		}
	}
	result.beforeFinish = result.simulated
	result.beforeFinishObserved = true
	changes, err = netsetup.PlanIsolationFinish(result.simulated, specs)
	apply("finish", "", changes, err)
	return result
}

func firewallStageNames(stages []firewallStage) []string {
	names := make([]string, 0, len(stages))
	for _, stage := range stages {
		names = append(names, stage.name)
	}
	return names
}

// Match the backend's tagged source-subnet ownership discovery.
func firewallOwned(s netsetup.FirewallSnapshot) []string {
	var names []string
	for _, rules := range [][][]string{s.IPv4NAT.Chains["WGOCT_NAT"], s.IPv4Filter.Chains["WGOCT_ISO_IN"]} {
		for _, rule := range rules {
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
				names = append(names, name)
			}
		}
	}
	return names
}

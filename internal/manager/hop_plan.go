package manager

import (
	"context"
	"reflect"

	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/state"
)

type hopObservation struct {
	snapshot          hop.Snapshot
	executionSnapshot hop.Snapshot
	flows             []hop.FlowIdentity
	plan              hop.Plan
	reasons           []string
	complete          bool
	planned           bool
}

func (hopObservation) String() string   { return "[redacted]" }
func (hopObservation) GoString() string { return "[redacted]" }

func (m *Manager) planHop(v state.State, previouslyApplied bool, firewall firewallObservation) hopObservation {
	var result hopObservation
	if m.Hop == nil || (v.Hop == nil && !previouslyApplied) {
		result.complete = true
		return result
	}
	forwarder, ok := m.Hop.(*hop.Forwarder)
	if !ok || forwarder == nil {
		result.reasons = []string{"unsupported_hop_backend"}
		return result
	}
	result.reasons = []string{"external_state_not_atomic", "earlier_apply_operations_conditional", "hop_iptables_equivalence_unvalidated", "hop_port_order_unspecified", "earlier_link_effects_not_simulated"}
	if !firewall.beforeFinishObserved {
		result.reasons = append(result.reasons, "prior_firewall_stages_incomplete")
		return result
	}
	snapshot, err := forwarder.Snapshot(context.Background(), v.Hop)
	if err != nil {
		result.reasons = append(result.reasons, "hop_snapshot_unsupported_or_unavailable")
		return result
	}
	result.snapshot = snapshot
	if !reflect.DeepEqual(snapshot.IPv4Filter, firewall.initial.IPv4Filter) || !reflect.DeepEqual(snapshot.IPv4NAT, firewall.initial.IPv4NAT) || snapshot.IPv4Forward != firewall.initial.IPv4Forward {
		result.reasons = append(result.reasons, "hop_firewall_observation_changed")
		return result
	}
	snapshot.IPv4Filter = firewall.beforeFinish.IPv4Filter
	snapshot.IPv4NAT = firewall.beforeFinish.IPv4NAT
	snapshot.IPv4Forward = firewall.beforeFinish.IPv4Forward
	result.executionSnapshot = snapshot
	result.plan, err = hop.PlanSnapshot(snapshot, v.Hop)
	if err != nil {
		result.reasons = append(result.reasons, "hop_effects_unsupported")
		return result
	}
	result.flows, err = hop.FreezeConntrack(result.plan.Conntrack)
	if err != nil {
		result.reasons = append(result.reasons, "conntrack_membership_unavailable")
		return result
	}
	result.planned = true
	if snapshot.ConntrackEnabled {
		result.reasons = append(result.reasons, "conntrack_membership_dynamic_unobserved")
		if v.Hop == nil && snapshot.LastHopIP == "" {
			result.reasons = append(result.reasons, "conntrack_removal_address_unknown_warning")
		}
	}
	return result
}

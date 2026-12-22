package manager

import (
	"fmt"
	"log/slog"
	"net/netip"
	"sort"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
)

type routingStage struct {
	name        string
	removal     bool
	spec        netsetup.RouteSpec
	observation netsetup.RoutingObservation
	observed    bool
	frozen      *netsetup.FrozenRouting
	reason      string
}

func (routingStage) String() string   { return "[redacted]" }
func (routingStage) GoString() string { return "[redacted]" }

type routingObservation struct {
	stages  []routingStage
	reasons []string
}

func (routingObservation) String() string   { return "[redacted]" }
func (routingObservation) GoString() string { return "[redacted]" }

func (m *Manager) planRouting(v state.State, processes []daemon.ProcessSnapshot, firewall firewallObservation) routingObservation {
	result := routingObservation{reasons: []string{"exclusive_routing_table_and_priority_ownership_unverified", "external_state_not_atomic", "earlier_apply_operations_conditional", "route_planner_backend_equivalence_unvalidated"}}
	if m.Router == nil {
		return result
	}
	router, ok := m.Router.(netsetup.Router)
	if !ok {
		result.reasons = append(result.reasons, "unsupported_routing_backend")
		return result
	}
	if _, ok := router.Ops.(netsetup.NetlinkRoutes); !ok {
		result.reasons = append(result.reasons, "unsupported_routing_backend")
		return result
	}
	interfaces := append([]state.Interface(nil), v.Interfaces...)
	sort.Slice(interfaces, func(i, j int) bool { return interfaces[i].Name < interfaces[j].Name })
	wanted := map[string]bool{}
	tables := map[int]string{}
	observe := func(spec netsetup.RouteSpec, ensure, removal bool) {
		stage := routingStage{name: spec.Name, spec: spec, removal: removal}
		table := netsetup.RouteTable(spec.Name)
		if other, found := tables[table]; found && other != spec.Name {
			stage.reason = "known_routing_table_hash_collision"
		} else {
			tables[table] = spec.Name
			if ensure && spec.SNATIP != "" && spec.EgressIface == "" {
				stage.reason = "router_default_egress_callback_provenance_unverified"
			} else {
				snapshot, err := netsetup.ObserveRouting(spec, ensure)
				if err != nil {
					stage.reason = "routing_snapshot_unsupported_or_unavailable"
				} else {
					stage.observation, stage.observed = snapshot, true
					frozen, planErr := m.routingReservations.Compile(snapshot, spec, ensure)
					if planErr == nil {
						stage.frozen = &frozen
					}
					if planErr != nil {
						stage.reason = "exclusive_routing_table_and_priority_ownership_unverified"
					}
				}
			}
		}
		if stage.reason != "" {
			result.reasons = append(result.reasons, stage.reason)
		}
		result.stages = append(result.stages, stage)
	}
	for _, in := range interfaces {
		wanted[in.Name] = true
		spec := netsetup.RouteSpec{Name: in.Name}
		ensure := in.Mode != "client"
		if ensure {
			prefix, err := netip.ParsePrefix(in.Address)
			if err != nil {
				result.stages = append(result.stages, routingStage{name: in.Name, reason: "invalid_server_address"})
				result.reasons = append(result.reasons, "invalid_server_address")
				continue
			}
			spec.ClientSubnet, spec.EgressIface, spec.SNATIP, spec.Gateway = prefix.Masked().String(), in.EgressInterface, in.SNATIP, in.EgressGateway
		}
		observe(spec, ensure, false)
	}
	if !firewall.cleanupInventoryObserved {
		result.reasons = append(result.reasons, "removal_firewall_inventory_unavailable")
	}
	names := make([]string, 0, len(processes)+len(firewall.cleanupOwned))
	for _, p := range processes {
		names = append(names, p.Name)
	}
	names = append(names, firewall.cleanupOwned...)
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] || wanted[name] {
			continue
		}
		seen[name] = true
		observe(netsetup.RouteSpec{Name: name}, false, true)
	}
	return result
}

func (m *Manager) checkedBootRouter() bool {
	router, ok := m.Router.(netsetup.Router)
	if !ok {
		return false
	}
	_, ok = router.Ops.(netsetup.NetlinkRoutes)
	return ok
}

func (m *Manager) removeRouting(name string) error {
	if m.bootRouting && m.checkedBootRouter() {
		return m.executeBootRouting(netsetup.RouteSpec{Name: name}, false)
	}
	return m.Router.Remove(name)
}

func (m *Manager) applyBootRouting(in state.Interface) error {
	spec := netsetup.RouteSpec{Name: in.Name}
	ensure := in.Mode != "client"
	if ensure {
		prefix, err := netip.ParsePrefix(in.Address)
		if err != nil {
			return err
		}
		spec.ClientSubnet, spec.EgressIface, spec.SNATIP, spec.Gateway = prefix.Masked().String(), in.EgressInterface, in.SNATIP, in.EgressGateway
	}
	return m.executeBootRouting(spec, ensure)
}

func (m *Manager) executeBootRouting(spec netsetup.RouteSpec, ensure bool) error {
	if ensure && spec.SNATIP != "" && spec.EgressIface == "" {
		return fmt.Errorf("boot routing requires explicit egress interface")
	}
	observation, err := netsetup.ObserveRouting(spec, ensure)
	if err != nil {
		return err
	}
	plan, err := m.routingReservations.Compile(observation, spec, ensure)
	if err != nil {
		return err
	}
	if err := m.routingReservations.Execute(plan); err != nil {
		return err
	}
	if warning := plan.Warning(); warning != "" {
		slog.Warn("source routing warning", "warning", warning)
		if m.routeWarnings == nil {
			m.routeWarnings = map[string]string{}
		}
		m.routeWarnings[spec.Name] = warning
	}
	return nil
}

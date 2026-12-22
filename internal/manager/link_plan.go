package manager

import (
	"sort"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
)

// These observations are conditional on preceding daemon, routing and firewall operations.
type linkStage struct {
	name        string
	removal     bool
	launchIndex bool
	exists      bool
	observed    netsetup.LinkSnapshot
	effects     []netsetup.LinkEffect
	reason      string
}

type linkObservation struct {
	stages  []linkStage
	reasons []string
}

func (linkObservation) String() string   { return "[redacted]" }
func (linkObservation) GoString() string { return "[redacted]" }

func (m *Manager) planLinks(v state.State, processes []daemon.ProcessSnapshot, devices []DevicePreview, firewall firewallObservation) linkObservation {
	result := linkObservation{reasons: []string{"external_state_not_atomic", "earlier_apply_operations_conditional", "daemon_link_creation_unobserved", "ownership_not_exclusive"}}
	links, ok := m.Links.(netsetup.Netlink)
	if !ok {
		result.reasons = append(result.reasons, "unsupported_link_backend")
		return result
	}
	interfaces := append([]state.Interface(nil), v.Interfaces...)
	sort.Slice(interfaces, func(i, j int) bool { return interfaces[i].Name < interfaces[j].Name })
	snapshots := make(map[string]*netsetup.LinkSnapshot, len(devices))
	for _, device := range devices {
		snapshots[device.Interface] = device.Link
	}
	wanted := make(map[string]bool, len(interfaces))
	for _, in := range interfaces {
		wanted[in.Name] = true
		stage := linkStage{name: in.Name}
		snapshot := snapshots[in.Name]
		if snapshot == nil {
			stage.launchIndex = true
			var err error
			stage.effects, err = netsetup.PlanOwnedTUNEnsure(in.Address, in.MTU)
			if err != nil {
				stage.reason = "desired_link_configuration_unsupported"
			}
		} else {
			stage.exists = true
			stage.observed = *snapshot
			var err error
			stage.effects, err = netsetup.PlanLinkEnsure(*snapshot, in.Address, in.MTU)
			if err != nil {
				stage.reason = "desired_link_configuration_unsupported"
			}
		}
		if stage.reason != "" {
			result.reasons = append(result.reasons, stage.reason)
		}
		result.stages = append(result.stages, stage)
	}
	// Ownership at cleanup is read after per-interface firewall operations. A partial
	// simulation cannot establish that inventory, so do not guess its contents.
	if !firewall.cleanupInventoryObserved {
		result.reasons = append(result.reasons, "removal_firewall_inventory_unavailable")
	}
	names := make([]string, 0, len(processes))
	for _, process := range processes {
		names = append(names, process.Name)
	}
	names = append(names, firewall.cleanupOwned...)
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] || wanted[name] {
			continue
		}
		seen[name] = true
		stage := linkStage{name: name, removal: true}
		snapshot, exists, err := links.Observe(name)
		if err != nil {
			stage.reason = "removal_link_observation_unavailable"
			result.reasons = append(result.reasons, stage.reason)
		} else {
			stage.exists = exists
			stage.observed = snapshot
			if exists {
				stage.effects = []netsetup.LinkEffect{{Kind: "delete_link"}}
			}
		}
		result.stages = append(result.stages, stage)
	}
	return result
}

// planReplacementLinks retains the old observation as a precondition.
func planReplacementLinks(e *planEnvelope) {
	for _, in := range e.desired.Interfaces {
		restart, ok := bindRestartOps(*e, in.Name)
		if !ok || len(restart) != 2 {
			continue
		}
		for i := range e.links.stages {
			stage := &e.links.stages[i]
			if stage.name != in.Name || stage.removal {
				continue
			}
			stage.launchIndex = true
			var err error
			stage.effects, err = netsetup.PlanOwnedTUNEnsure(in.Address, in.MTU)
			if err != nil {
				stage.reason = "desired_link_configuration_unsupported"
				e.links.reasons = append(e.links.reasons, stage.reason)
			}
		}
	}
}

func linkStageNames(stages []linkStage) []string {
	var names []string
	for _, stage := range stages {
		for _, effect := range stage.effects {
			names = append(names, effect.Kind)
		}
	}
	return names
}

package manager

import (
	"errors"
	"net"
	"reflect"
	"sort"

	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/reconcile"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

type frozenKind string

const (
	frozenFirewall frozenKind = "firewall"
	frozenDaemon   frozenKind = "daemon"
	frozenLink     frozenKind = "link"
	frozenUAPI     frozenKind = "uapi"
	frozenRouting  frozenKind = "routing"
	frozenHop      frozenKind = "hop"
	frozenStore    frozenKind = "store"
)

type frozenOperation struct {
	kind                  frozenKind
	target, stage, reason string
	daemon                *daemonEffect
	launch                *frozenLaunch
	link                  *[]netsetup.LinkEffect
	uapi                  *uapi.Ops
	requiresLaunchReceipt bool
	firewall              *[]netsetup.FirewallChange
	routing               *netsetup.FrozenRouting
	hop                   *hop.Plan
	store                 *storeEffect
}

func (frozenOperation) String() string   { return "[redacted]" }
func (frozenOperation) GoString() string { return "[redacted]" }

func cloneOps(src uapi.Ops) uapi.Ops {
	out := uapi.Ops{}
	if src.Fields != nil {
		out.Fields = make(map[string]string, len(src.Fields))
		for k, v := range src.Fields {
			out.Fields[k] = v
		}
	}
	if src.Peers != nil {
		out.Peers = append([]uapi.PeerOp{}, src.Peers...)
	}
	for i := range out.Peers {
		p := &out.Peers[i]
		p.AllowedIPs = append([]string(nil), p.AllowedIPs...)
		if p.PresharedKey != nil {
			v := *p.PresharedKey
			p.PresharedKey = &v
		}
		if p.Endpoint != nil {
			v := *p.Endpoint
			p.Endpoint = &v
		}
		if p.PersistentKeepalive != nil {
			v := *p.PersistentKeepalive
			p.PersistentKeepalive = &v
		}
	}
	return out
}

func cloneLinkEffects(src []netsetup.LinkEffect) []netsetup.LinkEffect {
	out := append([]netsetup.LinkEffect(nil), src...)
	cloneNet := func(n *net.IPNet) *net.IPNet {
		if n == nil {
			return nil
		}
		return &net.IPNet{IP: append(net.IP(nil), n.IP...), Mask: append(net.IPMask(nil), n.Mask...)}
	}
	for i := range out {
		a := &out[i].Address
		a.IPNet, a.Peer = cloneNet(a.IPNet), cloneNet(a.Peer)
		a.Broadcast = append(net.IP(nil), a.Broadcast...)
	}
	return out
}

func firewallOp(e planEnvelope, stage, target string) frozenOperation {
	op := frozenOperation{kind: frozenFirewall, stage: stage, target: target, reason: "firewall_stage_unavailable"}
	for _, s := range e.firewall.stages {
		if s.name == stage && s.target == target {
			changes := append([]netsetup.FirewallChange(nil), s.changes...)
			for i := range changes {
				changes[i].Args = append([]string(nil), changes[i].Args...)
			}
			op.firewall, op.reason = &changes, ""
			break
		}
	}
	return op
}

func linkOp(e planEnvelope, target string, removal bool) frozenOperation {
	op := frozenOperation{kind: frozenLink, target: target, stage: "ensure", reason: "link_stage_unavailable"}
	if removal {
		op.stage = "remove"
	}
	for _, s := range e.links.stages {
		if s.name == target && s.removal == removal {
			effects := cloneLinkEffects(s.effects)
			op.link, op.reason = &effects, s.reason
			break
		}
	}
	return op
}

func daemonOp(e planEnvelope, target, stage string) frozenOperation {
	op := frozenOperation{kind: frozenDaemon, target: target, stage: stage, reason: "daemon_effect_not_executable"}
	for _, effect := range e.daemonEffects {
		if effect.name == target && ((stage == "ensure" && effect.ensure) || (stage == "remove" && effect.stopCandidate)) {
			copy := effect
			op.daemon = &copy
			if stage == "ensure" && copy.startNeeded && !copy.managedEntry {
				supportedLaunch := false
				bindIP := ""
				for _, in := range e.desired.Interfaces {
					if in.Name == target {
						bindIP = in.BindIP
					}
					if in.Name == target && (in.Mode == "client" || (in.Mode == "" && in.EgressInterface != "" && in.EgressInterface != target)) {
						supportedLaunch = true
					}
				}
				for _, observation := range e.observations {
					if observation.name == target && observation.absent {
						op.launch = &frozenLaunch{target: target, bindIP: bindIP}
						if supportedLaunch {
							op.reason = ""
						}
					}
				}
			}
			if copy.managedEntry && copy.observed.Running && !copy.startNeeded {
				op.reason = ""
			}
			break
		}
	}
	return op
}

func appliedBindIP(e planEnvelope, target string) string {
	for _, in := range e.lifecycle.persisted.desired.Interfaces {
		if in.Name == target {
			return in.BindIP
		}
	}
	return ""
}

// bindRestartOps retains the observed process and replacement bind.
func bindRestartOps(e planEnvelope, target string) ([]frozenOperation, bool) {
	for _, in := range e.desired.Interfaces {
		if in.Name != target {
			continue
		}
		for _, observation := range e.observations {
			bind, known := observation.live.Fields["bind_ip"]
			if observation.name != target || observation.absent {
				continue
			}
			if !known {
				if in.BindIP != "" || appliedBindIP(e, target) != "" {
					return []frozenOperation{{kind: frozenDaemon, target: target, stage: "ensure", reason: "bind_observation_unavailable"}}, true
				}
				continue
			}
			if normalizeBind(bind) == normalizeBind(in.BindIP) {
				continue
			}
			stop := frozenOperation{kind: frozenDaemon, target: target, stage: "remove", reason: "daemon_effect_not_executable"}
			launch := frozenOperation{kind: frozenDaemon, target: target, stage: "ensure", reason: "daemon_effect_not_executable"}
			for _, effect := range e.daemonEffects {
				if effect.name != target || !effect.ensure || !effect.managedEntry || !effect.observed.Running {
					continue
				}
				stopEffect := effect
				stopEffect.stopCandidate = true
				stop.daemon, stop.reason = &stopEffect, ""
				launchEffect := daemonEffect{name: target, ensure: true, startNeeded: true}
				launch.daemon = &launchEffect
				launch.launch = &frozenLaunch{target: target, bindIP: in.BindIP}
				if in.Mode == "client" || (in.Mode == "" && in.EgressInterface != "" && in.EgressInterface != target) {
					launch.reason = ""
				}
				break
			}
			return []frozenOperation{stop, launch}, true
		}
	}
	return nil, false
}

func routingOp(e planEnvelope, target string, removal bool) frozenOperation {
	op := frozenOperation{kind: frozenRouting, target: target, stage: "ensure", reason: "routing_effect_not_executable"}
	if removal {
		op.stage = "remove"
	}
	for _, s := range e.routing.stages {
		if s.name == target && s.removal == removal {
			op.routing = s.frozen
			if s.frozen != nil {
				op.reason = ""
			}
			if s.reason != "" {
				op.reason = s.reason
			}
			break
		}
	}
	return op
}

func uapiOp(e planEnvelope, target string, replacement bool) frozenOperation {
	op := frozenOperation{kind: frozenUAPI, target: target, stage: "apply", reason: "device_plan_unavailable"}
	for _, o := range e.observations {
		if o.name == target {
			ops := cloneOps(o.plan.Ops)
			if replacement {
				for _, in := range e.desired.Interfaces {
					if in.Name == target {
						ops = cloneOps(reconcile.Plan(in, uapi.Live{}).Ops)
						op.requiresLaunchReceipt = true
						break
					}
				}
			}
			op.uapi, op.reason = &ops, ""
			break
		}
	}
	return op
}

func buildFrozenSequence(e planEnvelope) []frozenOperation {
	sequence := []frozenOperation{firewallOp(e, "outer_prepare", "")}
	names := make([]string, 0, len(e.desired.Interfaces))
	modes := make(map[string]string, len(e.desired.Interfaces))
	for _, in := range e.desired.Interfaces {
		names = append(names, in.Name)
		modes[in.Name] = in.Mode
	}
	sort.Strings(names)
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[name] = true
		restart, replacing := bindRestartOps(e, name)
		if replacing {
			sequence = append(sequence, restart...)
		} else {
			sequence = append(sequence, daemonOp(e, name, "ensure"))
		}
		sequence = append(sequence, linkOp(e, name, false), uapiOp(e, name, replacing))
		if modes[name] == "client" {
			sequence = append(sequence, firewallOp(e, "client_remove", name))
		} else {
			sequence = append(sequence, firewallOp(e, "server_prepare", name), firewallOp(e, "server_ensure", name))
		}
		sequence = append(sequence, routingOp(e, name, false))
	}
	seen := map[string]bool{}
	var removed []string
	for _, process := range e.lifecycle.processes {
		removed = append(removed, process.Name)
	}
	removed = append(removed, e.firewall.cleanupOwned...)
	for _, name := range removed {
		if wanted[name] || seen[name] {
			continue
		}
		seen[name] = true
		sequence = append(sequence, routingOp(e, name, true), linkOp(e, name, true), firewallOp(e, "removed_interface", name), daemonOp(e, name, "remove"))
	}
	if !e.firewall.cleanupInventoryObserved {
		sequence = append(sequence, frozenOperation{kind: frozenDaemon, stage: "cleanup_inventory", reason: "removal_inventory_unavailable"})
	}
	hopOp := frozenOperation{kind: frozenHop, stage: "apply"}
	if e.hop.planned {
		plan := e.hop.plan
		plan.IPTables = append([][]string(nil), plan.IPTables...)
		for i := range plan.IPTables {
			plan.IPTables[i] = append([]string(nil), plan.IPTables[i]...)
		}
		plan.Conntrack = append([]hop.ConntrackIntent(nil), plan.Conntrack...)
		hopOp.hop, hopOp.reason = &plan, ""
	} else if !e.hop.complete {
		hopOp.reason = "hop_stage_unavailable"
	}
	sequence = append(sequence, hopOp, firewallOp(e, "finish", ""))
	store := e.storeEffect
	store.content = append([]byte(nil), store.content...)
	return append(sequence, frozenOperation{kind: frozenStore, stage: "save", store: &store})
}

func validateFrozenSequence(e planEnvelope) error {
	expected := buildFrozenSequence(e)
	if !reflect.DeepEqual(e.sequence, expected) {
		return errors.New("invalid frozen sequence or target order")
	}
	for _, op := range e.sequence {
		if op.reason != "" {
			return errors.New("blocked frozen operation")
		}
		switch op.kind {
		case frozenUAPI, frozenStore, frozenLink, frozenFirewall, frozenDaemon, frozenRouting, frozenHop:
		default:
			return errors.New("unsupported frozen operation")
		}
	}
	return nil
}

//go:build linux

package netsetup

import (
	"errors"
	"fmt"
	"net"
	"reflect"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// RoutingReservations tracks process-local receipts for routing operations.
type RoutingReservations struct {
	mu     sync.Mutex
	owners map[int]routingReservation
}

type routingReservation struct {
	name      string
	rules     []netlink.Rule
	routes    []netlink.Route
	uncertain bool
	reviewed  bool
}

// FrozenRouting owns private observed objects and exact scalar operations.
type FrozenRouting struct {
	before routingSnapshot
	plan   routingPlan
}

func (FrozenRouting) String() string   { return "[redacted]" }
func (FrozenRouting) GoString() string { return "[redacted]" }

// CompileOrdinary accepts supported legacy and partially applied routing resources.
// The caller accepts the risk of matching foreign resources.
func (r *RoutingReservations) CompileOrdinary(observation RoutingObservation, spec RouteSpec, ensure bool) (FrozenRouting, error) {
	return r.compile(observation, spec, ensure, true)
}

func (r *RoutingReservations) Compile(observation RoutingObservation, spec RouteSpec, ensure bool) (FrozenRouting, error) {
	return r.compile(observation, spec, ensure, false)
}

func (r *RoutingReservations) compile(observation RoutingObservation, spec RouteSpec, ensure, adopt bool) (FrozenRouting, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := observation.snapshot
	if r.owners == nil {
		r.owners = make(map[int]routingReservation)
	}
	owner, exists := r.owners[s.Table]
	if !exists {
		if !adopt && (len(s.Rules) != 0 || len(s.Routes) != 0) {
			return FrozenRouting{}, errors.New("legacy routing resources require migration")
		}
		owner = routingReservation{name: spec.Name, rules: s.Rules, routes: s.Routes, reviewed: len(s.Rules) == 0 && len(s.Routes) == 0}
	}
	if owner.name != spec.Name || (!adopt && (!owner.reviewed || owner.uncertain || !reflect.DeepEqual(owner.rules, s.Rules) || !reflect.DeepEqual(owner.routes, s.Routes))) {
		return FrozenRouting{}, errors.New("routing reservation conflict or external drift")
	}
	sup, look := RoutePriorities(s.Table)
	inventory := &verifiedRoutingInventory{provenance: "empty_scope_process_reservation", exclusive: true, name: spec.Name, table: s.Table, suppressPriority: sup, lookupPriority: look}
	plan, err := planRouting(s, spec, ensure, inventory)
	if err != nil {
		return FrozenRouting{}, err
	}
	if adopt {
		owner = routingReservation{name: spec.Name, rules: s.Rules, routes: s.Routes, reviewed: owner.reviewed && !owner.uncertain && reflect.DeepEqual(owner.rules, s.Rules) && reflect.DeepEqual(owner.routes, s.Routes)}
	}
	r.owners[s.Table] = owner
	return FrozenRouting{before: s, plan: plan}, nil
}

func (r *RoutingReservations) Preflight(p FrozenRouting) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.preflight(p)
}

func (r *RoutingReservations) preflight(p FrozenRouting) error {
	s := p.before
	owner, ok := r.owners[s.Table]
	if !ok || owner.name != s.Name || owner.uncertain || !reflect.DeepEqual(owner.rules, s.Rules) || !reflect.DeepEqual(owner.routes, s.Routes) {
		return errors.New("stale routing receipt")
	}
	live, err := snapshotRouting(s.Spec, s.Ensure)
	if err != nil || !reflect.DeepEqual(live, s) {
		return errors.New("stale routing observation")
	}
	sup, look := RoutePriorities(s.Table)
	expected, err := planRouting(s, s.Spec, s.Ensure, &verifiedRoutingInventory{provenance: "empty_scope_process_reservation", exclusive: true, name: s.Name, table: s.Table, suppressPriority: sup, lookupPriority: look})
	if err != nil || !reflect.DeepEqual(expected, p.plan) {
		return errors.New("invalid frozen routing payload")
	}
	return nil
}

// Execute uses strict netlink operations: EEXIST and missing objects are errors,
// not evidence of success. Any failure invalidates the process-local receipt.
func (r *RoutingReservations) Execute(p FrozenRouting) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.preflight(p); err != nil {
		return err
	}
	owner := r.owners[p.before.Table]
	owner.uncertain = true
	r.owners[p.before.Table] = owner
	for _, change := range p.plan.Changes {
		var err error
		switch change.Kind {
		case "add_rule", "delete_rule":
			var rule *netlink.Rule
			rule, err = nlRule(change.Rule)
			if err == nil {
				if change.Kind == "add_rule" {
					err = netlink.RuleAdd(rule)
				} else {
					err = netlink.RuleDel(rule)
				}
			}
		case "replace_default", "delete_route":
			bits := 32
			ip := net.IPv4zero
			if change.Family == unix.AF_INET6 {
				bits, ip = 128, net.IPv6zero
			}
			route := &netlink.Route{LinkIndex: change.LinkIndex, Dst: &net.IPNet{IP: ip, Mask: net.CIDRMask(0, bits)}, Gw: net.ParseIP(change.Gateway), Table: change.Table, Family: change.Family, Protocol: unix.RTPROT_BOOT, Type: unix.RTN_UNICAST}
			if change.Kind == "replace_default" {
				err = netlink.RouteReplace(route)
			} else {
				err = netlink.RouteDel(route)
			}
		default:
			err = errors.New("unsupported routing operation")
		}
		if err != nil {
			return err
		}
	}
	after, err := snapshotRouting(p.before.Spec, p.before.Ensure)
	if err != nil {
		return err
	}
	// A second pure plan must have no remaining changes before publishing receipt.
	sup, look := RoutePriorities(after.Table)
	verify, err := planRouting(after, after.Spec, after.Ensure, &verifiedRoutingInventory{provenance: "empty_scope_process_reservation", exclusive: true, name: after.Name, table: after.Table, suppressPriority: sup, lookupPriority: look})
	if err != nil {
		return fmt.Errorf("routing postcondition mismatch: %w", err)
	}
	if len(verify.Changes) != 0 {
		return errors.New("routing postcondition mismatch")
	}
	r.owners[after.Table] = routingReservation{name: after.Name, rules: after.Rules, routes: after.Routes, reviewed: owner.reviewed}
	return nil
}

// Operations returns independent scalar payloads for the administrator review.
func (p FrozenRouting) Operations() any {
	return append([]routingChange(nil), p.plan.Changes...)
}

// Warning reports a skipped source-routing configuration.
func (p FrozenRouting) Warning() string { return p.plan.Warning }

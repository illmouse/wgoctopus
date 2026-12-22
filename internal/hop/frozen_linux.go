//go:build linux

package hop

import (
	"context"
	"errors"
	"reflect"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
)

// FrozenChanges validates every argv against a freshly rebuilt pure plan.
func FrozenChanges(snapshot Snapshot, desired *state.Hop, plan Plan) ([]netsetup.FirewallChange, error) {
	expected, err := PlanSnapshot(snapshot, desired)
	if err != nil || !reflect.DeepEqual(expected, plan) {
		return nil, errors.New("invalid frozen hop plan")
	}

	changes := make([]netsetup.FirewallChange, 0, len(plan.IPTables))
	for _, argv := range plan.IPTables {
		if len(argv) < 2 || argv[0] != "-w" {
			return nil, errors.New("invalid hop argv")
		}
		changes = append(changes, netsetup.FirewallChange{Args: append([]string(nil), argv[1:]...)})
	}
	return changes, nil
}

// ExecuteFrozen does not call Apply or replan operations after approval.
// Conntrack deletion is restricted to the reviewed flow identities.
func (f *Forwarder) ExecuteFrozen(ctx context.Context, expected Snapshot, desired *state.Hop, plan Plan, flows []FlowIdentity) error {
	live, err := f.Snapshot(ctx, desired)
	if err != nil || !reflect.DeepEqual(live, expected) {
		return errors.New("stale hop snapshot")
	}
	changes, err := FrozenChanges(expected, desired, plan)
	if err != nil {
		return err
	}
	currentFlows, err := FreezeConntrack(plan.Conntrack)
	if err != nil || !reflect.DeepEqual(currentFlows, flows) {
		return errors.New("stale conntrack membership")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lastHopIP != expected.LastHopIP || !f.standardPlanning {
		return errors.New("stale hop process state")
	}
	before, err := (netsetup.IPTables{}).FirewallSnapshot()
	if err != nil || !reflect.DeepEqual(before.IPv4Filter, expected.IPv4Filter) || !reflect.DeepEqual(before.IPv4NAT, expected.IPv4NAT) || before.IPv4Forward != expected.IPv4Forward {
		return errors.New("stale hop firewall")
	}
	simulated, err := netsetup.SimulateFirewallChanges(before, changes, false)
	if err != nil {
		return err
	}
	current := before
	for _, change := range changes {
		if err := ctx.Err(); err != nil {
			return err
		}
		observed, err := (netsetup.IPTables{}).FirewallSnapshot()
		if err != nil || !reflect.DeepEqual(observed, current) {
			return errors.New("hop firewall drift")
		}
		_, code, err := f.deps.Runner.Run(append([]string{"-w"}, change.Args...))
		if err != nil || code != 0 {
			return errors.New("frozen hop command failed")
		}
		current, err = netsetup.SimulateFirewallChanges(current, []netsetup.FirewallChange{change}, false)
		if err != nil {
			return err
		}
	}
	observed, err := (netsetup.IPTables{}).FirewallSnapshot()
	if err != nil || !reflect.DeepEqual(observed, simulated) {
		return errors.New("hop postcondition mismatch")
	}
	if err := deleteFrozenFlows(flows); err != nil {
		return err
	}
	f.lastHopIP = ""
	f.lastRoutes = make(map[int]bool)
	if desired != nil {
		f.lastHopIP = desired.HopIP
		for _, route := range desired.Routes {
			f.lastRoutes[route.ListenPort] = true
		}
	}
	f.routes.Store(int64(len(f.lastRoutes)))
	return nil
}

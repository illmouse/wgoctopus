package manager

import (
	"context"
	"errors"
	"reflect"

	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/netsetup"
)

func (m *Manager) preflightHop(e planEnvelope) error {
	if !e.hop.planned {
		if !e.hop.complete {
			return errors.New("incomplete hop operation")
		}
		return nil
	}
	forwarder, ok := m.Hop.(*hop.Forwarder)
	if !ok || forwarder == nil {
		return errors.New("unsupported hop executor")
	}
	live, err := forwarder.Snapshot(context.Background(), e.desired.Hop)
	if err != nil || !reflect.DeepEqual(live, e.hop.snapshot) {
		return errors.New("stale hop inputs")
	}
	flows, err := hop.FreezeConntrack(e.hop.plan.Conntrack)
	if err != nil || !reflect.DeepEqual(flows, e.hop.flows) {
		return errors.New("stale hop conntrack membership")
	}
	_, err = hop.FrozenChanges(e.hop.executionSnapshot, e.desired.Hop, e.hop.plan)
	return err
}

func (m *Manager) dispatchHop(e planEnvelope, op frozenOperation, before netsetup.FirewallSnapshot) (netsetup.FirewallSnapshot, error) {
	if !e.hop.planned {
		if e.hop.complete && op.hop == nil {
			return before, nil
		}
		return before, errors.New("unavailable hop operation")
	}
	if op.hop == nil || !reflect.DeepEqual(*op.hop, e.hop.plan) {
		return before, errors.New("invalid hop payload")
	}
	changes, err := hop.FrozenChanges(e.hop.executionSnapshot, e.desired.Hop, *op.hop)
	if err != nil {
		return before, err
	}
	after, err := netsetup.SimulateFirewallChanges(before, changes, false)
	if err != nil {
		return before, err
	}
	if err := m.Hop.(*hop.Forwarder).ExecuteFrozen(context.Background(), e.hop.executionSnapshot, e.desired.Hop, *op.hop, e.hop.flows); err != nil {
		m.recordFrozenFailure("hop")
		return before, err
	}
	return after, nil
}

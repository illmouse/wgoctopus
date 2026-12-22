package manager

import (
	"errors"
	"reflect"

	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/netsetup"
)

// Preflight simulates every firewall stage before execution starts.
func (m *Manager) preflightFirewall(e planEnvelope) error {
	backend, ok := m.Firewall.(netsetup.IPTables)
	if !ok || backend.Exec != nil || backend.Exec6 != nil {
		return errors.New("unsupported frozen firewall backend")
	}
	live, err := backend.FirewallSnapshot()
	if err != nil || !reflect.DeepEqual(live, e.firewall.initial) {
		return errors.New("stale firewall snapshot")
	}
	expected := e.firewall.initial
	for _, op := range e.sequence {
		if op.kind == frozenHop && e.hop.planned {
			changes, hopErr := hop.FrozenChanges(e.hop.executionSnapshot, e.desired.Hop, e.hop.plan)
			if hopErr != nil {
				return hopErr
			}
			expected, err = netsetup.SimulateFirewallChanges(expected, changes, false)
			if err != nil {
				return err
			}
			continue
		}
		if op.kind != frozenFirewall {
			continue
		}
		if op.firewall == nil {
			return errors.New("missing firewall payload")
		}
		expected, err = netsetup.ValidateFrozenFirewall(expected, *op.firewall)
		if err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(expected, e.firewall.simulated) {
		return errors.New("firewall sequence postcondition mismatch")
	}
	return nil
}

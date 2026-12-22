package manager

import (
	"errors"
	"github.com/illmouse/wgoctopus/internal/hop"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"net/netip"
)

// composeHopFinish evaluates isolation Finish against post-hop tables.
func composeHopFinish(e *planEnvelope) error {
	if !e.hop.planned {
		return nil
	}
	changes, err := hop.FrozenChanges(e.hop.executionSnapshot, e.desired.Hop, e.hop.plan)
	if err != nil {
		return err
	}
	after, err := netsetup.SimulateFirewallChanges(e.firewall.beforeFinish, changes, false)
	if err != nil {
		return err
	}
	var specs []netsetup.FirewallSpec
	for _, in := range e.desired.Interfaces {
		if in.Mode == "client" {
			continue
		}
		prefix, err := netip.ParsePrefix(in.Address)
		if err != nil {
			return err
		}
		specs = append(specs, netsetup.FirewallSpec{Name: in.Name, ClientSubnet: prefix.Masked().String()})
	}
	finish, err := netsetup.PlanIsolationFinish(after, specs)
	if err != nil {
		return err
	}
	final, err := netsetup.SimulateFirewallChanges(after, finish, false)
	if err != nil {
		return err
	}
	found := false
	for i := range e.firewall.stages {
		if e.firewall.stages[i].name == "finish" {
			e.firewall.stages[i].changes = finish
			found = true
		}
	}
	if !found {
		return errors.New("missing isolation finish stage")
	}
	e.firewall.simulated = final
	return nil
}

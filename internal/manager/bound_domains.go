package manager

import (
	"errors"
	"reflect"

	"github.com/illmouse/wgoctopus/internal/netsetup"
)

// validateBoundDomains only approves sequences whose concrete backends and all
// preconditions have been checked. It never uses diagnostic completeness flags.
func (m *Manager) validateBoundDomains(e *planEnvelope) error {
	before := m.Applied()
	if e.desired.Revision <= before.Revision || e.appliedRevision < 0 || uint64(e.appliedRevision) != before.Revision || e.appliedChecksum != before.Checksum() {
		return errors.New("stale applied state")
	}
	if !e.lifecycle.persisted.exists || !reflect.DeepEqual(e.lifecycle.persisted.desired, before) {
		return errors.New("persisted state mismatch")
	}
	if !e.firewall.cleanupInventoryObserved || !e.firewall.beforeFinishObserved {
		return errors.New("incomplete firewall inventory")
	}
	if err := validateFrozenSequence(*e); err != nil {
		return err
	}
	if err := m.preflightDomains(*e); err != nil {
		return err
	}
	if err := m.preflightHop(*e); err != nil {
		return err
	}
	if err := m.preflightFirewall(*e); err != nil {
		return err
	}
	for _, op := range e.sequence {
		if op.kind == frozenLink {
			if err := m.preflightLink(*e, op); err != nil {
				return err
			}
		}
	}
	// A hop WAN must not be modified by earlier link operations in this plan.
	if e.desired.Hop != nil {
		for _, stage := range e.links.stages {
			if stage.name == e.desired.Hop.WANInterface && len(stage.effects) != 0 {
				return errors.New("hop WAN changes need simulated address state")
			}
		}
	}
	// A newly launched server requires an independently existing egress.
	for _, op := range e.sequence {
		if op.launch == nil {
			continue
		}
		for _, in := range e.desired.Interfaces {
			if in.Name != op.target || in.Mode == "client" {
				continue
			}
			if in.EgressInterface == "" || in.EgressInterface == in.Name {
				return errors.New("server launch requires independent egress")
			}
			_, exists, err := (netsetup.Netlink{}).Observe(in.EgressInterface)
			if err != nil || !exists {
				return errors.New("server launch egress unavailable")
			}
		}
	}
	// Routing egress dependencies cannot be altered before their frozen stage.
	for _, in := range e.desired.Interfaces {
		for _, stage := range e.links.stages {
			if stage.name == in.EgressInterface && len(stage.effects) != 0 {
				return errors.New("routing egress changes need composed link state")
			}
		}
	}
	e.domains = nil
	for _, name := range []string{"daemon", "link", "uapi", "firewall", "routing", "hop", "store"} {
		e.domains = append(e.domains, planDomain{domain: name, complete: true})
	}
	e.authoritative = true
	return nil
}

package manager

import (
	"context"
	"errors"
	"fmt"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
)

// cleanupUncommittedBoot runs under m.mu after confirming there is no state.
func (m *Manager) cleanupUncommittedBoot(ctx context.Context) error {
	var errs []error
	if m.Daemons != nil {
		for _, name := range m.Daemons.Names() {
			if err := m.Daemons.Stop(name); err != nil {
				errs = append(errs, fmt.Errorf("%s daemon stop: %w", name, err))
			}
		}
		if err := errors.Join(errs...); err != nil {
			return err
		}
	}
	if owner, ok := m.Firewall.(interface{ OwnedInterfaces() ([]string, error) }); ok {
		names, err := owner.OwnedInterfaces()
		if err != nil {
			return fmt.Errorf("firewall inventory: %w", err)
		}
		seen := map[string]bool{}
		for _, name := range names {
			if seen[name] {
				continue
			}
			seen[name] = true
			if m.Links == nil {
				errs = append(errs, fmt.Errorf("%s link ownership unavailable", name))
				continue
			}
			exists, err := m.Links.Exists(name)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s link observation: %w", name, err))
				continue
			}
			if exists {
				errs = append(errs, fmt.Errorf("%s link still present; ownership unproven", name))
				continue
			}
			if m.Router != nil {
				if err := m.removeRouting(name); err != nil {
					errs = append(errs, fmt.Errorf("%s routing removal: %w", name, err))
					continue
				}
			}
			if err := m.Firewall.Remove(name); err != nil {
				errs = append(errs, fmt.Errorf("%s firewall removal: %w", name, err))
			}
		}
	}
	if m.Hop != nil {
		if _, err := m.Hop.Apply(ctx, nil); err != nil {
			errs = append(errs, fmt.Errorf("hop: %w", err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if isolation, ok := m.Firewall.(netsetup.Isolation); ok {
		if err := isolation.Finish(nil); err != nil {
			return fmt.Errorf("isolation cleanup: %w", err)
		}
	}
	m.mutationUncertain = false
	m.failedSaveChecksum = ""
	m.stateMu.Lock()
	m.desired = state.State{}
	m.appliedRevision = 0
	m.checksum = ""
	m.hopWasApplied = false
	m.applyVerified = false
	m.runtimeVerified = false
	m.processEvidence = nil
	m.restartEligible = nil
	m.applyGeneration++
	m.runtimeGeneration++
	m.stateMu.Unlock()
	m.warnings = nil
	m.routeWarnings = nil
	return nil
}

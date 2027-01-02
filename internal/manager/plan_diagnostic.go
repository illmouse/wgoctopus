package manager

import (
	"context"
	"github.com/illmouse/wgoctopus/internal/state"
)

// PlanDiagnostic contains only descriptive, non-executable envelope fields.
type PlanDiagnostic struct {
	DesiredRevision  uint64             `json:"desired_revision"`
	DesiredChecksum  string             `json:"desired_checksum"`
	ObservedRevision int64              `json:"observed_revision"`
	ObservedChecksum string             `json:"observed_checksum"`
	Complete         bool               `json:"complete"`
	Authoritative    bool               `json:"authoritative"`
	Domains          []DomainDiagnostic `json:"domains"`
	Interfaces       []DevicePreview    `json:"interfaces"`
}

type DomainDiagnostic struct {
	Domain   string   `json:"domain"`
	Complete bool     `json:"complete"`
	Reasons  []string `json:"reasons"`
	Effects  []string `json:"effects"`
}

func (m *Manager) PreviewPlan(v state.State) (PlanDiagnostic, error) {
	return m.PreviewPlanContext(context.Background(), v)
}

func (m *Manager) PreviewPlanContext(ctx context.Context, v state.State) (PlanDiagnostic, error) {
	if err := lockContext(ctx, &m.mu); err != nil {
		return PlanDiagnostic{}, err
	}
	defer m.mu.Unlock()
	e, err := m.collectPlanLocked(v)
	if err != nil {
		return PlanDiagnostic{}, err
	}
	result := PlanDiagnostic{DesiredRevision: e.desiredRevision, DesiredChecksum: e.desiredChecksum, ObservedRevision: e.appliedRevision, ObservedChecksum: e.appliedChecksum, Complete: e.authoritative, Authoritative: e.authoritative, Interfaces: e.devices, Domains: make([]DomainDiagnostic, 0, len(e.domains))}
	for _, d := range e.domains {
		effects := append([]string{}, d.plannedEffects...)
		if d.domain == "uapi" && len(e.devices) > 0 {
			effects = append(effects, "device_operations")
		}
		if d.domain == "hop" && e.hop.planned {
			effects = append(effects, "conditional_firewall_changes")
			if len(e.hop.plan.Conntrack) > 0 {
				effects = append(effects, "conditional_conntrack_predicates")
			}
		}
		result.Domains = append(result.Domains, DomainDiagnostic{Domain: d.domain, Complete: d.complete, Reasons: append([]string{}, d.reasons...), Effects: effects})
	}
	if err := ctx.Err(); err != nil {
		return PlanDiagnostic{}, err
	}
	return result, nil
}

package manager

import (
	"errors"
	"testing"
	"time"
)

func TestBoundPlanEarlyFreshnessAndReplay(t *testing.T) {
	for _, change := range []string{"expired", "revision", "checksum", "partial"} {
		t.Run(change, func(t *testing.T) {
			m := &Manager{}
			p := retainedPlan{version: m.planVersion(), expires: time.Now().Add(time.Minute)}
			m.boundPlans = map[string]retainedPlan{"plan": p}
			switch change {
			case "expired":
				p.expires = time.Now().Add(-time.Second)
				m.boundPlans["plan"] = p
			case "revision":
				m.appliedRevision++
			case "checksum":
				m.checksum = "changed"
			case "partial":
				m.frozenPartial = true
			}
			if err := m.ExecuteBoundPlan("plan"); !errors.Is(err, ErrBoundPlanRefused) {
				t.Fatalf("expected refusal, got %v", err)
			}
			if err := m.ExecuteBoundPlan("plan"); !errors.Is(err, ErrBoundPlanRefused) {
				t.Fatalf("expected replay refusal, got %v", err)
			}
		})
	}
}

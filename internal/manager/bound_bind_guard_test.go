package manager

import (
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
)

func TestBoundPlanRejectsUnownedBind(t *testing.T) {
	bound := state.State{Interfaces: []state.Interface{{Name: "wg0", BindIP: "192.0.2.1"}}}
	for _, tc := range []struct{ current, desired state.State }{{desired: bound}, {current: bound}} {
		m := &Manager{desired: tc.current}
		if _, err := m.CompileBoundPlan(tc.desired); err == nil {
			t.Fatalf("expected bind rejection, got %v", err)
		}
	}
}

package manager

import (
	"reflect"
	"testing"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestPlanReplacementLinks(t *testing.T) {
	for _, tc := range []struct {
		name, observedBind, desiredBind string
		replacement                     bool
	}{
		{"change", "192.0.2.1", "192.0.2.2", true},
		{"clear", "192.0.2.1", "", true},
		{"set", "", "192.0.2.2", true},
		{"unchanged", "192.0.2.1", "192.0.2.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			desired := state.State{Interfaces: []state.Interface{{Name: "wg0", Mode: "client", Address: "192.0.2.4/32", MTU: 1400, BindIP: tc.desiredBind}}}
			observed := netsetup.LinkSnapshot{Index: 42, MTU: 1400, Up: true, IPv4Addresses: []string{"192.0.2.4/32"}}
			oldEffects := []netsetup.LinkEffect{{Kind: "old"}}
			e := planEnvelope{desired: desired, daemonEffects: planDaemonEffects(desired, []daemon.ProcessSnapshot{{Name: "wg0", Running: true, PID: 123, StartTicks: 10}}), observations: []deviceObservation{{name: "wg0", live: uapi.Live{Fields: map[string]string{"bind_ip": tc.observedBind}}}}, links: linkObservation{stages: []linkStage{{name: "wg0", exists: true, observed: observed, effects: oldEffects}, {name: "wg0", removal: true, effects: oldEffects}, {name: "other", effects: oldEffects}}}}
			planReplacementLinks(&e)
			stage := e.links.stages[0]
			if stage.launchIndex != tc.replacement || !stage.exists || !reflect.DeepEqual(stage.observed, observed) {
				t.Fatalf("unexpected stage: %+v", stage)
			}
			expected := oldEffects
			if tc.replacement {
				var err error
				expected, err = netsetup.PlanOwnedTUNEnsure(desired.Interfaces[0].Address, desired.Interfaces[0].MTU)
				if err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(stage.effects, expected) {
				t.Fatalf("effects: got %+v want %+v", stage.effects, expected)
			}
			for _, other := range e.links.stages[1:] {
				if other.launchIndex || !reflect.DeepEqual(other.effects, oldEffects) {
					t.Fatalf("unrelated stage changed: %+v", other)
				}
			}
		})
	}
}

package issue37revision

import "testing"

func TestRevisionDecisions(t *testing.T) {
	tests := []struct {
		name              string
		state             State
		desired           uint64
		unsafe            bool
		event             Event
		quarantine, apply bool
	}{
		{"ahead", State{NodeRevision: 10}, 5, false, NodeAhead, true, false},
		{"behind", State{NodeRevision: 5}, 10, false, NodeBehind, false, true},
		{"equal", State{NodeRevision: 10}, 10, false, NoDivergence, false, true},
		{"unknown blocks behind", State{NodeRevision: 5}, 10, true, NodeBehind, false, false},
		{"writer blocks equal", State{NodeRevision: 10}, 10, true, NoDivergence, false, false},
		{"quarantine remains behind", State{NodeRevision: 5, Quarantined: true}, 10, false, NodeBehind, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Evaluate(tt.state, tt.desired, tt.unsafe)
			if d.Event != tt.event || d.State.Quarantined != tt.quarantine || d.MayApply != tt.apply || d.State.NodeRevision != tt.state.NodeRevision {
				t.Fatalf("decision: %+v", d)
			}
		})
	}
}

func TestQuarantineSurvivesRepeatedEvaluation(t *testing.T) {
	state := State{NodeRevision: 10}
	for _, desired := range []uint64{5, 5, 10, 11} {
		d := Evaluate(state, desired, false)
		if !d.State.Quarantined || d.MayApply {
			t.Fatalf("desired %d: %+v", desired, d)
		}
		state = d.State
	}
}

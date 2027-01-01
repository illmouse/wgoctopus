// Package issue37revision models revision decisions independently of an executor.
// It does not persist state or authorize side effects.
package issue37revision

// State must be stored durably by the caller before acting on a Decision.
// A quarantine is sticky: this package intentionally defines no resolution.
type State struct {
	NodeRevision uint64
	Quarantined  bool
}

type Event string

const (
	NoDivergence Event = "none"
	NodeAhead    Event = "node_ahead"
	NodeBehind   Event = "node_behind"
)

type Decision struct {
	State State
	Event Event
	// MayApply excludes revision quarantine and separately reported hazards.
	// It is not an admission, durability, or lifecycle authorization.
	MayApply bool
}

// Evaluate compares the durable node revision with orchestrator desired.
// unsafeWriter includes both unknown effects and any possible active writer.
// Equal revisions do not imply absence of drift.
func Evaluate(state State, desired uint64, unsafeWriter bool) Decision {
	d := Decision{State: state}
	switch {
	case state.NodeRevision > desired:
		d.Event = NodeAhead
		d.State.Quarantined = true
	case state.NodeRevision < desired:
		d.Event = NodeBehind
	default:
		d.Event = NoDivergence
	}
	d.MayApply = !d.State.Quarantined && !unsafeWriter
	return d
}

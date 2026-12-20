//go:build linux

package netsetup

// RoutingObservation retains the read-only netlink evidence privately. Its
// scope is sequential and does not establish ownership of unmarked objects.
type RoutingObservation struct {
	snapshot routingSnapshot
}

func (RoutingObservation) String() string   { return "[redacted]" }
func (RoutingObservation) GoString() string { return "[redacted]" }

// ObserveRouting never calls a backend callback or changes kernel state.
func ObserveRouting(spec RouteSpec, ensure bool) (RoutingObservation, error) {
	snapshot, err := snapshotRouting(spec, ensure)
	if err != nil {
		return RoutingObservation{}, err
	}
	return RoutingObservation{snapshot: snapshot}, nil
}

// PlanObservedRouting refuses without independently verified exclusive
// ownership; no such inventory producer exists for the current backend.
func PlanObservedRouting(observation RoutingObservation, spec RouteSpec, ensure bool) error {
	_, err := planRouting(observation.snapshot, spec, ensure, nil)
	return err
}

package manager

import (
	"errors"
	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
)

func (m *Manager) preflightDomains(e planEnvelope) error {
	for i, op := range e.sequence {
		switch op.kind {
		case frozenDaemon:
			supervisor, ok := m.Daemons.(*daemon.Supervisor)
			if !ok || supervisor == nil || op.daemon == nil {
				return errors.New("unsupported daemon payload")
			}
			if op.launch != nil {
				if !supervisor.CanLaunchFrozen(m.socketDir()) {
					return errors.New("owned launch unavailable")
				}
				var stop *frozenOperation
				if i > 0 {
					stop = &e.sequence[i-1]
				}
				if err := m.preflightReplacementOrLaunch(op, stop, supervisor); err != nil {
					return err
				}
				continue
			}
			if err := supervisor.ValidateFrozen(op.daemon.observed); err != nil {
				return err
			}
		case frozenRouting:
			router, ok := m.Router.(netsetup.Router)
			if !ok || op.routing == nil {
				return errors.New("unsupported routing payload")
			}
			if _, ok := router.Ops.(netsetup.NetlinkRoutes); !ok {
				return errors.New("unsupported routing executor")
			}
			if err := m.routingReservations.Preflight(*op.routing); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Manager) dispatchDaemon(op frozenOperation) error {
	supervisor, ok := m.Daemons.(*daemon.Supervisor)
	if !ok || supervisor == nil || op.daemon == nil {
		return errors.New("unsupported daemon payload")
	}
	if err := supervisor.ExecuteFrozen(op.daemon.observed, op.stage == "remove"); err != nil {
		m.recordFrozenFailure("daemon")
		return err
	}
	return nil
}

func (m *Manager) dispatchRouting(op frozenOperation) error {
	if op.routing == nil {
		return errors.New("missing routing payload")
	}
	if err := m.routingReservations.Execute(*op.routing); err != nil {
		m.recordFrozenFailure("routing")
		return err
	}
	return nil
}

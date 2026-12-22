package manager

import (
	"context"
	"errors"
	"os"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
)

// frozenLaunch retains reviewed launch inputs, never runtime identities.
type frozenLaunch struct {
	target string
	bindIP string
}

type frozenLauncher interface {
	LaunchFrozen(context.Context, string) (daemon.LaunchReceipt, error)
	ValidateLaunchReceipt(daemon.LaunchReceipt) error
}

func (m *Manager) preflightFrozenLaunch(op frozenOperation, supervisor interface {
	Snapshot() ([]daemon.ProcessSnapshot, error)
}) error {
	if op.kind != frozenDaemon || op.stage != "ensure" || op.launch == nil || op.daemon == nil || op.target == "" || op.launch.target != op.target || op.daemon.name != op.target || !op.daemon.startNeeded || op.daemon.managedEntry {
		return errors.New("invalid retained launch")
	}
	reader, ok := m.Links.(interface {
		Observe(string) (netsetup.LinkSnapshot, bool, error)
	})
	if !ok {
		return errors.New("launch absence unavailable")
	}
	processes, err := supervisor.Snapshot()
	if err != nil || !deviceAuthoritativelyAbsent(op.target, m.socketDir(), processes, reader.Observe, os.Stat, os.Lstat) {
		return errors.New("launch absence unavailable")
	}
	return nil
}

// preflightReplacementOrLaunch permits existing resources only for a matching reviewed stop.
func (m *Manager) preflightReplacementOrLaunch(op frozenOperation, stop *frozenOperation, supervisor interface {
	Snapshot() ([]daemon.ProcessSnapshot, error)
}) error {
	if stop == nil || stop.kind != frozenDaemon || stop.stage != "remove" || stop.target != op.target || stop.reason != "" || stop.daemon == nil || stop.launch != nil || stop.daemon.name != op.target || !stop.daemon.stopCandidate || !stop.daemon.managedEntry || !stop.daemon.observed.Running || stop.daemon.observed.Name != op.target {
		return m.preflightFrozenLaunch(op, supervisor)
	}
	if op.kind != frozenDaemon || op.stage != "ensure" || op.reason != "" || op.launch == nil || op.daemon == nil || op.target == "" || op.launch.target != op.target || op.daemon.name != op.target || !op.daemon.startNeeded || op.daemon.managedEntry {
		return errors.New("invalid retained launch")
	}
	processes, err := supervisor.Snapshot()
	if err != nil {
		return errors.New("replacement ownership unavailable")
	}
	matches := 0
	for _, process := range processes {
		if process.Name == op.target {
			if process != stop.daemon.observed {
				return errors.New("replacement ownership changed")
			}
			matches++
		}
	}
	if matches != 1 || stop.daemon.observed.PID <= 0 || stop.daemon.observed.StartTicks == 0 {
		return errors.New("replacement ownership unavailable")
	}
	return nil
}

// consumeFrozenLaunch keeps receipts local to one execution.
func consumeFrozenLaunch(op frozenOperation, launcher frozenLauncher, receipts map[string]daemon.LaunchReceipt) error {
	if op.kind != frozenDaemon || op.stage != "ensure" || op.launch == nil || op.target == "" || op.launch.target != op.target {
		return errors.New("invalid retained launch")
	}
	if _, exists := receipts[op.target]; exists {
		return errors.New("launch already consumed")
	}
	// Reserve before launching: even a failed launch must not be retried.
	receipts[op.target] = daemon.LaunchReceipt{}
	var receipt daemon.LaunchReceipt
	var err error
	if bound, ok := launcher.(interface {
		LaunchFrozenBound(context.Context, string, string) (daemon.LaunchReceipt, error)
	}); ok {
		receipt, err = bound.LaunchFrozenBound(context.Background(), op.launch.target, op.launch.bindIP)
	} else if op.launch.bindIP == "" {
		receipt, err = launcher.LaunchFrozen(context.Background(), op.launch.target)
	} else {
		return errors.New("bound frozen launch unavailable")
	}
	if err != nil {
		return err
	}
	if receipt.Process.Name != op.target || !receipt.Process.Running || receipt.Process.PID <= 0 || receipt.Process.StartTicks == 0 || receipt.LinkIndex <= 0 {
		return errors.New("launch identity mismatch")
	}
	if err := launcher.ValidateLaunchReceipt(receipt); err != nil {
		return err
	}
	receipts[op.target] = receipt
	return nil
}

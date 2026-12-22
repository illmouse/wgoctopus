package manager

import (
	"context"
	"errors"
	"os"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
)

// frozenLaunch retains reviewed launch inputs, never runtime identities.
type frozenLaunch struct{ target string }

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
	receipt, err := launcher.LaunchFrozen(context.Background(), op.launch.target)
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

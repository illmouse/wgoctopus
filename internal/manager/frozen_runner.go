package manager

import "github.com/illmouse/wgoctopus/internal/daemon"

type frozenRunner interface {
	launcher() frozenLauncher
	run(frozenOperation, map[string]daemon.LaunchReceipt) error
}

func runFrozenSequence(sequence []frozenOperation, runner frozenRunner) error {
	receipts := make(map[string]daemon.LaunchReceipt)
	for _, op := range sequence {
		if receipt, ok := receipts[op.target]; ok && (op.kind == frozenLink || op.kind == frozenUAPI || op.kind == frozenRouting) {
			if err := runner.launcher().ValidateLaunchReceipt(receipt); err != nil {
				return err
			}
		}
		if op.kind == frozenDaemon && op.launch != nil {
			if checker, ok := runner.(interface{ checkLaunch(frozenOperation) error }); ok {
				if err := checker.checkLaunch(op); err != nil {
					return err
				}
			}
			if err := consumeFrozenLaunch(op, runner.launcher(), receipts); err != nil {
				return err
			}
			continue
		}
		if err := runner.run(op, receipts); err != nil {
			return err
		}
	}
	return nil
}

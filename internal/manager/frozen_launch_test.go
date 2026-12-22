package manager

import (
	"context"
	"errors"
	"testing"

	"github.com/illmouse/wgoctopus/internal/daemon"
)

type fakeFrozenLauncher struct {
	receipt  daemon.LaunchReceipt
	err      error
	launches int
}

func (f *fakeFrozenLauncher) LaunchFrozen(_ context.Context, _ string) (daemon.LaunchReceipt, error) {
	f.launches++
	return f.receipt, nil
}
func (f *fakeFrozenLauncher) ValidateLaunchReceipt(daemon.LaunchReceipt) error { return f.err }

func TestFrozenLaunchRequiresObservedAbsence(t *testing.T) {
	e := planEnvelope{daemonEffects: []daemonEffect{{name: "wg0", ensure: true, startNeeded: true}}}
	if op := daemonOp(e, "wg0", "ensure"); op.launch != nil {
		t.Fatal("launch retained without absence")
	}
	e.observations = []deviceObservation{{name: "wg0", absent: true}}
	if op := daemonOp(e, "wg0", "ensure"); op.launch == nil {
		t.Fatal("missing retained launch")
	}
}

func TestFrozenLaunchReceipt(t *testing.T) {
	op := frozenOperation{kind: frozenDaemon, stage: "ensure", target: "wg0", launch: &frozenLaunch{target: "wg0"}}
	valid := daemon.LaunchReceipt{Process: daemon.ProcessSnapshot{Name: "wg0", Running: true, PID: 1, StartTicks: 1}, LinkIndex: 2}
	for _, tc := range []struct {
		name       string
		receipt    daemon.LaunchReceipt
		validation error
		success    bool
	}{
		{name: "success", receipt: valid, success: true},
		{name: "wrong target", receipt: daemon.LaunchReceipt{Process: daemon.ProcessSnapshot{Name: "wg1", Running: true, PID: 1, StartTicks: 1}, LinkIndex: 2}},
		{name: "changed identity", receipt: valid, validation: errors.New("changed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeFrozenLauncher{receipt: tc.receipt, err: tc.validation}
			receipts := map[string]daemon.LaunchReceipt{}
			err := consumeFrozenLaunch(op, fake, receipts)
			dependent := false
			if err == nil {
				dependent = true
			}
			if dependent != tc.success {
				t.Fatalf("dependent=%v, error=%v", dependent, err)
			}
			if consumeFrozenLaunch(op, fake, receipts) == nil || fake.launches != 1 {
				t.Fatal("launch reused")
			}
		})
	}
}

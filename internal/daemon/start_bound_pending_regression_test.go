package daemon

import (
	"context"
	"testing"
	"testing/synctest"
)

// Reuse the existing launch barrier and failure fakes together.
type pendingFailureRunner struct {
	barrier *launchRaceRunner
	failure failedRestartRunner
}

func (r pendingFailureRunner) Start(name string, args, env []string) (Process, error) {
	_, _ = r.barrier.Start(name, args, env)
	return r.failure.Start(name, args, env)
}

func TestStartBoundPendingLaunchFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		barrier := &launchRaceRunner{entered: make(chan struct{}), release: make(chan struct{})}
		runner := pendingFailureRunner{barrier: barrier, failure: failedRestartRunner{called: make(chan struct{})}}
		s := &Supervisor{Config: Config{SockDir: t.TempDir(), Runner: runner}}
		first := make(chan error, 1)
		second := make(chan error, 1)
		go func() { first <- s.StartBound(context.Background(), "wg0", "127.0.0.1") }()
		<-barrier.entered
		go func() { second <- s.StartBound(context.Background(), "wg0", "127.0.0.1") }()
		synctest.Wait()
		var secondErr error
		returned := false
		select {
		case secondErr = <-second:
			returned = true
			if secondErr == nil {
				t.Error("second StartBound returned success while Runner.Start was blocked")
			}
		default:
		}
		close(barrier.release)
		if err := <-first; err == nil {
			t.Error("first StartBound succeeded despite launch failure")
		}
		if !returned {
			secondErr = <-second
		}
		if secondErr == nil {
			t.Error("second StartBound reported success after the first launch failed")
		}
	})
}

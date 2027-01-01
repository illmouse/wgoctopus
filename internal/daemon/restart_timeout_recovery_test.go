package daemon

import (
	"context"
	"testing"
	"time"
)

type timeoutRecoveryRunner struct {
	p       *launchRaceProcess
	started chan struct{}
}

func (r timeoutRecoveryRunner) Start(string, []string, []string) (Process, error) {
	close(r.started)
	return r.p, nil
}

func TestRestartReadinessTimeoutRetiresProcess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &launchRaceProcess{stopped: make(chan struct{}), waited: make(chan struct{}), killed: make(chan struct{})}
	sleep := controlledRestartSleep{make(chan time.Duration), make(chan struct{})}
	e := &entry{}
	s := &Supervisor{Config: Config{SockDir: t.TempDir(), Runner: timeoutRecoveryRunner{p, make(chan struct{})}, Sleeper: sleep, StartTimeout: 10 * time.Millisecond, Clock: realClock{}}, items: map[string]*entry{"wg0": e}, lastExit: map[string]uint64{"wg0": 1}, exitToken: 1}
	done := make(chan struct{})
	go func() { defer close(done); s.restart("wg0", e, ctx, 1, 1) }()
	<-sleep.delays
	sleep.release <- struct{}{}
	select {
	case <-p.killed:
	case <-time.After(time.Second):
		t.Fatal("unready process not killed")
	}
	select {
	case <-p.waited:
	case <-time.After(time.Second):
		t.Fatal("unready process not reaped")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("restart blocked")
	}
	select {
	case <-sleep.delays:
	case <-time.After(time.Second):
		t.Fatal("recovery not scheduled")
	}
	if err := s.Stop("wg0"); err != nil {
		t.Fatal(err)
	}
}

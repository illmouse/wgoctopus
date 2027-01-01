package daemon

import (
	"context"
	"errors"
	"testing"
	"time"
)

type immediateRestartSleep struct{}

func (immediateRestartSleep) Sleep(context.Context, time.Duration) error { return nil }

type forbiddenRunner struct{ called chan struct{} }

func (r forbiddenRunner) Start(string, []string, []string) (Process, error) {
	close(r.called)
	return nil, nil
}

func TestRestartRechecksAfterAdmission(t *testing.T) {
	for _, invalidate := range []string{"cancel", "token", "entry"} {
		t.Run(invalidate, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			e := &entry{}
			called := make(chan struct{})
			s := &Supervisor{Config: Config{Sleeper: immediateRestartSleep{}, Runner: forbiddenRunner{called}}, items: map[string]*entry{"wg0": e}, lastExit: map[string]uint64{"wg0": 1}}
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			s.SetRestartAdmission(func(_ string, _ uint64, run func(func() error)) { close(entered); <-release; run(nil) })
			go func() { s.restart("wg0", e, ctx, 1, 1); close(done) }()
			<-entered
			s.mu.Lock()
			switch invalidate {
			case "cancel":
				cancel()
			case "token":
				s.lastExit["wg0"] = 2
			case "entry":
				delete(s.items, "wg0")
			}
			s.mu.Unlock()
			close(release)
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("restart blocked")
			}
			select {
			case <-called:
				t.Fatal("stale restart launched")
			default:
			}
		})
	}
}

type controlledRestartSleep struct {
	delays  chan time.Duration
	release chan struct{}
}

func (s controlledRestartSleep) Sleep(ctx context.Context, d time.Duration) error {
	select {
	case s.delays <- d:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-s.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestRestartAdmissionRetryAndCancellation(t *testing.T) {
	for _, end := range []string{"stop", "shutdown", "generation"} {
		t.Run(end, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sleep := controlledRestartSleep{make(chan time.Duration), make(chan struct{})}
			e := &entry{cancel: cancel}
			called := make(chan struct{})
			s := &Supervisor{Config: Config{Sleeper: sleep, Runner: forbiddenRunner{called}, SockDir: t.TempDir()}, items: map[string]*entry{"wg0": e}, lastExit: map[string]uint64{"wg0": 1}}
			admissions := make(chan int)
			count := 0
			s.SetRestartAdmission(func(_ string, _ uint64, run func(func() error)) {
				count++
				admissions <- count
			})
			done := make(chan struct{})
			go func() { defer close(done); s.restart("wg0", e, ctx, 1, 1) }()
			receiveDelay := func(want time.Duration) {
				t.Helper()
				select {
				case got := <-sleep.delays:
					if got != want {
						t.Fatalf("delay = %v, want %v", got, want)
					}
				case <-time.After(time.Second):
					t.Fatal("missing delay")
				}
			}
			receiveAdmission := func(want int) {
				t.Helper()
				select {
				case got := <-admissions:
					if got != want {
						t.Fatalf("admission = %d, want %d", got, want)
					}
				case <-time.After(time.Second):
					t.Fatal("missing admission")
				}
			}
			receiveDelay(time.Second)
			sleep.release <- struct{}{}
			receiveAdmission(1)
			receiveDelay(2 * time.Second)
			sleep.release <- struct{}{}
			receiveAdmission(2)
			receiveDelay(4 * time.Second)
			switch end {
			case "stop":
				if err := s.Stop("wg0"); err != nil {
					t.Fatal(err)
				}
			case "shutdown":
				if err := s.StopAll(); err != nil {
					t.Fatal(err)
				}
			case "generation":
				s.mu.Lock()
				s.lastExit["wg0"] = 2
				s.mu.Unlock()
				sleep.release <- struct{}{}
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("restart did not stop")
			}
			select {
			case <-called:
				t.Fatal("stale restart launched")
			default:
			}
		})
	}
}

type failedRestartRunner struct{ called chan struct{} }

func (r failedRestartRunner) Start(string, []string, []string) (Process, error) {
	close(r.called)
	return nil, errors.New("test launch failure")
}

func TestRestartRetriesUntilAdmitted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sleep := controlledRestartSleep{make(chan time.Duration), make(chan struct{})}
	e := &entry{}
	called := make(chan struct{})
	s := &Supervisor{Config: Config{Sleeper: sleep, Runner: failedRestartRunner{called}}, items: map[string]*entry{"wg0": e}, lastExit: map[string]uint64{"wg0": 1}}
	count := 0
	s.SetRestartAdmission(func(_ string, _ uint64, run func(func() error)) {
		count++
		if count == 3 {
			run(nil)
		}
	})
	done := make(chan struct{})
	go func() { defer close(done); s.restart("wg0", e, ctx, 1, 1) }()
	for _, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		select {
		case got := <-sleep.delays:
			if got != want {
				t.Fatalf("delay = %v, want %v", got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("missing retry")
		}
		sleep.release <- struct{}{}
	}
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("admitted restart did not launch")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("restart did not cancel")
	}
}

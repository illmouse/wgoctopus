package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestStopRetainsOwnershipUntilConfirmedExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "wg0"
		p := &launchRaceProcess{stopped: make(chan struct{}), releaseWait: make(chan struct{}), killed: make(chan struct{})}
		path := filepath.Join(t.TempDir(), name+".sock")
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		s := &Supervisor{Config: Config{SockDir: filepath.Dir(path), StopGrace: time.Second}}
		ctx, cancel := context.WithCancel(context.Background())
		socket, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		e := &entry{process: p, done: make(chan struct{}), processGeneration: 1, cancel: cancel, ready: true, socket: socket}
		s.items = map[string]*entry{name: e}
		go s.monitor(name, e, processLaunch{p, 1, e.done}, ctx)
		for i := 0; i < 2; i++ {
			start := time.Now()
			if err := s.Stop(name); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Stop = %v", err)
			}
			if elapsed := time.Since(start); elapsed != 2*s.StopGrace {
				t.Fatalf("elapsed = %s", elapsed)
			}
		}
		<-p.killed
		if live := s.LifecycleSnapshot(name); !live.Present || !live.Stopped || !live.Running || live.Ready {
			t.Fatalf("lost stopping process: %+v", live)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		if err := s.Start(context.Background(), name); err == nil {
			t.Fatal("started before exit was confirmed")
		}
		close(p.releaseWait)
		if err := s.Stop(name); err != nil {
			t.Fatal(err)
		}
		if live := s.LifecycleSnapshot(name); live.Present {
			t.Fatalf("entry still present: %+v", live)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("socket stat = %v", err)
		}
	})
}

type waitErrorProcess struct {
	*launchRaceProcess
	err error
}

func (p waitErrorProcess) Wait() error {
	_ = p.launchRaceProcess.Wait()
	return p.err
}

func TestStopDoesNotTreatWaitErrorAsExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "wg0"
		waitErr := errors.New("wait observation failed")
		killed := make(chan struct{})
		p := waitErrorProcess{&launchRaceProcess{stopped: make(chan struct{}), killed: killed}, waitErr}
		dir := t.TempDir()
		path := filepath.Join(dir, name+".sock")
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		e := &entry{process: p, done: make(chan struct{}), processGeneration: 1, cancel: cancel, ready: true}
		s := &Supervisor{Config: Config{SockDir: dir, StopGrace: time.Second}, items: map[string]*entry{name: e}}
		go s.monitor(name, e, processLaunch{p, 1, e.done}, ctx)
		if err := s.Stop(name); !errors.Is(err, waitErr) {
			t.Fatalf("Stop = %v, want wait error", err)
		}
		select {
		case <-killed:
		default:
			t.Fatal("KILL was skipped after an unconfirmed exit")
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		if err := s.Start(context.Background(), name); err == nil {
			t.Fatal("started after unconfirmed exit")
		}
	})
}

func TestRestartReapplyFailureDoesNotPublishSuccess(t *testing.T) {
	for _, fail := range []bool{false, true} {
		label := "success"
		if fail {
			label = "reapply_failure"
		}
		t.Run(label, func(t *testing.T) {
			const name = "wg0"
			dir := t.TempDir()
			listener, err := net.Listen("unix", filepath.Join(dir, name+".sock"))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			p := &launchRaceProcess{stopped: make(chan struct{}), releaseWait: make(chan struct{}), killed: make(chan struct{})}
			defer close(p.releaseWait)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			e := &entry{}
			sleep := controlledRestartSleep{make(chan time.Duration), make(chan struct{})}
			s := &Supervisor{Config: Config{SockDir: dir, Runner: timeoutRecoveryRunner{p, make(chan struct{})}, Sleeper: sleep, StartTimeout: time.Second, Clock: realClock{}}, items: map[string]*entry{name: e}, lastExit: map[string]uint64{name: 1}, exitToken: 1}
			legacy, token, reapplied := 0, 0, false
			s.SetOnRestart(func(string) { legacy++ })
			s.SetLifecycleCallbacks(nil, func(string, uint64) { token++ })
			s.SetRestartAdmission(func(_ string, _ uint64, run func(func() error)) {
				run(func() error {
					reapplied = true
					if fail {
						return errors.New("reapply failure")
					}
					return nil
				})
			})
			done := make(chan struct{})
			go func() { defer close(done); s.restart(name, e, ctx, 1, 1) }()
			<-sleep.delays
			sleep.release <- struct{}{}
			<-done
			if !reapplied {
				t.Fatal("reapply never called")
			}
			live := s.LifecycleSnapshot(name)
			if fail {
				if legacy != 0 || token != 0 || !live.Running || live.Ready {
					t.Fatalf("failure confirmed: legacy=%d token=%d live=%+v", legacy, token, live)
				}
				select {
				case <-p.killed:
				default:
					t.Fatal("failed replacement was not retired")
				}
			} else {
				if legacy != 1 || token != 1 || !live.Ready {
					t.Fatalf("success not confirmed: legacy=%d token=%d live=%+v", legacy, token, live)
				}
			}
			if err := p.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			e.cancel()
			s.mu.Unlock()
		})
	}
}

package daemon

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type launchRaceProcess struct {
	stopped, waited chan struct{}
	killed          chan struct{}
	once            sync.Once
}

func (p *launchRaceProcess) Wait() error { <-p.stopped; close(p.waited); return nil }
func (p *launchRaceProcess) Signal(os.Signal) error {
	p.once.Do(func() { close(p.stopped) })
	return nil
}
func (p *launchRaceProcess) Kill() error {
	close(p.killed)
	return p.Signal(os.Interrupt)
}

type launchRaceRunner struct {
	entered, release chan struct{}
	mu               sync.Mutex
	count            int
	first, second    *launchRaceProcess
}

func (r *launchRaceRunner) Start(_ string, _ []string, _ []string) (Process, error) {
	r.mu.Lock()
	r.count++
	n := r.count
	r.mu.Unlock()
	if n == 1 {
		close(r.entered)
		<-r.release
		return r.first, nil
	}
	return r.second, nil
}

func TestLaunchStoppedBeforePublication(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		t.Run(map[bool]string{false: "stop", true: "replacement"}[replacement], func(t *testing.T) {
			dir := t.TempDir()
			listener, err := net.Listen("unix", filepath.Join(dir, "wg0.sock"))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			newProcess := func() *launchRaceProcess {
				return &launchRaceProcess{stopped: make(chan struct{}), waited: make(chan struct{}), killed: make(chan struct{})}
			}
			runner := &launchRaceRunner{entered: make(chan struct{}), release: make(chan struct{}), first: newProcess(), second: newProcess()}
			s := &Supervisor{Config: Config{SockDir: dir, Runner: runner, StartTimeout: time.Second, StopGrace: time.Second}}
			result := make(chan error, 1)
			go func() { result <- s.Start(context.Background(), "wg0") }()
			<-runner.entered
			if err := s.Stop("wg0"); err != nil {
				t.Fatal(err)
			}
			if replacement {
				listener.Close()
				listener, err = net.Listen("unix", filepath.Join(dir, "wg0.sock"))
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				if err := s.Start(context.Background(), "wg0"); err != nil {
					t.Fatal(err)
				}
			}
			before := s.LifecycleSnapshot("wg0")
			close(runner.release)
			select {
			case err := <-result:
				if err == nil {
					t.Error("stale Start succeeded")
				}
			case <-time.After(2 * time.Second):
				t.Error("stale Start did not return")
			}
			select {
			case <-runner.first.waited:
			case <-time.After(200 * time.Millisecond):
				t.Error("stale process was not killed and reaped")
				_ = runner.first.Kill()
			}
			select {
			case <-runner.first.killed:
			default:
				t.Error("stale process was not killed")
			}
			after := s.LifecycleSnapshot("wg0")
			if after != before {
				t.Errorf("stale launch changed lifecycle: before=%+v after=%+v", before, after)
			}
			if replacement {
				if err := s.Stop("wg0"); err != nil {
					t.Fatal(err)
				}
				select {
				case <-runner.second.waited:
				case <-time.After(time.Second):
					t.Error("replacement not reaped")
				}
			}
		})
	}
}

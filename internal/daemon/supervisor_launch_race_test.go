package daemon

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"
)

type launchRaceProcess struct {
	stopped, waitEntered, releaseWait chan struct{}
	waited, killed                    chan struct{}
	once                              sync.Once
}

func (p *launchRaceProcess) PID() int { return os.Getpid() }
func (p *launchRaceProcess) Wait() error {
	<-p.stopped
	if p.waitEntered != nil {
		close(p.waitEntered)
	}
	if p.releaseWait != nil {
		<-p.releaseWait
	}
	if p.waited != nil {
		close(p.waited)
	}
	return nil
}
func (p *launchRaceProcess) Signal(os.Signal) error {
	p.once.Do(func() { close(p.stopped) })
	return nil
}
func (p *launchRaceProcess) Kill() error {
	if p.killed != nil {
		close(p.killed)
	}
	return p.Signal(os.Interrupt)
}

type launchRaceRunner struct {
	entered, release chan struct{}
	process          *launchRaceProcess
}

func (r *launchRaceRunner) Start(string, []string, []string) (Process, error) {
	close(r.entered)
	<-r.release
	return r.process, nil
}

func TestLaunchStoppedBeforePublication(t *testing.T) {
	for _, all := range []bool{false, true} {
		t.Run(map[bool]string{false: "Stop", true: "StopAll"}[all], func(t *testing.T) {
			p := &launchRaceProcess{stopped: make(chan struct{}), waitEntered: make(chan struct{}), releaseWait: make(chan struct{})}
			r := &launchRaceRunner{entered: make(chan struct{}), release: make(chan struct{}), process: p}
			s := &Supervisor{Config: Config{SockDir: t.TempDir(), Runner: r}}
			started := make(chan error, 1)
			go func() { started <- s.Start(context.Background(), "wg0") }()
			<-r.entered
			stopped := make(chan error, 2)
			go func() {
				if all {
					stopped <- s.StopAll()
				} else {
					stopped <- s.Stop("wg0")
				}
			}()
			deadline := time.After(time.Second)
			for {
				s.mu.Lock()
				e := s.items["wg0"]
				stopping := e != nil && e.stopDone != nil
				s.mu.Unlock()
				if stopping {
					break
				}
				select {
				case <-deadline:
					t.Fatal("stop not registered")
				default:
					time.Sleep(time.Millisecond)
				}
			}
			go func() { stopped <- s.Stop("wg0") }()
			select {
			case <-stopped:
				t.Fatal("stop returned during launch")
			default:
			}
			// Snapshot must not wait for the in-flight launch.
			snapshot := make(chan struct{})
			go func() { s.LifecycleSnapshot("wg0"); close(snapshot) }()
			select {
			case <-snapshot:
			case <-time.After(time.Second):
				t.Fatal("supervisor mutex held during launch")
			}
			close(r.release)
			select {
			case <-p.waitEntered:
			case <-time.After(time.Second):
				t.Fatal("superseded process not reaped")
			}
			select {
			case <-stopped:
				t.Fatal("stop returned before cleanup")
			default:
			}
			close(p.releaseWait)
			for i := 0; i < 2; i++ {
				select {
				case err := <-stopped:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					t.Fatal("stop blocked")
				}
			}
			select {
			case err := <-started:
				if err == nil {
					t.Fatal("stale start succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("start blocked")
			}
			if s.LifecycleSnapshot("wg0").Present {
				t.Fatal("entry remains")
			}
		})
	}
}

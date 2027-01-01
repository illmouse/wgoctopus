package daemon

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type lifecyclePanicClock struct{}

const lifecycleClockPanic = "lifetime clock panic"

func (lifecyclePanicClock) Now() time.Time { panic(lifecycleClockPanic) }

func awaitPanicTest[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

func TestStartClockPanicReapsUnpublishedProcess(t *testing.T) {
	const name = "wg0"
	p := &launchRaceProcess{stopped: make(chan struct{}), killed: make(chan struct{}), waitEntered: make(chan struct{}), releaseWait: make(chan struct{}), waited: make(chan struct{})}
	defer func() {
		select {
		case <-p.releaseWait:
		default:
			close(p.releaseWait)
		}
	}()
	release := make(chan struct{})
	close(release)
	s := &Supervisor{Config: Config{SockDir: t.TempDir(), Runner: &launchRaceRunner{entered: make(chan struct{}), release: release, process: p}, Clock: lifecyclePanicClock{}}}
	panicked := make(chan any, 1)
	go func() {
		defer func() { panicked <- recover() }()
		_ = s.Start(context.Background(), name)
	}()
	awaitPanicTest(t, p.killed, "kill")
	awaitPanicTest(t, p.waitEntered, "wait")
	if !s.mu.TryLock() {
		t.Fatal("cleanup holds the supervisor mutex")
	}
	e := s.items[name]
	reserved := e != nil && e.launchDone != nil && e.startPending != nil && e.process == nil && e.done == nil
	s.mu.Unlock()
	if !reserved {
		t.Fatal("child must remain reserved but unpublished until reaped")
	}
	close(p.releaseWait)
	if got := awaitPanicTest(t, panicked, "original panic"); got != lifecycleClockPanic {
		t.Fatalf("panic = %v, want %q", got, lifecycleClockPanic)
	}
	select {
	case <-p.waited:
	default:
		t.Fatal("panic escaped before the child was reaped")
	}
	if got := s.LifecycleSnapshot(name); got != (LifecycleSnapshot{}) {
		t.Fatalf("failed launch left lifecycle state: %+v", got)
	}

	replacement := &launchRaceProcess{stopped: make(chan struct{}), waited: make(chan struct{})}
	s.Runner = &launchRaceRunner{entered: make(chan struct{}), release: release, process: replacement}
	s.Clock = realClock{}
	listener, err := net.Listen("unix", filepath.Join(s.SockDir, name+".sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := s.Start(context.Background(), name); err != nil {
		t.Fatal(err)
	}
	if got := s.LifecycleSnapshot(name); !got.Running || !got.Ready || got.ProcessGeneration != 1 || got.ExitGeneration != 0 {
		t.Errorf("replacement lifecycle: %+v", got)
	}
	if err := s.Stop(name); err != nil {
		t.Fatal(err)
	}
	awaitPanicTest(t, replacement.waited, "monitor reap of replacement")
}

func TestMonitorClockPanicReleasesMutex(t *testing.T) {
	const name = "wg0"
	p := &launchRaceProcess{stopped: make(chan struct{})}
	_ = p.Signal(os.Interrupt)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := &entry{process: p, done: make(chan struct{}), processGeneration: 1, ready: true, cancel: cancel}
	s := &Supervisor{Config: Config{SockDir: t.TempDir(), Clock: lifecyclePanicClock{}}, items: map[string]*entry{name: e}}
	panicked := make(chan any, 1)
	go func() {
		defer func() { panicked <- recover() }()
		s.monitor(name, e, processLaunch{process: p, generation: 1, done: e.done}, ctx)
	}()
	if got := awaitPanicTest(t, panicked, "original monitor panic"); got != lifecycleClockPanic {
		t.Fatalf("panic = %v, want %q", got, lifecycleClockPanic)
	}
	select {
	case <-e.done:
	default:
		t.Fatal("monitor left process completion open")
	}
	if !s.mu.TryLock() {
		t.Fatal("monitor left supervisor locked")
	}
	s.mu.Unlock()
	if got := s.LifecycleSnapshot(name); !got.Present || got.Running || got.Ready || got.ProcessGeneration != 1 || got.ExitGeneration != 1 {
		t.Fatalf("exit lifecycle: %+v", got)
	}
	if err := s.Stop(name); err != nil {
		t.Fatal(err)
	}
}

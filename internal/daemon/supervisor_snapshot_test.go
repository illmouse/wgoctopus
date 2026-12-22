package daemon

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSnapshotBeforeDelayedExitCallbackAndReplacement(t *testing.T) {
	dir := t.TempDir()
	listener, err := net.Listen("unix", filepath.Join(dir, "wg0.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	runner := &bindTestRunner{starts: make(chan []string, 4), processes: make(chan *bindTestProcess, 4)}
	s := &Supervisor{Config: Config{SockDir: dir, Runner: runner, Sleeper: immediateSleeper{}, StartTimeout: time.Second}}
	entered, release, restarted := make(chan LifecycleSnapshot, 1), make(chan struct{}), make(chan LifecycleSnapshot, 1)
	s.SetLifecycleCallbacks(func(name string, _ uint64) { entered <- s.LifecycleSnapshot(name); <-release }, func(name string, _ uint64) { restarted <- s.LifecycleSnapshot(name) })
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		_ = s.StopAll()
	}()
	if got := s.LifecycleSnapshot("wg0"); got != (LifecycleSnapshot{}) {
		t.Fatalf("missing: %+v", got)
	}
	if err := s.Start(context.Background(), "wg0"); err != nil {
		t.Fatal(err)
	}
	<-runner.starts
	p := <-runner.processes
	first := s.LifecycleSnapshot("wg0")
	if !first.Present || !first.Running || !first.Ready || first.ProcessGeneration == 0 {
		t.Fatalf("initial: %+v", first)
	}
	_ = p.Signal(os.Interrupt)
	select {
	case got := <-entered:
		if got.Stopped || !got.Present || got.Running || got.Ready || got.ProcessGeneration != first.ProcessGeneration || got.ExitGeneration <= first.ExitGeneration {
			t.Fatalf("exit: %+v", got)
		}
		if current := s.LifecycleSnapshot("wg0"); current != got {
			t.Fatalf("blocked callback snapshot: %+v, want %+v", current, got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("exit callback timed out")
	}
	close(release)
	select {
	case got := <-restarted:
		if !got.Present || !got.Running || !got.Ready || got.ProcessGeneration <= first.ProcessGeneration || got.ExitGeneration <= first.ExitGeneration {
			t.Fatalf("replacement: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("restart callback timed out")
	}
	if err := s.Stop("wg0"); err != nil {
		t.Fatal(err)
	}
	if got := s.LifecycleSnapshot("wg0"); !got.Stopped || got.Present || got.Running || got.Ready || got.ProcessGeneration != 0 || got.ExitGeneration <= first.ExitGeneration {
		t.Fatalf("stopped: %+v", got)
	}
}

package daemon

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLifecycleTokensAndLegacyCallbacks(t *testing.T) {
	dir := t.TempDir()
	listener, err := net.Listen("unix", filepath.Join(dir, "wg0.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	runner := &bindTestRunner{starts: make(chan []string, 4), processes: make(chan *bindTestProcess, 4)}
	s := &Supervisor{Config: Config{SockDir: dir, Runner: runner, Sleeper: immediateSleeper{}, StartTimeout: time.Second}}
	t.Cleanup(func() { _ = s.StopAll() })
	type event struct {
		name  string
		token uint64
	}
	exits, restarts := make(chan event, 2), make(chan event, 2)
	legacyExits, legacyRestarts := make(chan string, 2), make(chan string, 2)
	s.SetOnExit(func(name string) {
		snapshot := s.LifecycleSnapshot(name)
		if snapshot.Ready || snapshot.Running || snapshot.ExitGeneration == 0 {
			t.Errorf("exit lifecycle: %+v", snapshot)
		}
		legacyExits <- name
	})
	s.SetOnRestart(func(name string) { _ = s.Running(name); legacyRestarts <- name })
	s.SetLifecycleCallbacks(func(name string, token uint64) { _ = s.Running(name); exits <- event{name, token} }, func(name string, token uint64) { _ = s.Running(name); restarts <- event{name, token} })
	if err := s.Start(context.Background(), "wg0"); err != nil {
		t.Fatal(err)
	}
	<-runner.starts
	p := <-runner.processes
	initial := s.LifecycleSnapshot("wg0")
	if !initial.Ready || initial.ProcessGeneration == 0 || initial.ExitGeneration != 0 {
		t.Fatalf("initial lifecycle: %+v", initial)
	}
	var previous uint64
	previousProcess := initial.ProcessGeneration
	for i := 0; i < 2; i++ {
		_ = p.Signal(os.Interrupt)
		var exit event
		select {
		case exit = <-exits:
		case <-time.After(2 * time.Second):
			t.Fatal("exit callback timed out")
		}
		if exit.name != "wg0" || exit.token <= previous {
			t.Fatalf("unexpected exit: %+v after %d", exit, previous)
		}
		select {
		case name := <-legacyExits:
			if name != "wg0" {
				t.Fatalf("legacy exit: %q", name)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("legacy exit timed out")
		}
		select {
		case p = <-runner.processes:
		case <-time.After(2 * time.Second):
			t.Fatal("restart launch timed out")
		}
		<-runner.starts
		select {
		case restart := <-restarts:
			if restart != exit {
				t.Fatalf("restart %+v does not match exit %+v", restart, exit)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("restart callback timed out")
		}
		select {
		case name := <-legacyRestarts:
			if name != "wg0" {
				t.Fatalf("legacy restart: %q", name)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("legacy restart timed out")
		}
		snapshot := s.LifecycleSnapshot("wg0")
		if !snapshot.Ready || snapshot.ProcessGeneration == previousProcess || snapshot.ExitGeneration != exit.token {
			t.Fatalf("restarted lifecycle: %+v", snapshot)
		}
		previousProcess = snapshot.ProcessGeneration
		previous = exit.token
	}
}

package daemon

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

type bindTestProcess struct {
	done chan struct{}
	once sync.Once
}

func (p *bindTestProcess) PID() int               { return os.Getpid() }
func (p *bindTestProcess) Wait() error            { <-p.done; return nil }
func (p *bindTestProcess) Signal(os.Signal) error { p.once.Do(func() { close(p.done) }); return nil }
func (p *bindTestProcess) Kill() error            { return p.Signal(os.Interrupt) }

type bindTestRunner struct {
	starts    chan []string
	processes chan *bindTestProcess
}

func (r *bindTestRunner) Start(_ string, _ []string, env []string) (Process, error) {
	p := &bindTestProcess{done: make(chan struct{})}
	r.starts <- env
	r.processes <- p
	return p, nil
}

type immediateSleeper struct{}

func (immediateSleeper) Sleep(ctx context.Context, _ time.Duration) error { return ctx.Err() }

func TestStartBoundEnvironmentMismatchAndRestart(t *testing.T) {
	dir := t.TempDir()
	listener, err := net.Listen("unix", filepath.Join(dir, "wg0.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	runner := &bindTestRunner{starts: make(chan []string, 4), processes: make(chan *bindTestProcess, 4)}
	s := &Supervisor{Config: Config{SockDir: dir, Runner: runner, Sleeper: immediateSleeper{}, StartTimeout: time.Second}}
	t.Cleanup(func() { _ = s.StopAll() })
	if err := s.StartBound(context.Background(), "wg0", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	env := <-runner.starts
	first := <-runner.processes
	if !slices.Contains(env, "WGOCTOPUS_BIND_IP=127.0.0.1") {
		t.Fatalf("missing bind environment: %v", env)
	}
	if err := s.StartBound(context.Background(), "wg0", "127.0.0.2"); err == nil {
		t.Fatal("expected mismatch error")
	}
	if !s.Running("wg0") {
		t.Fatal("mismatch stopped process")
	}
	select {
	case <-first.done:
		t.Fatal("mismatch signaled process")
	default:
	}
	_ = first.Signal(os.Interrupt)
	select {
	case env = <-runner.starts:
		if !slices.Contains(env, "WGOCTOPUS_BIND_IP=127.0.0.1") {
			t.Fatalf("restart missing bind environment: %v", env)
		}
		<-runner.processes
	case <-time.After(2 * time.Second):
		t.Fatal("restart did not launch")
	}
}

func TestStartBoundValidationAndLegacy(t *testing.T) {
	runner := &bindTestRunner{starts: make(chan []string, 2), processes: make(chan *bindTestProcess, 2)}
	dir := t.TempDir()
	listener, err := net.Listen("unix", filepath.Join(dir, "wg0.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	s := &Supervisor{Config: Config{SockDir: dir, Runner: runner, StartTimeout: time.Second}}
	t.Cleanup(func() { _ = s.StopAll() })
	for _, ip := range []string{"invalid", "192.0.2.123"} {
		if err := s.StartBound(context.Background(), "wg0", ip); err == nil {
			t.Fatalf("accepted %q", ip)
		}
	}
	select {
	case <-runner.starts:
		t.Fatal("invalid address launched process")
	default:
	}
	if err := s.Start(context.Background(), "wg0"); err != nil {
		t.Fatal(err)
	}
	if env := <-runner.starts; !slices.Contains(env, "WGOCTOPUS_BIND_IP=") {
		t.Fatalf("missing legacy environment: %v", env)
	}
}

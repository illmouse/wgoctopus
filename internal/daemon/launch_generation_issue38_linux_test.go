//go:build linux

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

// Hold the initial readiness select while the monitor publishes a replacement.
type blockedLaunchContext struct {
	context.Context
	once             sync.Once
	entered, release chan struct{}
}

func (c *blockedLaunchContext) Done() <-chan struct{} {
	c.once.Do(func() {
		close(c.entered)
		<-c.release
	})
	return c.Context.Done()
}

type generationTestRunner struct {
	children chan Process
}

func (r generationTestRunner) Start(string, []string, []string) (Process, error) {
	return <-r.children, nil
}

func TestLaunchGenerationPreservesReplacement(t *testing.T) {
	for _, kind := range []string{"StartBound", "LaunchFrozenBound"} {
		t.Run(kind, func(t *testing.T) {
			const name = "wg0"
			old := &launchRaceProcess{stopped: make(chan struct{})}
			replacement := &launchRaceProcess{stopped: make(chan struct{}), killed: make(chan struct{})}
			runner := generationTestRunner{children: make(chan Process, 2)}
			runner.children <- old
			runner.children <- replacement
			restarted := make(chan struct{}, 1)
			s := &Supervisor{Config: Config{
				SockDir: t.TempDir(), Runner: runner, Sleeper: immediateSleeper{}, StartTimeout: time.Hour,
				OnRestart: func(string) { restarted <- struct{}{} },
			}}
			t.Cleanup(func() {
				if err := s.Stop(name); err != nil {
					t.Error(err)
				}
			})
			ctx := &blockedLaunchContext{Context: context.Background(), entered: make(chan struct{}), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(ctx.release) })
			defer release()
			result := make(chan error, 1)
			if kind == "StartBound" {
				go func() { result <- s.StartBound(ctx, name, "127.0.0.1") }()
			} else {
				// Exercise the exact post-publication path without relaxing the
				// public method's real owned-TUN runner requirement.
				e := &entry{startPending: make(chan struct{})}
				s.defaults()
				s.items[name] = e
				launch, err := s.launch(name, e)
				if err != nil {
					t.Fatal(err)
				}
				s.finishStart(name, e)
				go func() {
					_, err := s.finishFrozenLaunch(ctx, name, e, launch)
					result <- err
				}()
			}
			select {
			case <-ctx.entered:
			case err := <-result:
				t.Fatalf("launch finished before its readiness check: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("launch did not reach readiness check")
			}
			s.mu.Lock()
			entryBefore := s.items[name]
			s.mu.Unlock()
			before := s.LifecycleSnapshot(name)
			path := filepath.Join(s.SockDir, name+".sock")
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			socket, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			_ = old.Signal(os.Interrupt)
			select {
			case <-restarted:
			case <-time.After(5 * time.Second):
				t.Fatal("replacement did not become ready")
			}
			s.mu.Lock()
			entryAfter := s.items[name]
			s.mu.Unlock()
			after := s.LifecycleSnapshot(name)
			if entryBefore != entryAfter || !after.Ready || !after.Running || after.ProcessGeneration == before.ProcessGeneration {
				t.Fatalf("expected a ready replacement in the same entry: before=%+v after=%+v", before, after)
			}
			// Keep the inode for the cleanup assertion, but prevent a fresh
			// connection from masking a wait on the wrong generation's channel.
			listener.SetUnlinkOnClose(false)
			if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
			release()
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("stale launch succeeded")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("stale launch did not finish")
			}
			select {
			case <-replacement.stopped:
				t.Fatal("stale launch stopped the replacement")
			default:
			}
			if got := s.LifecycleSnapshot(name); got != after {
				t.Fatalf("replacement state changed: before=%+v after=%+v", after, got)
			}
			if current, err := os.Stat(path); err != nil || !os.SameFile(socket, current) {
				t.Fatalf("replacement socket changed: %v", err)
			}
		})
	}
}

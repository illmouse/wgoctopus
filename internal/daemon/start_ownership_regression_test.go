package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFinishStartPreservesExitedGeneration(t *testing.T) {
	e := &entry{startPending: make(chan struct{}), processGeneration: 1}
	s := &Supervisor{items: map[string]*entry{"wg0": e}}
	s.finishStart("wg0", e)
	if s.items["wg0"] != e {
		t.Fatal("lost exited process and its pending restart")
	}
}

func TestStaleStartCleanupPreservesReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wg0.sock")
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	close(closed) // Let an incorrect stop return rather than hang this test.
	replacement := &entry{processGeneration: 2, process: &launchRaceProcess{stopped: make(chan struct{})}, done: closed, ready: true}
	s := &Supervisor{Config: Config{SockDir: dir}, items: map[string]*entry{"wg0": replacement}}
	if err := s.stopEntry("wg0", &entry{}, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.stopEntry("wg0", replacement, 1); err != nil {
		t.Fatal(err)
	}
	if state := s.LifecycleSnapshot("wg0"); !state.Running || !state.Ready || state.Stopped {
		t.Fatalf("replacement state changed: %+v", state)
	}
	if s.items["wg0"] != replacement {
		t.Fatal("replacement removed")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

type panicStartRunner struct{}

func (panicStartRunner) Start(string, []string, []string) (Process, error) { panic("start panic") }
func TestStartPanicReleasesReservation(t *testing.T) {
	s := &Supervisor{Config: Config{SockDir: t.TempDir(), Runner: panicStartRunner{}}}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("missing panic")
			}
		}()
		_ = s.Start(context.Background(), "wg0")
	}()
	if s.LifecycleSnapshot("wg0").Present {
		t.Fatal("reservation remains after panic")
	}
	if err := s.Stop("wg0"); err != nil {
		t.Fatal(err)
	}
}

package manager

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/illmouse/wgoctopus/internal/daemon"
)

type boundaryTestRunner struct {
	*recordingFrozenRunner
	manager *Manager
}

func (r *boundaryTestRunner) checkLaunch(op frozenOperation) error {
	r.events = append(r.events, "check")
	return r.manager.preflightFrozenLaunch(op, admissionProcessObserver{})
}

func TestReplacementLaunchBoundaryStopsBeforeLaunch(t *testing.T) {
	for _, occupied := range []bool{false, true} {
		var events []string
		m := &Manager{SocketDir: t.TempDir(), Links: admissionLinkObserver{isolationLinks: isolationLinks{events: &events}, exists: occupied}}
		r := &boundaryTestRunner{recordingFrozenRunner: &recordingFrozenRunner{receipt: daemon.LaunchReceipt{Process: daemon.ProcessSnapshot{Name: "wg0", Running: true, PID: 1, StartTicks: 1}, LinkIndex: 2}}, manager: m}
		stop := frozenOperation{kind: frozenDaemon, stage: "remove", target: "wg0"}
		launch := frozenOperation{kind: frozenDaemon, stage: "ensure", target: "wg0", daemon: &daemonEffect{name: "wg0", startNeeded: true}, launch: &frozenLaunch{target: "wg0"}}
		err := runFrozenSequence([]frozenOperation{stop, launch}, r)
		if (err != nil) != occupied {
			t.Fatalf("occupied=%v: %v", occupied, err)
		}
		if len(r.events) < 2 || r.events[0] != "daemon:wg0" || r.events[1] != "check" || (r.launches == 0) != occupied {
			t.Fatalf("occupied=%v: events=%v launches=%d", occupied, r.events, r.launches)
		}
	}
}

func TestReplacementLaunchPreflight(t *testing.T) {
	process := daemon.ProcessSnapshot{Name: "wg0", Running: true, PID: 123, StartTicks: 10}
	stop := frozenOperation{kind: frozenDaemon, stage: "remove", target: "wg0", daemon: &daemonEffect{name: "wg0", managedEntry: true, stopCandidate: true, observed: process}}
	launch := frozenOperation{kind: frozenDaemon, stage: "ensure", target: "wg0", daemon: &daemonEffect{name: "wg0", startNeeded: true}, launch: &frozenLaunch{target: "wg0"}}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "wg0.sock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	var events []string
	m := Manager{SocketDir: dir, Links: admissionLinkObserver{isolationLinks: isolationLinks{events: &events}, exists: true}}
	changed := process
	changed.StartTicks++
	for _, tc := range []struct {
		name     string
		stop     *frozenOperation
		observer admissionProcessObserver
		success  bool
	}{
		{"matching owner with resources", &stop, admissionProcessObserver{processes: []daemon.ProcessSnapshot{process}}, true},
		{"missing stop", nil, admissionProcessObserver{processes: []daemon.ProcessSnapshot{process}}, false},
		{"changed owner", &stop, admissionProcessObserver{processes: []daemon.ProcessSnapshot{changed}}, false},
		{"missing owner", &stop, admissionProcessObserver{}, false},
		{"duplicate owner", &stop, admissionProcessObserver{processes: []daemon.ProcessSnapshot{process, process}}, false},
		{"snapshot failure", &stop, admissionProcessObserver{err: errors.New("unavailable")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := m.preflightReplacementOrLaunch(launch, tc.stop, tc.observer)
			if (err == nil) != tc.success {
				t.Fatalf("error = %v, want success %v", err, tc.success)
			}
		})
	}
	if err := m.preflightFrozenLaunch(launch, admissionProcessObserver{}); err == nil {
		t.Fatal("launch boundary accepted remaining link and socket")
	}
}

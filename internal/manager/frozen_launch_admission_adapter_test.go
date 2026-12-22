package manager

import (
	"errors"
	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"os"
	"path/filepath"
	"testing"
)

type admissionLinkObserver struct {
	isolationLinks
	exists bool
	err    error
}

func (l admissionLinkObserver) Observe(string) (netsetup.LinkSnapshot, bool, error) {
	return netsetup.LinkSnapshot{}, l.exists, l.err
}

type admissionProcessObserver struct {
	processes []daemon.ProcessSnapshot
	err       error
}

func (s admissionProcessObserver) Snapshot() ([]daemon.ProcessSnapshot, error) {
	return s.processes, s.err
}

func TestFrozenLaunchAdmissionPreflightAdapter(t *testing.T) {
	for _, tc := range []struct {
		name                                           string
		linkExists                                     bool
		linkErr                                        error
		processes                                      []daemon.ProcessSnapshot
		processErr                                     error
		socket, missingDir, invalidTarget, wantSuccess bool
	}{
		{name: "absent device", wantSuccess: true},
		{name: "foreign link", linkExists: true},
		{name: "link observation failed", linkErr: errors.New("link unavailable")},
		{name: "managed entry", processes: []daemon.ProcessSnapshot{{Name: "wg0"}}},
		{name: "process observation failed", processErr: errors.New("process unavailable")},
		{name: "foreign socket", socket: true},
		{name: "socket directory missing", missingDir: true},
		{name: "launch target mismatch", invalidTarget: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.socket {
				if err := os.WriteFile(filepath.Join(dir, "wg0.sock"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.missingDir {
				dir = filepath.Join(dir, "missing")
			}
			var events []string
			m := Manager{SocketDir: dir, Links: admissionLinkObserver{isolationLinks: isolationLinks{events: &events}, exists: tc.linkExists, err: tc.linkErr}}
			e := planEnvelope{daemonEffects: []daemonEffect{{name: "wg0", ensure: true, startNeeded: true}}, observations: []deviceObservation{{name: "wg0", absent: true}}}
			op := daemonOp(e, "wg0", "ensure")
			if tc.invalidTarget {
				op.launch.target = "wg1"
			}
			err := m.preflightFrozenLaunch(op, admissionProcessObserver{processes: tc.processes, err: tc.processErr})
			if (err == nil) != tc.wantSuccess {
				t.Fatalf("preflight error = %v, want success %v", err, tc.wantSuccess)
			}
			if len(events) != 0 {
				t.Fatalf("preflight mutated links: %v", events)
			}
		})
	}
}

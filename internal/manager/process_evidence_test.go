package manager

import (
	"testing"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

type evidenceSupervisor struct {
	*bindSupervisor
	snapshot daemon.LifecycleSnapshot
}

func (s *evidenceSupervisor) LifecycleSnapshot(string) daemon.LifecycleSnapshot { return s.snapshot }

type evidenceDevice struct {
	*bindDevice
	onGet func()
}

func (d *evidenceDevice) Get() (uapi.Live, error) {
	live, err := d.bindDevice.Get()
	if d.onGet != nil {
		d.onGet()
	}
	return live, err
}

func TestProcessEvidenceSnapshot(t *testing.T) {
	for _, scenario := range []string{"matching", "delayed exit", "replacement during readback", "exit generation during readback"} {
		t.Run(scenario, func(t *testing.T) {
			m, base, device, _ := bindManager()
			supervisor := &evidenceSupervisor{bindSupervisor: base, snapshot: daemon.LifecycleSnapshot{Present: true, Running: true, Ready: true, ProcessGeneration: 1}}
			m.Daemons = supervisor
			wrapped := &evidenceDevice{bindDevice: device}
			m.Device = func(string) uapi.Device { return wrapped }
			if scenario == "replacement during readback" {
				wrapped.onGet = func() { supervisor.snapshot.ProcessGeneration = 2 }
			}
			if scenario == "exit generation during readback" {
				wrapped.onGet = func() { supervisor.snapshot.ExitGeneration = 1 }
			}
			v := bindState("192.0.2.1")
			v.Revision = 42
			err := m.ApplyRevision(v)
			if scenario == "replacement during readback" || scenario == "exit generation during readback" {
				_, revision, verified := m.StateSnapshot()
				if err == nil || revision == 42 || verified {
					t.Fatalf("err=%v revision=%d verified=%v", err, revision, verified)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "delayed exit" {
				supervisor.snapshot.Ready = false
				supervisor.snapshot.Running = false
				supervisor.snapshot.ExitGeneration = 1
			}
			_, revision, verified := m.StateSnapshot()
			if revision != 42 || verified != (scenario == "matching") {
				t.Fatalf("revision=%d verified=%v", revision, verified)
			}
		})
	}
}

// The production supervisor must provide the lifecycle evidence used by Manager.
var _ snapshotProvider = (*daemon.Supervisor)(nil)

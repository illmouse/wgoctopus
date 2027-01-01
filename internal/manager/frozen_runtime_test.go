package manager

import (
	"testing"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestFrozenRuntimeEvidenceAndRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, desired, actual, previous string
		change, wrongPort               bool
		want                            bool
	}{
		{name: "explicit bind", desired: "192.0.2.1", actual: "192.0.2.1", want: true},
		{name: "reviewed clear", actual: "0.0.0.0", previous: "192.0.2.1", want: true},
		{name: "wrong port", desired: "192.0.2.1", actual: "192.0.2.1", wrongPort: true},
		{name: "wrong address", desired: "192.0.2.1", actual: "192.0.2.2"},
		{name: "missing clear evidence", previous: "192.0.2.1"},
		{name: "replacement during read", desired: "192.0.2.1", actual: "192.0.2.1", change: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, base, device, _ := bindManager()
			supervisor := &evidenceSupervisor{bindSupervisor: base, snapshot: daemon.LifecycleSnapshot{Present: true, Running: true, Ready: true, ProcessGeneration: 1}}
			m.Daemons = supervisor
			m.desired = bindState(tc.previous)
			device.live.Fields = map[string]string{"bind_ip": tc.actual, "listen_port": "51820"}
			if tc.wrongPort {
				device.live.Fields["listen_port"] = "51821"
			}
			wrapped := &evidenceDevice{bindDevice: device}
			if tc.change {
				wrapped.onGet = func() { supervisor.snapshot.ProcessGeneration++ }
			}
			runner := &checkedFrozenRunner{manager: m, envelope: planEnvelope{desired: bindState(tc.desired)}, devices: map[string]uapi.Device{"wg0": wrapped}}
			err := runner.verifyRuntime(nil)
			if (err == nil) != tc.want {
				t.Fatalf("verifyRuntime: %v", err)
			}
			if !tc.want && len(runner.evidence) != 0 {
				t.Fatal("failed readback retained evidence")
			}
			if !tc.want {
				wrapped.onGet = nil
				device.live.Fields["listen_port"] = "51820"
				if tc.desired == "" {
					device.live.Fields["bind_ip"] = "0.0.0.0"
				} else {
					device.live.Fields["bind_ip"] = tc.desired
				}
				if err := runner.verifyRuntime(nil); err != nil {
					t.Fatalf("recovery: %v", err)
				}
			}
			if len(runner.evidence) != 1 {
				t.Fatal("missing process evidence")
			}
		})
	}
}

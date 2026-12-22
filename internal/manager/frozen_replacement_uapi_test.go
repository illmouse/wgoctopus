package manager

import (
	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
	"testing"
)

func TestReplacementUAPIUsesFreshDeviceAndRequiresReceipt(t *testing.T) {
	desired := state.State{Interfaces: []state.Interface{{Name: "wg0", Mode: "client", BindIP: "192.0.2.2", ListenPort: 12345, Peers: []state.Peer{{PublicKey: "peer", AllowedIPs: []string{"10.0.0.0/24"}}}}}}
	old := uapi.Live{Fields: map[string]string{"bind_ip": "192.0.2.1", "listen_port": "12345"}}
	process := daemon.ProcessSnapshot{Name: "wg0", Running: true, PID: 123, StartTicks: 10}
	e := planEnvelope{desired: desired, daemonEffects: planDaemonEffects(desired, []daemon.ProcessSnapshot{process}), observations: []deviceObservation{{name: "wg0", live: old}}}
	sequence := buildFrozenSequence(e)
	var op frozenOperation
	for _, candidate := range sequence {
		if candidate.kind == frozenUAPI {
			op = candidate
		}
	}
	if op.uapi == nil || op.uapi.Fields["listen_port"] != "12345" || len(op.uapi.Peers) != 1 || op.uapi.Peers[0].UpdateOnly || !op.requiresLaunchReceipt {
		t.Fatalf("replacement payload missing desired state: %+v", op.uapi)
	}
	if e.observations[0].live.Fields["bind_ip"] != "192.0.2.1" {
		t.Fatal("old freshness observation changed")
	}
	runner := &checkedFrozenRunner{}
	if err := runner.run(op, nil); err == nil {
		t.Fatal("replacement UAPI accepted without receipt")
	}
}

package manager

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestFrozenBindRestartSequence(t *testing.T) {
	for _, tc := range []struct{ name, old, desired string }{
		{"change", "192.0.2.1", "192.0.2.2"},
		{"clear", "192.0.2.1", ""},
		{"set", "", "192.0.2.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			process := daemon.ProcessSnapshot{Name: "wg0", Running: true, PID: 123, StartTicks: 10}
			desired := state.State{Interfaces: []state.Interface{{Name: "wg0", Mode: "client", BindIP: tc.desired}}}
			e := planEnvelope{desired: desired, daemonEffects: planDaemonEffects(desired, []daemon.ProcessSnapshot{process}), observations: []deviceObservation{{name: "wg0", live: uapi.Live{Fields: map[string]string{"bind_ip": tc.old}}}}}
			e.firewall = firewallObservation{cleanupInventoryObserved: true, stages: []firewallStage{{name: "outer_prepare"}, {name: "client_remove", target: "wg0"}, {name: "finish"}}}
			e.links = linkObservation{stages: []linkStage{{name: "wg0"}}}
			e.routing = routingObservation{stages: []routingStage{{name: "wg0", frozen: &netsetup.FrozenRouting{}}}}
			e.hop = hopObservation{complete: true}
			e.sequence = buildFrozenSequence(e)
			if err := validateFrozenSequence(e); err != nil {
				t.Fatalf("valid restart rejected: %v", err)
			}
			stop, launch := e.sequence[1], e.sequence[2]
			if stop.stage != "remove" || stop.reason != "" || stop.daemon == nil || stop.daemon.observed != process {
				t.Fatal("missing exact stop")
			}
			if launch.stage != "ensure" || launch.reason != "" || launch.launch == nil || launch.launch.bindIP != tc.desired {
				t.Fatal("missing replacement launch")
			}
			reviewed := reviewedOperations(e)
			if reviewed[1].Daemon.Action != "stop_managed_process_and_remove_unchanged_socket" || reviewed[2].Daemon.Action != "launch_create" || reviewed[2].Daemon.BindIP == nil || *reviewed[2].Daemon.BindIP != tc.desired {
				t.Fatal("restart not reviewed")
			}
			encoded, err := json.Marshal(reviewed[2])
			if err != nil || !strings.Contains(string(encoded), "\"bind_ip\":") {
				t.Fatal("launch bind missing from projection")
			}
			e.sequence[1], e.sequence[2] = e.sequence[2], e.sequence[1]
			if err := validateFrozenSequence(e); err == nil || err.Error() != "invalid frozen sequence or target order" {
				t.Fatalf("reordered restart accepted: %v", err)
			}
			e.sequence = buildFrozenSequence(e)
			e.sequence[2].launch.bindIP = "192.0.2.99"
			if err := validateFrozenSequence(e); err == nil || err.Error() != "invalid frozen sequence or target order" {
				t.Fatalf("altered bind accepted: %v", err)
			}
		})
	}
}

func TestFrozenBindRestartRequiresObservedManagedProcess(t *testing.T) {
	desired := state.State{Interfaces: []state.Interface{{Name: "wg0", Mode: "client", BindIP: "192.0.2.2"}}}
	e := planEnvelope{desired: desired, observations: []deviceObservation{{name: "wg0", live: uapi.Live{Fields: map[string]string{"bind_ip": "192.0.2.1"}}}}}
	ops, ok := bindRestartOps(e, "wg0")
	if !ok || ops[0].reason == "" || ops[1].reason == "" {
		t.Fatal("unmanaged restart was not blocked")
	}
	e.observations[0].live.Fields["bind_ip"] = "192.0.2.2"
	if _, ok := bindRestartOps(e, "wg0"); ok {
		t.Fatal("unchanged bind restarted")
	}
}

func TestFrozenBindClearRequiresObservation(t *testing.T) {
	e := planEnvelope{desired: state.State{Interfaces: []state.Interface{{Name: "wg0"}}}, observations: []deviceObservation{{name: "wg0", live: uapi.Live{Fields: map[string]string{}}}}}
	e.lifecycle.persisted.desired = state.State{Interfaces: []state.Interface{{Name: "wg0", BindIP: "192.0.2.1"}}}
	ops, ok := bindRestartOps(e, "wg0")
	if !ok || len(ops) != 1 || ops[0].reason != "bind_observation_unavailable" {
		t.Fatal("unobserved clear accepted")
	}
}

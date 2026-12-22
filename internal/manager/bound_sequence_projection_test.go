package manager

import (
	"encoding/json"
	"testing"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/reconcile"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestNewTUNConstructedSequenceProjection(t *testing.T) {
	desired := state.State{Interfaces: []state.Interface{{Name: "wg0", Mode: "client", Address: "10.20.0.1/24", MTU: 1420}}}
	effects, err := netsetup.PlanOwnedTUNEnsure(desired.Interfaces[0].Address, desired.Interfaces[0].MTU)
	if err != nil {
		t.Fatal(err)
	}
	ops := uapi.Ops{Fields: map[string]string{"listen_port": "51820", "private_key": "secret"}}
	e := planEnvelope{
		desired: desired, authoritative: true,
		observations:  []deviceObservation{{name: "wg0", absent: true, plan: reconcile.PlanResult{Ops: ops}}},
		daemonEffects: planDaemonEffects(desired, nil),
		links:         linkObservation{stages: []linkStage{{name: "wg0", launchIndex: true, effects: effects}}},
		firewall:      firewallObservation{cleanupInventoryObserved: true, beforeFinishObserved: true, stages: []firewallStage{{name: "outer_prepare"}, {name: "client_remove", target: "wg0"}, {name: "finish"}}},
		routing:       routingObservation{stages: []routingStage{{name: "wg0"}}},
		hop:           hopObservation{complete: true},
		storeEffect:   storeEffect{path: "/state/state.json", directoryMode: 0700, fileMode: 0600},
	}
	e.sequence = buildFrozenSequence(e)
	expected := []struct {
		kind          frozenKind
		target, stage string
	}{
		{frozenFirewall, "", "outer_prepare"}, {frozenDaemon, "wg0", "ensure"},
		{frozenLink, "wg0", "ensure"}, {frozenUAPI, "wg0", "apply"},
		{frozenFirewall, "wg0", "client_remove"}, {frozenRouting, "wg0", "ensure"},
		{frozenHop, "", "apply"}, {frozenFirewall, "", "finish"}, {frozenStore, "", "save"},
	}
	encoded, err := json.Marshal(reviewedOperations(e))
	if err != nil {
		t.Fatal(err)
	}
	var reviewed []struct {
		Kind            string                `json:"kind"`
		Target          string                `json:"target"`
		Stage           string                `json:"stage"`
		Daemon          *ReviewedDaemon       `json:"daemon"`
		Link            []netsetup.LinkEffect `json:"link"`
		LinkIndexSource string                `json:"link_index_source"`
		UAPI            *ReviewedUAPI         `json:"uapi"`
		Store           *ReviewedStore        `json:"store"`
	}
	if err := json.Unmarshal(encoded, &reviewed); err != nil {
		t.Fatal(err)
	}
	if len(e.sequence) != len(expected) || len(reviewed) != len(expected) {
		t.Fatalf("unexpected sequence lengths: %d %d", len(e.sequence), len(reviewed))
	}
	for i, want := range expected {
		op, got := e.sequence[i], reviewed[i]
		if op.kind != want.kind || op.target != want.target || op.stage != want.stage || got.Kind != string(op.kind) || got.Target != op.target || got.Stage != op.stage {
			t.Fatalf("sequence mismatch at %d: %+v", i, got)
		}
	}
	if e.sequence[1].launch == nil || reviewed[1].Daemon == nil || reviewed[1].Daemon.Action != "launch_create" {
		t.Fatal("launch not projected")
	}
	gotLink, err := json.Marshal(reviewed[2].Link)
	if err != nil {
		t.Fatal(err)
	}
	wantLink, err := json.Marshal(*e.sequence[2].link)
	if err != nil {
		t.Fatal(err)
	}
	if reviewed[2].LinkIndexSource != "launch_receipt" || string(gotLink) != string(wantLink) {
		t.Fatal("link payload or launch dependency mismatch")
	}
	if reviewed[3].UAPI == nil || reviewed[3].UAPI.Fields["private_key"] != "[set redacted]" || reviewed[3].UAPI.Fields["listen_port"] != (*e.sequence[3].uapi).Fields["listen_port"] {
		t.Fatal("UAPI projection mismatch")
	}
	if reviewed[8].Store == nil || reviewed[8].Store.Path != e.sequence[8].store.path {
		t.Fatal("store projection mismatch")
	}
	if e.sequence[1].reason != "" {
		t.Fatal("absent launch remains blocked")
	}
}

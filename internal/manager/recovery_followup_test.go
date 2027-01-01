package manager

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/store"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

func TestBootClearsUncommittedHopRules(t *testing.T) {
	storage := &bootRaceStore{value: state.State{Revision: 1}, fail: true}
	rules := &issue38Hop{}
	before := &Manager{Store: storage, Hop: rules}
	candidate := state.State{Revision: 2, Hop: &state.Hop{WANInterface: "eth0", HopIP: "192.0.2.1", Routes: []state.HopRoute{{ListenPort: 1234, BackendIP: "192.0.2.2", BackendPort: 1234}}}}
	if err := before.ApplyRevision(candidate); err == nil || !rules.rule {
		t.Fatalf("failed apply: err=%v rule=%t", err, rules.rule)
	}
	after := &Manager{Store: storage, Hop: rules}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := after.Boot(ctx, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, rev, verified := after.StateSnapshot(); rev != 1 || !verified || rules.rule {
		t.Fatalf("rev=%d verified=%t rule=%t", rev, verified, rules.rule)
	}
}

type ignoredListenPort struct{ *bindDevice }

func (d ignoredListenPort) Set(ops uapi.Ops) error {
	port := d.live.Fields["listen_port"]
	err := d.bindDevice.Set(ops)
	d.live.Fields["listen_port"] = port
	return err
}

func TestOrdinaryApplyRejectsSuccessfulSetWithWrongPort(t *testing.T) {
	m, _, dev, _ := bindManager()
	m.Device = func(string) uapi.Device { return ignoredListenPort{dev} }
	v := bindState("")
	v.Revision = 42
	if err := m.ApplyRevision(v); err == nil || !strings.Contains(err.Error(), "listen_port readback") {
		t.Fatalf("apply: %v", err)
	}
	if _, rev, verified := m.StateSnapshot(); rev == 42 || verified {
		t.Fatalf("rev=%d verified=%t", rev, verified)
	}
}

type exitAtSave struct {
	*bindSupervisor
	storage store.Store
}

func (s exitAtSave) LifecycleSnapshot(string) daemon.LifecycleSnapshot {
	if _, err := s.storage.Load(); err == nil {
		return daemon.LifecycleSnapshot{ExitGeneration: 1}
	}
	return daemon.LifecycleSnapshot{Present: true, Running: true, Ready: true, ProcessGeneration: 1}
}

func TestReviewedSaveRejectsExitBeforeReportingSuccess(t *testing.T) {
	m, base, dev, _ := bindManager()
	storage := store.Store{Dir: t.TempDir()}
	m.Daemons = exitAtSave{base, storage}
	dev.live.Fields = map[string]string{"listen_port": "51820"}
	desired := bindState("")
	desired.Revision = 42
	content, err := json.Marshal(desired)
	if err != nil {
		t.Fatal(err)
	}
	if err := createFrozenMarker(storage.Dir); err != nil {
		t.Fatal(err)
	}
	runner := &checkedFrozenRunner{manager: m, envelope: planEnvelope{desired: desired}, devices: map[string]uapi.Device{"wg0": dev}, fileStore: FileStore{Store: storage}}
	err = runner.run(frozenOperation{kind: frozenStore, store: &storeEffect{content: content}}, nil)
	if err == nil || !strings.Contains(err.Error(), "changed while saving") {
		t.Fatalf("reviewed save: %v", err)
	}
	if saved, err := storage.Load(); err != nil || saved.Revision != desired.Revision {
		t.Fatalf("save not committed: %+v %v", saved, err)
	}
}

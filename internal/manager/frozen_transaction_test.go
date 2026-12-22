package manager

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/store"
)

func TestFrozenExecutorTransaction(t *testing.T) {
	for _, action := range []string{"collision", "run", "save", "success"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			script := filepath.Join(dir, "firewall")
			body := `#!/bin/sh
count=0
[ ! -f "$DIR/count" ] || read count < "$DIR/count"
count=$((count + 1))
echo "$count" > "$DIR/count"
if [ "$ACTION" = collision ] && [ "$count" = 3 ]; then echo external > "$DIR/.frozen-uncertain"; fi
if [ "$count" -gt 3 ] && [ ! -f "$DIR/.frozen-uncertain" ]; then exit 91; fi
if [ "$ACTION" = run ] && [ "$count" = 4 ]; then exit 92; fi
if [ "$ACTION" = save ] && [ "$count" = 9 ]; then mkdir "$DIR/state.json"; fi
if [ "$3" = nat ]; then echo "-P PREROUTING ACCEPT"; echo "-P POSTROUTING ACCEPT"; else echo "-P FORWARD ACCEPT"; fi
echo "-P INPUT ACCEPT"; echo "-P OUTPUT ACCEPT"
exit 0
`
			if err := os.WriteFile(script, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DIR", dir)
			t.Setenv("ACTION", "setup")
			firewall := netsetup.IPTables{Path: script, IPv6Path: script}
			initial, err := firewall.FirewallSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, "count")); err != nil {
				t.Fatal(err)
			}
			t.Setenv("ACTION", action)
			m := &Manager{Store: FileStore{Store: store.Store{Dir: dir}}, Firewall: firewall, runtimeVerified: true, applyVerified: true}
			desired := state.State{Revision: 7}
			persisted, err := m.Store.(FileStore).snapshot()
			if err != nil {
				t.Fatal(err)
			}
			effect, err := planStoreEffect(desired, persisted, dir)
			if err != nil {
				t.Fatal(err)
			}
			e := planEnvelope{desired: desired, desiredChecksum: desired.Checksum(), lifecycle: lifecycleSnapshot{persisted: persisted}, storeEffect: effect, authoritative: true, domains: []planDomain{{domain: "store", complete: true}}, hop: hopObservation{complete: true}, firewall: firewallObservation{initial: initial, simulated: initial, cleanupInventoryObserved: true, stages: []firewallStage{{name: "outer_prepare"}, {name: "finish"}}}}
			e.sequence = buildFrozenSequence(e)
			err = m.executeFrozen(e, m.planVersion())
			if action == "success" {
				if err != nil {
					t.Fatalf("execute: %v", err)
				}
				saved, err := m.Store.(FileStore).Store.Load()
				if err != nil || saved.Checksum() != desired.Checksum() {
					t.Fatalf("saved state: %v", err)
				}
				if !m.applyVerified || !m.runtimeVerified {
					t.Fatal("success did not publish verification")
				}
			} else {
				if err == nil {
					t.Fatal("expected execution failure")
				}
				if action == "collision" && !strings.Contains(err.Error(), "cannot persist execution marker") {
					t.Fatalf("wrong error: %v", err)
				}
				if action == "run" && !strings.Contains(err.Error(), "firewall postcondition changed") {
					t.Fatalf("wrong run error: %v", err)
				}
				if action == "save" && !strings.Contains(err.Error(), "state.json") {
					t.Fatalf("wrong save error: %v", err)
				}
				if !m.frozenPartial {
					t.Fatal("failure did not latch uncertainty")
				}
				if action == "collision" && (!m.applyVerified || !m.runtimeVerified) {
					t.Fatal("marker failure changed verification")
				}
				if action != "collision" && (m.applyVerified || m.runtimeVerified) {
					t.Fatal("uncertain failure retained verification")
				}
			}
			marker, err := os.ReadFile(filepath.Join(dir, frozenMarkerName))
			if action != "success" && err != nil {
				t.Fatalf("marker missing: %v", err)
			}
			if action == "success" && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("marker remains: %v", err)
			}
			if action == "collision" && string(marker) != "external\n" {
				t.Fatalf("external marker overwritten: %q", marker)
			}
			if action == "collision" || action == "run" {
				if _, err := os.Stat(filepath.Join(dir, "state.json")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected save: %v", err)
				}
			}
		})
	}
}

func TestFrozenVerificationFailurePreservesMarker(t *testing.T) {
	dir := t.TempDir()
	if err := createFrozenMarker(dir); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Store: FileStore{Store: store.Store{Dir: dir}}}
	runner := &checkedFrozenRunner{manager: m, envelope: planEnvelope{desired: state.State{Interfaces: []state.Interface{{Name: "wg0"}}}}, fileStore: m.Store.(FileStore)}
	err := runner.run(frozenOperation{kind: frozenStore, store: &storeEffect{}}, nil)
	if err == nil || !strings.Contains(err.Error(), "runtime process evidence unavailable") {
		t.Fatalf("verification: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, frozenMarkerName)); err != nil {
		t.Fatalf("marker missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected save: %v", err)
	}
}

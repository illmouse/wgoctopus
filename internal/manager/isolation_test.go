package manager

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
)

type isolationFirewall struct {
	events *[]string
	fail   bool
}

func (f isolationFirewall) Prepare([]netsetup.FirewallSpec) error {
	*f.events = append(*f.events, "prepare")
	if f.fail {
		return errors.New("prepare failed")
	}
	return nil
}
func (f isolationFirewall) Finish([]netsetup.FirewallSpec) error {
	*f.events = append(*f.events, "finish")
	return nil
}
func (f isolationFirewall) Ensure(netsetup.FirewallSpec) error { return nil }
func (f isolationFirewall) Remove(string) error                { return nil }

type isolationDaemons struct{ events *[]string }

func (d isolationDaemons) Start(context.Context, string) error {
	*d.events = append(*d.events, "start")
	return errors.New("start failed")
}
func (isolationDaemons) Stop(string) error         { return nil }
func (isolationDaemons) StopAll() error            { return nil }
func (isolationDaemons) Names() []string           { return nil }
func (isolationDaemons) Restarts(string) uint64    { return 0 }
func (isolationDaemons) SetOnRestart(func(string)) {}

func TestIsolationBeforeDaemonAndNoPruneOnFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		var events []string
		m := Manager{Firewall: isolationFirewall{&events, fail}, Daemons: isolationDaemons{&events}}
		s := state.State{Interfaces: []state.Interface{{Name: "public", Address: "10.10.0.1/24", ListenPort: 51820, PrivateKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Obfuscation: state.Obfuscation{H1: "1", H2: "2", H3: "3", H4: "4"}}}}
		if err := m.Apply(s, false); err == nil {
			t.Fatal("expected failure")
		}
		want := []string{"prepare", "start"}
		if fail {
			want = want[:1]
		}
		if !reflect.DeepEqual(events, want) {
			t.Fatalf("events=%v want=%v", events, want)
		}
	}
}

func TestEmptyStateReconcilesGlobalIsolation(t *testing.T) {
	var events []string
	m := Manager{Firewall: isolationFirewall{events: &events}}
	if err := m.Apply(state.State{}, false); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(events, []string{"prepare", "finish"}) {
		t.Fatal(events)
	}
}

type ownedIsolationFirewall struct{ isolationFirewall }

func (ownedIsolationFirewall) OwnedInterfaces() ([]string, error) { return []string{"public"}, nil }

type isolationLinks struct {
	events *[]string
	fail   bool
}

func (isolationLinks) EnsureUp(string, string, int) error { return nil }
func (l isolationLinks) Delete(string) error {
	*l.events = append(*l.events, "delete")
	if l.fail {
		return errors.New("delete failed")
	}
	return nil
}
func (l isolationLinks) Exists(string) (bool, error) {
	*l.events = append(*l.events, "observe")
	return l.fail, nil
}
func (isolationLinks) DefaultRouteInterface() (string, error) { return "eth0", nil }

func TestStaleFirewallOwnershipDoesNotAuthorizeLinkDeletion(t *testing.T) {
	for _, occupied := range []bool{false, true} {
		var events []string
		m := Manager{Firewall: ownedIsolationFirewall{isolationFirewall{events: &events}}, Daemons: isolationDaemons{&events}, Links: isolationLinks{&events, occupied}}
		err := m.Apply(state.State{}, false)
		if (err != nil) != occupied {
			t.Fatal(err)
		}
		want := []string{"prepare", "observe", "finish"}
		if occupied {
			want = want[:2]
		}
		if !reflect.DeepEqual(events, want) {
			t.Fatalf("events=%v want=%v", events, want)
		}
	}
}

func TestOwnedIsolationRequiresCleanupDependencies(t *testing.T) {
	var events []string
	m := Manager{Firewall: ownedIsolationFirewall{isolationFirewall{events: &events}}}
	if err := m.Apply(state.State{}, false); err == nil {
		t.Fatal("cleanup with missing dependencies succeeds")
	}
	if len(events) != 0 {
		t.Fatal(events)
	}
}

package manager

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/store"
)

type uncommittedFirewall struct {
	events *[]string
	fail   bool
}

func (f *uncommittedFirewall) OwnedInterfaces() ([]string, error) {
	*f.events = append(*f.events, "inventory")
	return []string{"wg0"}, nil
}
func (f *uncommittedFirewall) Ensure(netsetup.FirewallSpec) error { return nil }
func (f *uncommittedFirewall) Remove(string) error {
	*f.events = append(*f.events, "remove")
	if f.fail {
		f.fail = false
		return errors.New("injected")
	}
	return nil
}
func (f *uncommittedFirewall) Prepare([]netsetup.FirewallSpec) error {
	*f.events = append(*f.events, "prepare")
	return nil
}
func (f *uncommittedFirewall) Finish([]netsetup.FirewallSpec) error {
	*f.events = append(*f.events, "finish")
	return nil
}

func TestUncommittedBootCleanupRetryAndFrozenMarker(t *testing.T) {
	var events []string
	f := &uncommittedFirewall{events: &events, fail: true}
	m := &Manager{Store: &bootRaceStore{noFound: true}, Firewall: f, Links: isolationLinks{events: &events}}
	if err := m.Boot(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(events, []string{"inventory", "observe", "remove", "inventory", "observe", "remove", "finish"}) {
		t.Fatal(events)
	}
	dir := t.TempDir()
	if err := createFrozenMarker(dir); err != nil {
		t.Fatal(err)
	}
	events = nil
	frozen := &Manager{Store: FileStore{Store: store.Store{Dir: dir}}, Firewall: f, Links: isolationLinks{events: &events}}
	if err := frozen.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(events, []string{"inventory", "observe", "remove", "finish"}) {
		t.Fatal(events)
	}
	if _, err := os.Stat(filepath.Join(dir, frozenMarkerName)); !os.IsNotExist(err) {
		t.Fatalf("marker: %v", err)
	}
}

func TestUncommittedBootCleanupCancellation(t *testing.T) {
	var events []string
	f := &uncommittedFirewall{events: &events, fail: true}
	waiting := make(chan struct{})
	m := &Manager{Store: &bootRaceStore{noFound: true}, Firewall: f, Links: isolationLinks{events: &events}, After: func(time.Duration) <-chan time.Time { close(waiting); return make(chan time.Time) }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Boot(ctx, time.Hour) }()
	waitBootSignal(t, waiting)
	cancel()
	if err := waitBootResult(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

package manager

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/state"
)

type readinessLinks struct {
	missing map[string]bool
	err     error
	deleted []string
}

func (*readinessLinks) EnsureUp(string, string, int) error     { return nil }
func (l *readinessLinks) Delete(n string) error                { l.deleted = append(l.deleted, n); return nil }
func (l *readinessLinks) Exists(n string) (bool, error)        { return !l.missing[n], l.err }
func (*readinessLinks) DefaultRouteInterface() (string, error) { return "eth0", nil }

type linkOnly struct{ l *readinessLinks }

func (l linkOnly) EnsureUp(n, a string, m int) error      { return l.l.EnsureUp(n, a, m) }
func (l linkOnly) Delete(n string) error                  { return l.l.Delete(n) }
func (l linkOnly) Exists(n string) (bool, error)          { return l.l.Exists(n) }
func (l linkOnly) DefaultRouteInterface() (string, error) { return l.l.DefaultRouteInterface() }

func TestReadinessUnrelatedAndDesiredLinks(t *testing.T) {
	m, _, _ := readinessFixture(t)
	links := &readinessLinks{missing: map[string]bool{}}
	m.Links = linkOnly{links}
	if exists, _ := links.Exists("foreign0"); !exists {
		t.Fatal("fixture missing foreign link")
	}
	if !m.Ready() || len(links.deleted) != 0 {
		t.Fatal("unrelated link affected readiness or was deleted")
	}
	links.missing["wg0"] = true
	if m.Ready() {
		t.Fatal("ready with missing desired link")
	}
	delete(links.missing, "wg0")
	links.err = errors.New("link observation failed")
	if m.Ready() {
		t.Fatal("ready with link observation error")
	}
	links.err = nil
	if !m.Ready() {
		t.Fatal("not ready after link restored")
	}
}

func readinessFixture(t *testing.T) (*Manager, *bootRaceStore, *evidenceSupervisor) {
	t.Helper()
	m, base, _, _ := bindManager()
	sup := &evidenceSupervisor{bindSupervisor: base, snapshot: daemon.LifecycleSnapshot{Present: true, Running: true, Ready: true, ProcessGeneration: 1}}
	m.Daemons = sup
	m.Links = &readinessLinks{}
	s := &bootRaceStore{value: bindState("192.0.2.1")}
	m.Store = s
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if !m.Ready() {
		t.Fatal("expected initial readiness")
	}
	return m, s, sup
}

func TestReadinessMissingStateRequiresReconcile(t *testing.T) {
	m, s, _ := readinessFixture(t)
	s.noFound = true
	if m.Ready() {
		t.Fatal("ready with missing state")
	}
	s.noFound = false
	if m.Ready() {
		t.Fatal("ready after state returned without reconcile")
	}
	m.mu.Lock()
	err := m.reconcilePersistedLocked(context.Background())
	m.mu.Unlock()
	if err != nil || !m.Ready() {
		t.Fatalf("reconcile: %v", err)
	}
}

func TestReadinessExistingEmptyState(t *testing.T) {
	m := &Manager{Store: &bootRaceStore{value: state.State{Revision: 7}}}
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if !m.Ready() {
		t.Fatal("saved empty state should be ready after boot")
	}
}

func TestReadinessEmptyAfterApply(t *testing.T) {
	m := &Manager{Store: &bootRaceStore{value: state.State{Revision: 7}}}
	if err := m.Boot(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(state.State{Revision: 10}, true); err != nil {
		t.Fatal(err)
	}
	if !m.Ready() {
		t.Fatal("not ready after applying persisted empty state")
	}
}

func TestReadinessChecksumMismatch(t *testing.T) {
	m, s, _ := readinessFixture(t)
	s.value.Interfaces = append([]state.Interface(nil), s.value.Interfaces...)
	s.value.Interfaces[0].Address = "10.20.0.1/24"
	if m.Ready() {
		t.Fatal("ready with changed persisted checksum")
	}
}

func TestReadinessLostProcessEvidence(t *testing.T) {
	m, _, sup := readinessFixture(t)
	sup.snapshot.Running = false
	if m.Ready() {
		t.Fatal("ready after process disappeared")
	}
	sup.snapshot.Running = true
	sup.snapshot.ProcessGeneration++
	if m.Ready() {
		t.Fatal("ready with replacement process generation")
	}
}

func TestReadinessBootSuperseded(t *testing.T) {
	m, _, _, _ := bindManager()
	s := &bootRaceStore{value: bindState("192.0.2.1")}
	m.Store = s
	m.Firewall = &issue38Inventory{err: errors.New("boot failure")}
	waiting := make(chan struct{})
	m.After = func(time.Duration) <-chan time.Time { close(waiting); return make(chan time.Time) }
	done := make(chan error, 1)
	go func() { done <- m.Boot(context.Background(), time.Hour) }()
	waitBootSignal(t, waiting)
	s.failAfterWrite = true
	v := bindState("192.0.2.1")
	v.Revision = 43
	applyErr := m.Apply(v, true)
	if applyErr == nil {
		t.Fatal("expected failed apply")
	}
	if err := waitBootResult(t, done); !errors.Is(err, ErrBootSuperseded) || !errors.Is(err, applyErr) {
		t.Fatalf("boot: %v", err)
	}
	if m.Ready() {
		t.Fatal("ready after failed superseding mutation")
	}
}

type readinessBarrierStore struct {
	*bootRaceStore
	entered, release chan struct{}
}

func (s *readinessBarrierStore) Save(v state.State) error {
	close(s.entered)
	<-s.release
	return s.bootRaceStore.Save(v)
}

func TestReadinessSerializesWithMutation(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failed-save"}[fail], func(t *testing.T) {
			m, store, _ := readinessFixture(t)
			store.failAfterWrite = fail
			s := &readinessBarrierStore{bootRaceStore: store, entered: make(chan struct{}), release: make(chan struct{})}
			m.Store = s
			v := store.value
			v.Revision++
			applied := make(chan error, 1)
			go func() { applied <- m.Apply(v, true) }()
			waitBootSignal(t, s.entered)
			ready := make(chan bool, 1)
			go func() { ready <- m.Ready() }()
			deadline := time.Now().Add(5 * time.Second)
			for {
				buf := make([]byte, 1<<20)
				n := runtime.Stack(buf, true)
				blocked := false
				for _, stack := range strings.Split(string(buf[:n]), "\n\n") {
					if strings.Contains(stack, "[sync.Mutex.Lock]") && strings.Contains(stack, "(*Manager).Ready(") {
						blocked = true
						break
					}
				}
				if blocked {
					break
				}
				select {
				case <-ready:
					t.Fatal("readiness returned during mutation")
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("Ready did not block on mutation mutex")
				}
				runtime.Gosched()
			}
			select {
			case <-ready:
				t.Fatal("readiness returned before mutation completed")
			default:
			}
			close(s.release)
			if err := waitBootResult(t, applied); (err != nil) != fail {
				t.Fatalf("apply error: %v", err)
			}
			select {
			case got := <-ready:
				if got == fail {
					t.Fatalf("readiness %v after mutation, failed save %v", got, fail)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("readiness blocked")
			}
			if _, revision, _ := m.StateSnapshot(); !fail && revision != int64(v.Revision) {
				t.Fatalf("revision = %d", revision)
			}
		})
	}
}

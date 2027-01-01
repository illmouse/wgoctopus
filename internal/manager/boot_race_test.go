package manager

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/state"
)

type bootRaceStore struct {
	mu               sync.Mutex
	value            state.State
	entered, release chan struct{}
	noFound          bool
	loadErr          error
	fail             bool
	failAfterWrite   bool
	saves            int
}

func (s *bootRaceStore) Load() (state.State, bool, error) {
	s.mu.Lock()
	snapshot := s.value
	s.mu.Unlock()
	if s.entered != nil {
		close(s.entered)
		select {
		case <-s.release:
		case <-time.After(5 * time.Second):
			return state.State{}, false, errors.New("load barrier timed out")
		}
	}
	return snapshot, !s.noFound, s.loadErr
}
func (s *bootRaceStore) Save(v state.State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		s.fail = false
		return errors.New("injected save failure")
	}
	s.value = v
	s.saves++
	if s.failAfterWrite {
		s.failAfterWrite = false
		return errors.New("injected failure after write")
	}
	return nil
}

func waitBootSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for barrier")
	}
}

func waitBootResult(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for boot")
		return nil
	}
}

func TestBootDoesNotOverwriteFailedApply(t *testing.T) {
	m, _, _, _ := bindManager()
	old := bindState("192.0.2.1")
	newer := bindState("192.0.2.1")
	newer.Revision = 43
	s := &bootRaceStore{value: old, entered: make(chan struct{}), release: make(chan struct{}), failAfterWrite: true}
	m.Store = s
	done := make(chan error, 1)
	go func() { done <- m.Boot(context.Background(), time.Hour) }()
	waitBootSignal(t, s.entered)
	if err := m.Apply(newer, true); err == nil {
		t.Fatal("expected failed save")
	}
	close(s.release)
	if err := waitBootResult(t, done); err == nil {
		t.Fatal("boot must report uncertain apply")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saves != 1 || s.value.Checksum() != newer.Checksum() {
		t.Fatal("boot overwrote uncertain state")
	}
}

func TestBootDoesNotPublishAfterFrozenPartial(t *testing.T) {
	m, _, _, _ := bindManager()
	old := bindState("192.0.2.1")
	s := &bootRaceStore{value: old, entered: make(chan struct{}), release: make(chan struct{})}
	m.Store = s
	done := make(chan error, 1)
	go func() { done <- m.Boot(context.Background(), time.Hour) }()
	waitBootSignal(t, s.entered)
	m.mu.Lock()
	m.frozenPartial = true
	m.mu.Unlock()
	close(s.release)
	if err := waitBootResult(t, done); err == nil {
		t.Fatal("expected recovery error")
	}
	_, revision, _ := m.StateSnapshot()
	if revision != 0 {
		t.Fatalf("boot published revision %d", revision)
	}
}

func TestBootSupersededByApply(t *testing.T) {
	for _, window := range []string{"load", "retry"} {
		t.Run(window, func(t *testing.T) {
			m, _, _, _ := bindManager()
			old := bindState("192.0.2.1")
			old.Revision = 42
			newer := bindState("192.0.2.1")
			newer.Revision = 43
			s := &bootRaceStore{value: old}
			waiting := make(chan struct{})
			retry := make(chan time.Time)
			if window == "load" {
				s.entered = make(chan struct{})
				s.release = make(chan struct{})
			} else {
				m.Firewall = &issue38Inventory{err: errors.New("injected boot failure")}
				m.After = func(time.Duration) <-chan time.Time { close(waiting); return retry }
			}
			m.Store = s
			done := make(chan error, 1)
			go func() { done <- m.Boot(context.Background(), time.Hour) }()
			if window == "load" {
				waitBootSignal(t, s.entered)
			} else {
				waitBootSignal(t, waiting)
			}
			if err := m.Apply(newer, true); err != nil {
				t.Fatal(err)
			}
			if window == "load" {
				close(s.release)
			}
			if err := waitBootResult(t, done); err != nil {
				t.Fatal(err)
			}
			got, rev, verified := m.StateSnapshot()
			if rev != 43 || got.Checksum() != newer.Checksum() || !verified || m.Checksum() != newer.Checksum() {
				t.Fatalf("snapshot: revision=%d verified=%v state=%+v", rev, verified, got)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.saves != 1 || s.value.Checksum() != newer.Checksum() {
				t.Fatalf("store overwritten: saves=%d state=%+v", s.saves, s.value)
			}
		})
	}
}

func TestBootRetryStopsAfterFailedApply(t *testing.T) {
	m, _, _, _ := bindManager()
	old := bindState("192.0.2.1")
	newer := old
	newer.Revision = 43
	s := &bootRaceStore{value: old}
	m.Firewall = &issue38Inventory{err: errors.New("injected boot failure")}
	m.Store = s
	waiting := make(chan struct{})
	m.After = func(time.Duration) <-chan time.Time { close(waiting); return make(chan time.Time) }
	done := make(chan error, 1)
	go func() { done <- m.Boot(context.Background(), time.Hour) }()
	waitBootSignal(t, waiting)
	s.mu.Lock()
	s.failAfterWrite = true
	s.mu.Unlock()
	applyErr := m.Apply(newer, true)
	if applyErr == nil {
		t.Fatal("expected failed apply")
	}
	err := waitBootResult(t, done)
	if !errors.Is(err, ErrBootSuperseded) || !errors.Is(err, applyErr) {
		t.Fatalf("boot outcome: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saves != 1 || s.value.Checksum() != newer.Checksum() {
		t.Fatal("boot overwrote uncertain state")
	}
	_, _, verified := m.StateSnapshot()
	if verified {
		t.Fatal("failed apply reported verified")
	}
}

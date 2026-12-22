package manager

import (
	"context"
	"github.com/illmouse/wgoctopus/internal/state"
	"testing"
	"time"
)

type blockedLoadStore struct {
	entered, release chan struct{}
	value            state.State
	saves            int
}

func (s *blockedLoadStore) Load() (state.State, bool, error) {
	close(s.entered)
	<-s.release
	return s.value, true, nil
}
func (s *blockedLoadStore) Save(v state.State) error { s.saves++; s.value = v; return nil }
func TestRuntimeVerifiedWhileBootLoadBlocked(t *testing.T) {
	m, _, _, _ := bindManager()
	v := bindState("192.0.2.1")
	v.Revision = 42
	store := &blockedLoadStore{entered: make(chan struct{}), release: make(chan struct{}), value: v}
	m.Store = store
	done := make(chan error, 1)
	go func() { done <- m.Boot(context.Background(), time.Hour) }()
	<-store.entered
	got, revision, verified := m.StateSnapshot()
	if verified || revision != 0 || got.Revision != 0 || store.saves != 0 {
		t.Fatalf("startup snapshot: %+v %d %v saves=%d", got, revision, verified, store.saves)
	}
	close(store.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_, revision, verified = m.StateSnapshot()
	if !verified || revision != 42 || store.saves != 1 {
		t.Fatalf("completed boot: %d %v saves=%d", revision, verified, store.saves)
	}
}

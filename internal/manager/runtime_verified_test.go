package manager

import (
	"context"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/state"
)

type persistedRuntimeStore struct{ value state.State }

func (s *persistedRuntimeStore) Load() (state.State, bool, error) { return s.value, true, nil }
func (s *persistedRuntimeStore) Save(v state.State) error         { s.value = v; return nil }

func TestRuntimeVerifiedBootAndRestart(t *testing.T) {
	m, _, d, _ := bindManager()
	v := bindState("192.0.2.1")
	v.Revision = 42
	m.Store = &persistedRuntimeStore{value: v}
	_, _, verified := m.StateSnapshot()
	if verified {
		t.Fatal("new manager verified")
	}
	d.override = true
	d.readback = "192.0.2.2"
	waiting := make(chan struct{})
	m.After = func(time.Duration) <-chan time.Time { close(waiting); return make(chan time.Time) }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Boot(ctx, time.Hour) }()
	<-waiting
	got, revision, verified := m.StateSnapshot()
	if revision != 42 || got.Revision != 42 || verified {
		t.Fatalf("failed boot snapshot: %d %d %v", got.Revision, revision, verified)
	}
	cancel()
	<-done
	d.override = false
	if err := m.Boot(context.Background(), time.Hour); err != nil {
		t.Fatal(err)
	}
	_, _, verified = m.StateSnapshot()
	if !verified {
		t.Fatal("restore not verified")
	}
	m.onDaemonExit("wg0")
	_, _, verified = m.StateSnapshot()
	if verified {
		t.Fatal("exit left verified")
	}
	d.override = true
	d.readback = "192.0.2.2"
	m.OnRestart("wg0")
	_, _, verified = m.StateSnapshot()
	if verified {
		t.Fatal("failed restart verified")
	}
	d.override = false
	if err := m.Apply(v, true); err != nil {
		t.Fatal(err)
	}
	m.onDaemonExit("wg0")
	m.OnRestart("wg0")
	_, _, verified = m.StateSnapshot()
	if !verified {
		t.Fatal("successful restart not verified")
	}
}

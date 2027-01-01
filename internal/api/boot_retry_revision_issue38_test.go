package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
)

type bootRevisionStore struct {
	value state.State
	saves int
}

func (s *bootRevisionStore) Load() (state.State, bool, error) { return s.value, true, nil }
func (s *bootRevisionStore) Save(v state.State) error         { s.saves++; s.value = v; return nil }

type bootRevisionFirewall struct{ fail bool }

func (f *bootRevisionFirewall) OwnedInterfaces() ([]string, error) {
	if f.fail {
		f.fail = false
		return nil, errors.New("temporary")
	}
	return nil, nil
}
func (*bootRevisionFirewall) Ensure(netsetup.FirewallSpec) error { return nil }
func (*bootRevisionFirewall) Remove(string) error                { return nil }

func TestBootRetryGETPersistedRevision(t *testing.T) {
	s := &bootRevisionStore{value: state.State{Revision: 12}}
	waiting := make(chan struct{})
	retry := make(chan time.Time)
	m := &manager.Manager{Store: s, Firewall: &bootRevisionFirewall{fail: true}, After: func(time.Duration) <-chan time.Time { close(waiting); return retry }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Boot(ctx, time.Hour) }()
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("boot did not retry")
	}
	h := (&Server{Token: "secret", Applier: m}).Handler()
	check := func(wantVerified bool) {
		t.Helper()
		w := issue38Request(h, http.MethodGet, state.State{})
		var got struct {
			Revision uint64      `json:"revision"`
			State    state.State `json:"state"`
			Verified bool        `json:"runtime_verified"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusOK || got.Revision != 12 || got.State.Revision != 12 || got.Verified != wantVerified {
			t.Fatalf("response: %s", w.Body.String())
		}
	}
	check(false)
	retry <- time.Now()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("boot did not finish")
	}
	check(true)
	if s.saves != 0 {
		t.Fatalf("boot wrote %d revisions", s.saves)
	}
}

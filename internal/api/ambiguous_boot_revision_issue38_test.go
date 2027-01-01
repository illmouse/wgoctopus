package api

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/state"
	"net/http"
	"testing"
	"time"
)

type ambiguousBootStore struct {
	value state.State
	fail  bool
}

func (s *ambiguousBootStore) Load() (state.State, bool, error) { return s.value, true, nil }
func (s *ambiguousBootStore) Save(v state.State) error {
	s.value = v
	if s.fail {
		return errors.New("save failed after write")
	}
	return nil
}

func TestGETDoesNotPublishAmbiguousSaveDuringBoot(t *testing.T) {
	s := &ambiguousBootStore{value: state.State{Revision: 1}, fail: true}
	waiting := make(chan struct{})
	retry := make(chan time.Time)
	m := &manager.Manager{Store: s, After: func(time.Duration) <-chan time.Time { close(waiting); return retry }}
	if err := m.ApplyRevision(state.State{Revision: 2}); err == nil {
		t.Fatal("expected failed save")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Boot(ctx, time.Hour) }()
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("boot did not retry save")
	}
	h := (&Server{Token: "secret", Applier: m}).Handler()
	check := func(want uint64) {
		t.Helper()
		w := issue38Request(h, http.MethodGet, state.State{})
		var got struct {
			Revision uint64 `json:"revision"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || got.Revision != want {
			t.Fatalf("GET status=%d body=%s err=%v", w.Code, w.Body.String(), err)
		}
	}
	check(0)
	s.fail = false
	retry <- time.Now()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("boot did not finish")
	}
	check(2)
}

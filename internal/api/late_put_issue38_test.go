package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/state"
)

type latePutStore struct {
	entered, release chan struct{}
	saved            state.State
}

func (s *latePutStore) Load() (state.State, bool, error) {
	close(s.entered)
	<-s.release
	return s.saved, true, nil
}
func (s *latePutStore) Save(v state.State) error { s.saved = v; return nil }

func issue38Request(h http.Handler, method string, v state.State) *httptest.ResponseRecorder {
	body, _ := json.Marshal(v)
	r := httptest.NewRequest(method, "/v1/state", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The timed-out handler leaves the real manager blocked before revision admission.
func TestIssue38LatePutAfterTimeout(t *testing.T) {
	for _, rev := range []uint64{6, 7, 8} {
		t.Run(string(rune('0'+rev)), func(t *testing.T) {
			m := &manager.Manager{}
			initial := state.State{Revision: 7}
			if err := m.ApplyRevision(initial); err != nil {
				t.Fatal(err)
			}
			store := &latePutStore{entered: make(chan struct{}), release: make(chan struct{}), saved: initial}
			m.Store = store
			defer func() {
				select {
				case <-store.release:
				default:
					close(store.release)
				}
			}()
			h := (&Server{Token: "secret", Applier: m, ApplyTimeout: 20 * time.Millisecond}).Handler()
			result := make(chan *httptest.ResponseRecorder, 1)
			go func() { result <- issue38Request(h, http.MethodPut, state.State{Revision: rev}) }()
			if rev <= 7 {
				w := <-result
				if w.Code != http.StatusConflict {
					t.Fatalf("revision %d: status %d", rev, w.Code)
				}
				return
			}
			<-store.entered
			if w := <-result; w.Code != http.StatusGatewayTimeout {
				t.Fatalf("timeout status %d", w.Code)
			}
			w := issue38Request(h, http.MethodGet, state.State{})
			var got struct {
				Revision uint64 `json:"revision"`
				Verified bool   `json:"runtime_verified"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Revision != 7 || !got.Verified {
				t.Fatalf("expected old verified snapshot, got %s", w.Body.String())
			}
			close(store.release)
			deadline := time.After(time.Second)
			for {
				_, r, verified := m.StateSnapshot()
				if r == 8 && verified {
					break
				}
				select {
				case <-deadline:
					t.Fatal("late apply did not finish")
				default:
					time.Sleep(time.Millisecond)
				}
			}
		})
	}
}

// An agent cannot fence a request that has not reached it yet.
func TestIssue38PutArrivesAfterVerifiedGET(t *testing.T) {
	m := &manager.Manager{}
	if err := m.ApplyRevision(state.State{Revision: 7}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer((&Server{Token: "secret", Applier: m}).Handler())
	defer server.Close()
	request := func(method string, body []byte) *http.Response {
		t.Helper()
		r, err := http.NewRequest(method, server.URL+"/v1/state", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer secret")
		response, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	response := request(http.MethodGet, nil)
	var snapshot struct {
		Revision uint64 `json:"revision"`
		Verified bool   `json:"runtime_verified"`
	}
	if err := json.NewDecoder(response.Body).Decode(&snapshot); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if snapshot.Revision != 7 || !snapshot.Verified {
		t.Fatalf("snapshot: %+v", snapshot)
	}
	response = request(http.MethodPut, []byte(`{"revision":8,"interfaces":[]}`))
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT: %d", response.StatusCode)
	}
	_, revision, verified := m.StateSnapshot()
	if revision != 8 || !verified {
		t.Fatalf("final: %d %v", revision, verified)
	}
}

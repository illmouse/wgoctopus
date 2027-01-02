package api

import (
	"context"
	"github.com/illmouse/wgoctopus/internal/state"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTrialGate(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want bool
	}{
		{"commit", []byte{1}, true}, {"invalid", []byte{2}, false}, {"eof", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			g := &TrialGate{}
			done := make(chan struct{})
			go func() { g.Watch(context.Background(), r); close(done) }()
			if g.Allowed() {
				t.Fatal("gate starts open")
			}
			if len(tc.data) != 0 {
				if _, err := w.Write(tc.data); err != nil {
					t.Fatal(err)
				}
			}
			_ = w.Close()
			if tc.want {
				deadline := time.Now().Add(time.Second)
				for !g.Allowed() && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if !g.Allowed() {
					t.Fatal("commit not observed")
				}
				g.Stop()
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("watch did not stop")
			}
			if g.Allowed() {
				t.Fatal("unexpected gate state")
			}
			g.Stop()
			if g.Allowed() {
				t.Fatal("shutdown opened gate")
			}
		})
	}
}

func TestTrialGateCancellation(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	g := &TrialGate{}
	done := make(chan struct{})
	go func() { g.Watch(ctx, r); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watch blocked")
	}
	if g.Allowed() {
		t.Fatal("cancellation opened gate")
	}
}

func TestTrialGateBlocksMutationEndpoints(t *testing.T) {
	gate := &TrialGate{}
	server := (&Server{Token: "secret", DangerousEnabled: true, TrialGate: gate}).Handler()
	for _, tc := range []struct{ method, path string }{
		{http.MethodPut, "/v1/state"}, {http.MethodPost, "/v1/reviewed-execute"},
	} {
		request := httptest.NewRequest(tc.method, tc.path, nil)
		request.Header.Set("Authorization", "Bearer secret")
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: %d", tc.path, response.Code)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/state", nil)
	request.Header.Set("Authorization", "Bearer secret")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("read blocked: %d", response.Code)
	}
}

func TestGateStopWaitsForLateApply(t *testing.T) {
	g := &TrialGate{}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	go g.Watch(context.Background(), r)
	if _, err = w.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for !g.Allowed() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !g.Allowed() {
		t.Fatal("gate not open")
	}
	started, finish := make(chan struct{}), make(chan struct{})
	s := &Server{Token: "secret", TrialGate: g, ApplyTimeout: 10 * time.Millisecond, Apply: func(_ state.State, _ bool) error { close(started); <-finish; return nil }}
	req := httptest.NewRequest(http.MethodPut, "/v1/state", strings.NewReader(`{"revision":1}`))
	req.Header.Set("Authorization", "Bearer secret")
	result := make(chan int, 1)
	go func() { rec := httptest.NewRecorder(); s.Handler().ServeHTTP(rec, req); result <- rec.Code }()
	<-started
	if code := <-result; code != http.StatusGatewayTimeout {
		t.Fatalf("status %d", code)
	}
	stopped := make(chan struct{})
	go func() { g.Stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("stop did not wait")
	case <-time.After(20 * time.Millisecond):
	}
	close(finish)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stop blocked")
	}
}

func TestGateStopInterruptsPipe(t *testing.T) {
	g := &TrialGate{}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	done := make(chan struct{})
	go func() { g.Watch(context.Background(), r); close(done) }()
	g.Stop()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watcher stuck")
	}
}

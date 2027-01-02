package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

func waitRequestMutex(t *testing.T, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b := make([]byte, 1<<20)
		n := runtime.Stack(b, true)
		for _, stack := range bytes.Split(b[:n], []byte("\n\n")) {
			if (bytes.Contains(stack, []byte("[sync.Mutex.Lock]")) || bytes.Contains(stack, []byte("(*contextMutex).LockContext("))) && bytes.Contains(stack, []byte(name)) {
				return
			}
		}
		runtime.Gosched()
	}
	t.Fatal("handler did not queue on mutex")
}

func TestCanceledQueuedMutationsHaveNoEffects(t *testing.T) {
	for _, tc := range []struct{ method, path, body, handler string }{
		{"PUT", "/v1/state", `{"revision":1}`, "(*Server).state("},
		{"POST", "/v1/reviewed-execute", `{"plan_id":"` + strings.Repeat("a", 64) + `"}`, "(*Server).boundPlan("},
	} {
		t.Run(tc.path, func(t *testing.T) {
			p := &effectsPlanner{}
			s := &Server{Token: "secret", TrialGate: &TrialGate{open: true}, DangerousEnabled: true, Applier: p}
			s.applyMu.Lock()
			locked := true
			defer func() {
				if locked {
					s.applyMu.Unlock()
				}
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer secret")
			done := make(chan struct{})
			go func() { s.Handler().ServeHTTP(httptest.NewRecorder(), r); close(done) }()
			waitRequestMutex(t, tc.handler)
			cancel()
			effectsWait(t, done)
			s.applyMu.Unlock()
			locked = false
			if got := p.snapshot(); got != "" {
				t.Fatalf("unexpected effects: %s", got)
			}
		})
	}
}

type blockedRequestBody struct{ entered, release chan struct{} }

func (b *blockedRequestBody) Read([]byte) (int, error) {
	close(b.entered)
	<-b.release
	return 0, io.EOF
}

func TestReviewedBodyDoesNotHoldApplyMutex(t *testing.T) {
	for _, path := range []string{"/v1/reviewed-plan", "/v1/reviewed-execute"} {
		t.Run(path, func(t *testing.T) {
			p := &effectsPlanner{}
			s := &Server{Token: "secret", TrialGate: &TrialGate{open: true}, DangerousEnabled: true, Applier: p}
			b := &blockedRequestBody{make(chan struct{}), make(chan struct{})}
			done := effectsRequest(s.Handler(), http.MethodPost, path, b)
			defer func() { close(b.release); effectsWait(t, done) }()
			effectsWait(t, b.entered)
			apply := effectsRequest(s.Handler(), http.MethodPut, "/v1/state", strings.NewReader(`{"revision":1}`))
			if status := effectsWait(t, apply); status != http.StatusNoContent {
				t.Fatalf("apply status %d", status)
			}
			if got := p.snapshot(); got != "apply" {
				t.Fatalf("effects: %s", got)
			}
		})
	}
}

func TestCanceledDuringTrialAdmissionHasNoEffects(t *testing.T) {
	for _, tc := range []struct{ method, path, body, handler string }{
		{"PUT", "/v1/state", `{"revision":1}`, "(*Server).state("},
		{"POST", "/v1/reviewed-execute", `{"plan_id":"` + strings.Repeat("a", 64) + `"}`, "(*Server).boundPlan("},
	} {
		t.Run(tc.path, func(t *testing.T) {
			p := &effectsPlanner{}
			g := &TrialGate{open: true}
			s := &Server{Token: "secret", TrialGate: g, DangerousEnabled: true, Applier: p}
			s.applyMu.Lock()
			applyLocked := true
			defer func() {
				if applyLocked {
					s.applyMu.Unlock()
				}
			}()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer secret")
			done := make(chan struct{})
			go func() { s.Handler().ServeHTTP(httptest.NewRecorder(), r); close(done) }()
			waitRequestMutex(t, tc.handler)
			g.mu.Lock()
			gateLocked := true
			defer func() {
				if gateLocked {
					g.mu.Unlock()
				}
			}()
			s.applyMu.Unlock()
			applyLocked = false
			waitRequestMutex(t, "(*TrialGate).acquire(")
			cancel()
			g.mu.Unlock()
			gateLocked = false
			effectsWait(t, done)
			if got := p.snapshot(); got != "" {
				t.Fatalf("unexpected effects: %s", got)
			}
			stopped := make(chan struct{})
			go func() { g.Stop(); close(stopped) }()
			effectsWait(t, stopped)
			if !s.applyMu.TryLock() {
				t.Fatal("apply mutex not released")
			}
			s.applyMu.Unlock()
		})
	}
}

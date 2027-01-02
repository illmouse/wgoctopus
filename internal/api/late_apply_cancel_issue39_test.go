package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCanceledRequestsDoNotWaitForLateApply(t *testing.T) {
	p := &effectsPlanner{started: make(chan struct{}), finish: make(chan struct{})}
	g := &TrialGate{open: true}
	s := &Server{Token: "secret", TrialGate: g, DangerousEnabled: true, Applier: p, ApplyTimeout: time.Millisecond}
	first := effectsRequest(s.Handler(), "PUT", "/v1/state", strings.NewReader(`{"revision":1}`))
	finished := false
	defer func() {
		if !finished {
			close(p.finish)
		}
	}()
	effectsWait(t, p.started)
	if got := effectsWait(t, first); got != 504 {
		t.Fatalf("first status %d", got)
	}
	for _, tc := range []struct{ method, path, body, handler string }{
		{"PUT", "/v1/state", `{"revision":2}`, "(*Server).state("},
		{"POST", "/v1/reviewed-execute", `{"plan_id":"` + strings.Repeat("a", 64) + `"}`, "(*Server).boundPlan("},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer secret")
		done := make(chan struct{})
		go func() { s.Handler().ServeHTTP(httptest.NewRecorder(), r); close(done) }()
		waitRequestMutex(t, tc.handler)
		cancel()
		effectsWait(t, done)
	}
	if got := p.snapshot(); got != "" {
		t.Fatalf("unexpected effects: %s", got)
	}
	if s.applyMu.TryLock() {
		s.applyMu.Unlock()
		t.Fatal("late apply lost serialization")
	}
	stopped := make(chan struct{})
	go func() { g.Stop(); close(stopped) }()
	deadline := time.After(5 * time.Second)
	for g.Allowed() {
		select {
		case <-deadline:
			t.Fatal("gate did not close")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	select {
	case <-stopped:
		t.Fatal("stop returned before late apply")
	default:
	}
	close(p.finish)
	finished = true
	effectsWait(t, stopped)
	if got := p.snapshot(); got != "apply" {
		t.Fatalf("effects: %s", got)
	}
}

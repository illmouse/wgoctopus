package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/state"
)

type compatPlanner struct {
	entered, finish chan struct{}
	calls           int
}

func (*compatPlanner) Apply(state.State, bool) error { return nil }
func (p *compatPlanner) run() {
	p.calls++
	if p.entered != nil {
		close(p.entered)
		<-p.finish
	}
}
func (p *compatPlanner) CompileBoundPlan(state.State) (manager.BoundPlan, error) {
	p.run()
	return manager.BoundPlan{}, errors.New("failed")
}
func (p *compatPlanner) ExecuteBoundPlan(string) error { p.run(); return errors.New("failed") }

type dualCompatPlanner struct {
	compatPlanner
	contextCalls int
}

func (p *dualCompatPlanner) CompileBoundPlanContext(context.Context, state.State) (manager.BoundPlan, error) {
	p.contextCalls++
	return manager.BoundPlan{}, nil
}

func TestReviewedCompilePrefersContext(t *testing.T) {
	p := &dualCompatPlanner{}
	s := &Server{Token: "secret", DangerousEnabled: true, Applier: p}
	r := httptest.NewRequest(http.MethodPost, "/v1/reviewed-plan", strings.NewReader(`{"revision":1}`))
	r.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 || p.contextCalls != 1 || p.calls != 0 {
		t.Fatalf("status=%d context=%d legacy=%d", w.Code, p.contextCalls, p.calls)
	}
}

func TestReviewedLegacyCancellation(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{"/v1/reviewed-plan", `{"revision":1}`},
		{"/v1/reviewed-execute", `{"plan_id":"` + strings.Repeat("a", 64) + `"}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			p := &compatPlanner{entered: make(chan struct{}), finish: make(chan struct{})}
			g := &TrialGate{open: true}
			s := &Server{Token: "secret", DangerousEnabled: true, Applier: p, TrialGate: g}
			request := func(ctx context.Context) *http.Request {
				r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)).WithContext(ctx)
				r.Header.Set("Authorization", "Bearer secret")
				return r
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			s.Handler().ServeHTTP(httptest.NewRecorder(), request(ctx))
			if p.calls != 0 {
				t.Fatal("called after pre-cancellation")
			}
			ctx, cancel = context.WithCancel(context.Background())
			defer cancel()
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { s.Handler().ServeHTTP(w, request(ctx)); close(done) }()
			effectsWait(t, p.entered)
			cancel()
			if s.applyMu.TryLock() {
				s.applyMu.Unlock()
				t.Fatal("lock released during call")
			}
			g.mu.Lock()
			active := g.active
			g.mu.Unlock()
			if active != 1 {
				t.Fatalf("gate active=%d", active)
			}
			select {
			case <-done:
				t.Fatal("handler returned during call")
			default:
			}
			close(p.finish)
			effectsWait(t, done)
			if p.calls != 1 || w.Body.Len() != 0 || w.Code != 200 {
				t.Fatalf("calls=%d status=%d body=%q", p.calls, w.Code, w.Body.String())
			}
			if !s.applyMu.TryLock() {
				t.Fatal("lock not released")
			}
			s.applyMu.Unlock()
			g.mu.Lock()
			active = g.active
			g.mu.Unlock()
			if active != 0 {
				t.Fatalf("gate active=%d", active)
			}
		})
	}
}

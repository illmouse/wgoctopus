package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/state"
)

type compileOnly struct{}

func (*compileOnly) Apply(state.State, bool) error { return nil }
func (*compileOnly) CompileBoundPlan(state.State) (manager.BoundPlan, error) {
	return manager.BoundPlan{}, nil
}

type contextOnly struct{}

func (*contextOnly) Apply(state.State, bool) error { return nil }
func (*contextOnly) CompileBoundPlanContext(context.Context, state.State) (manager.BoundPlan, error) {
	return manager.BoundPlan{}, nil
}

type legacySuccess struct{}

func (*legacySuccess) Apply(state.State, bool) error { return nil }
func (*legacySuccess) CompileBoundPlan(state.State) (manager.BoundPlan, error) {
	return manager.BoundPlan{}, nil
}
func (*legacySuccess) ExecuteBoundPlan(string) error { return nil }

func TestReviewedCapabilitiesMatrix(t *testing.T) {
	for _, tc := range []struct {
		name          string
		applier       interface{ Apply(state.State, bool) error }
		plan, execute int
	}{
		{"legacy compile only", &compileOnly{}, 409, 409},
		{"context compile only", &contextOnly{}, 409, 409},
		{"execute only", &legacyExecutePlanner{}, 409, 409},
		{"legacy complete", &legacySuccess{}, 200, 204},
		{"context complete", &reviewedHTTPPlanner{}, 200, 204},
		{"both complete", &dualCompatPlanner{}, 200, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := (&Server{Token: "secret", DangerousEnabled: true, Applier: tc.applier}).Handler()
			for _, endpoint := range []struct {
				path, body string
				status     int
			}{{"/v1/reviewed-plan", `{"revision":1}`, tc.plan}, {"/v1/reviewed-execute", `{"plan_id":"` + strings.Repeat("a", 64) + `"}`, tc.execute}} {
				r := httptest.NewRequest(http.MethodPost, endpoint.path, strings.NewReader(endpoint.body))
				r.Header.Set("Authorization", "Bearer secret")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != endpoint.status {
					t.Fatalf("%s: status=%d body=%s", endpoint.path, w.Code, w.Body.String())
				}
				if endpoint.path == "/v1/reviewed-plan" && w.Code == 200 {
					var plan manager.BoundPlan
					if w.Header().Get("Content-Type") != "application/json" || json.Unmarshal(w.Body.Bytes(), &plan) != nil {
						t.Fatalf("invalid JSON response: %s", w.Body.String())
					}
				}
			}
		})
	}
}

func TestReviewedLegacyCompileErrorAndStop(t *testing.T) {
	p := &compatPlanner{entered: make(chan struct{}), finish: make(chan struct{})}
	g := &TrialGate{open: true}
	h := (&Server{Token: "secret", DangerousEnabled: true, Applier: p, TrialGate: g}).Handler()
	r := httptest.NewRequest(http.MethodPost, "/v1/reviewed-plan", strings.NewReader(`{"revision":1}`))
	r.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { h.ServeHTTP(w, r); close(done) }()
	effectsWait(t, p.entered)
	stopped := make(chan struct{})
	go func() { g.Stop(); close(stopped) }()
	deadline := time.After(time.Second)
	for g.Allowed() {
		select {
		case <-deadline:
			t.Fatal("Stop did not close gate")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	// Stop must not finish while the synchronous legacy compile is active.
	g.mu.Lock()
	active := g.active
	g.mu.Unlock()
	if active != 1 {
		t.Fatalf("active=%d", active)
	}
	select {
	case <-stopped:
		t.Fatal("Stop returned during compile")
	default:
	}
	close(p.finish)
	effectsWait(t, done)
	effectsWait(t, stopped)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "unsupported or unavailable live plan") {
		t.Fatalf("status=%d body=%q", w.Code, w.Body.String())
	}
}

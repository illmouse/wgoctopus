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

type reviewedHTTPPlanner struct {
	err   error
	calls int
}

func (*reviewedHTTPPlanner) Apply(state.State, bool) error { return nil }
func (*reviewedHTTPPlanner) CompileBoundPlanContext(context.Context, state.State) (manager.BoundPlan, error) {
	return manager.BoundPlan{}, nil
}
func (p *reviewedHTTPPlanner) ExecuteBoundPlan(string) error { p.calls++; return p.err }

func TestReviewedExecuteHTTPContract(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		body   string
	}{
		{"success", nil, 204, ""},
		{"stale", manager.ErrBoundPlanRefused, 409, "stale or unavailable plan; do not retry\n"},
		{"uncertain", errors.New("execution failed"), 503, "execution uncertain; do not retry\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			planner := &reviewedHTTPPlanner{err: tc.err}
			handler := (&Server{Token: "secret", DangerousEnabled: true, Applier: planner}).Handler()
			request := httptest.NewRequest(http.MethodPost, "/v1/reviewed-execute", strings.NewReader(`{"plan_id":"`+strings.Repeat("a", 64)+`"}`))
			request.Header.Set("Authorization", "Bearer secret")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.status || response.Body.String() != tc.body || planner.calls != 1 || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d body=%q calls=%d headers=%v", response.Code, response.Body.String(), planner.calls, response.Header())
			}
		})
	}
}

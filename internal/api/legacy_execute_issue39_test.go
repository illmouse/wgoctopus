package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
)

type legacyExecutePlanner struct{ calls int }

func (*legacyExecutePlanner) Apply(state.State, bool) error   { return nil }
func (p *legacyExecutePlanner) ExecuteBoundPlan(string) error { p.calls++; return nil }

func TestExecuteWithoutCompileRejected(t *testing.T) {
	p := &legacyExecutePlanner{}
	handler := (&Server{Token: "secret", DangerousEnabled: true, Applier: p}).Handler()
	request := httptest.NewRequest(http.MethodPost, "/v1/reviewed-execute", strings.NewReader(`{"plan_id":"`+strings.Repeat("a", 64)+`"}`))
	request.Header.Set("Authorization", "Bearer secret")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || p.calls != 0 {
		t.Fatalf("status=%d calls=%d", response.Code, p.calls)
	}
}

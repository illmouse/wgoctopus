package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
)

type readyApplier bool

func (r readyApplier) Apply(state.State, bool) error { return nil }
func (r readyApplier) Ready() bool                   { return bool(r) }

func TestReadinessAuthenticationAndLiveness(t *testing.T) {
	for _, tc := range []struct {
		path, token string
		ready       bool
		want        int
	}{
		{"/healthz", "", false, 200},
		{"/readyz", "", true, 401},
		{"/readyz", "secret", false, 503},
		{"/readyz", "secret", true, 200},
	} {
		s := &Server{Token: "secret", Applier: readyApplier(tc.ready)}
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s: %d != %d", tc.path, w.Code, tc.want)
		}
	}
}

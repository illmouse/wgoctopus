package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
)

func TestLegacyDangerousOverrideRefusedBeforeApply(t *testing.T) {
	for _, callback := range []bool{false, true} {
		calls := 0
		applier := &smokeApplier{}
		s := &Server{Token: "secret"}
		if callback {
			s.Apply = func(_ state.State, _ bool) error { calls++; return nil }
		} else {
			s.Applier = applier
		}
		r := httptest.NewRequest(http.MethodPut, "/v1/state?allow_dangerous=true", bytes.NewBufferString(`{"revision":5,"interfaces":[]}`))
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusConflict || calls != 0 || applier.calls != 0 || s.currentState().Revision != 0 {
			t.Fatalf("callback=%t status=%d calls=%d applier=%d revision=%d", callback, w.Code, calls, applier.calls, s.currentState().Revision)
		}
	}
}

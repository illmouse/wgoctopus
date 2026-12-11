package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
)

type smokeApplier struct{ calls int }

func (a *smokeApplier) Apply(_ state.State, _ bool) error {
	a.calls++
	return nil
}

// TestSmokeAuthenticatedStateReadAndApply is the only Go component smoke check:
// authenticated state read and normal revision apply.
func TestSmokeAuthenticatedStateReadAndApply(t *testing.T) {
	applier := &smokeApplier{}
	s := &Server{Token: "secret", Applier: applier}
	s.SetApplied(state.State{Revision: 4})
	h := s.Handler()

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/state", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", w.Code)
	}

	read := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/v1/state", nil)
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := read(); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"revision":4`)) {
		t.Fatalf("authenticated read: %d %s", w.Code, w.Body.String())
	}

	r := httptest.NewRequest(http.MethodPut, "/v1/state", bytes.NewBufferString(`{"revision":5,"interfaces":[]}`))
	r.Header.Set("Authorization", "Bearer secret")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || applier.calls != 1 {
		t.Fatalf("normal apply: %d calls=%d %s", w.Code, applier.calls, w.Body.String())
	}
	if w := read(); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"revision":5`)) {
		t.Fatalf("read after apply: %d %s", w.Code, w.Body.String())
	}
}

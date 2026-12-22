package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
)

type snapshotApplier struct{}

func (snapshotApplier) Apply(state.State, bool) error { return nil }
func (snapshotApplier) StateSnapshot() (state.State, int64, bool) {
	return state.State{Revision: 7}, 7, true
}
func TestStateRuntimeVerified(t *testing.T) {
	s := &Server{Token: "secret", Applier: snapshotApplier{}}
	r := httptest.NewRequest(http.MethodGet, "/v1/state", nil)
	r.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var response struct {
		Revision        int64       `json:"revision"`
		RuntimeVerified bool        `json:"runtime_verified"`
		State           state.State `json:"state"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || response.Revision != 7 || response.State.Revision != 7 || !response.RuntimeVerified {
		t.Fatalf("response: %d %s", w.Code, w.Body.String())
	}
}

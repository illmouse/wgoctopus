package manager_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/illmouse/wgoctopus/internal/api"
	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/state"
)

func TestReviewedSaveDurabilityHTTPRevision(t *testing.T) {
	manager.RunReviewedSaveDurabilityScenario(t, func(stage string, m *manager.Manager) {
		t.Helper()
		handler := (&api.Server{Token: "secret", Applier: m}).Handler()
		req := httptest.NewRequest(http.MethodGet, "/v1/state", nil)
		req.Header.Set("Authorization", "Bearer secret")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		var got struct {
			Revision uint64      `json:"revision"`
			State    state.State `json:"state"`
			Verified bool        `json:"runtime_verified"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: invalid response: %v", stage, err)
		}
		wantRevision, wantVerified := uint64(1), stage == "before"
		if stage == "committed" {
			wantRevision, wantVerified = 2, true
		}
		if response.Code != http.StatusOK || got.Revision != wantRevision || got.State.Revision != wantRevision || got.Verified != wantVerified {
			t.Fatalf("%s: status=%d body=%s", stage, response.Code, response.Body.String())
		}
	})
}

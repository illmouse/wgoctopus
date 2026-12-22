package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/state"
)

func (s *Server) boundPlan(w http.ResponseWriter, r *http.Request) {
	if !s.auth(r) {
		http.Error(w, "unauthorized", 401)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !s.DangerousEnabled {
		http.Error(w, "reviewed execution disabled", 409)
		return
	}
	planner, ok := s.Applier.(interface {
		CompileBoundPlan(state.State) (manager.BoundPlan, error)
		ExecuteBoundPlan(string) error
	})
	if !ok {
		http.Error(w, "unsupported planner", 409)
		return
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	d.DisallowUnknownFields()
	if r.URL.Path == "/v1/reviewed-plan" {
		var v state.State
		if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.Validate() != nil {
			http.Error(w, "invalid state", 422)
			return
		}
		p, err := planner.CompileBoundPlan(v)
		if err != nil {
			http.Error(w, "unsupported or unavailable live plan", 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(p)
		return
	}
	var body struct {
		PlanID string `json:"plan_id"`
	}
	if d.Decode(&body) != nil || d.Decode(new(any)) != io.EOF || len(body.PlanID) != 64 {
		http.Error(w, "invalid plan", 422)
		return
	}
	if err := planner.ExecuteBoundPlan(body.PlanID); err != nil {
		if errors.Is(err, manager.ErrBoundPlanRefused) {
			http.Error(w, "stale or unavailable plan; do not retry", http.StatusConflict)
		} else {
			http.Error(w, "execution uncertain; do not retry", http.StatusServiceUnavailable)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

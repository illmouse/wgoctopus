package api

import (
	"context"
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
	if !s.TrialGate.Allowed() {
		http.Error(w, "trial not committed", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !s.DangerousEnabled {
		http.Error(w, "reviewed execution disabled", 409)
		return
	}
	contextPlanner, hasContext := s.Applier.(interface {
		CompileBoundPlanContext(context.Context, state.State) (manager.BoundPlan, error)
	})
	legacyPlanner, hasLegacy := s.Applier.(interface {
		CompileBoundPlan(state.State) (manager.BoundPlan, error)
	})
	planner, hasExecute := s.Applier.(interface{ ExecuteBoundPlan(string) error })
	if !hasExecute || (!hasContext && !hasLegacy) {
		http.Error(w, "unsupported planner", 409)
		return
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	d.DisallowUnknownFields()
	if r.URL.Path == "/v1/reviewed-plan" {
		var v state.State
		if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.Validate() != nil {
			http.Error(w, "invalid state", 422)
			return
		}
		if !s.applyMu.LockContext(r.Context()) {
			return
		}
		defer s.applyMu.Unlock()
		release, admitted := s.TrialGate.acquire()
		if !admitted {
			http.Error(w, "trial not committed", http.StatusServiceUnavailable)
			return
		}
		defer release()
		if r.Context().Err() != nil {
			return
		}
		var p manager.BoundPlan
		var err error
		if hasContext {
			p, err = contextPlanner.CompileBoundPlanContext(r.Context(), v)
		} else {
			// The preceding cancellation check is the legacy cutoff. Active live
			// observations may block; retain the lock and gate until they return.
			// Cancellation after the cutoff can leave an orphaned compiled plan.
			p, err = legacyPlanner.CompileBoundPlan(v)
		}
		if r.Context().Err() != nil {
			return
		}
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
	if !s.applyMu.LockContext(r.Context()) {
		return
	}
	var release func()
	defer func() {
		s.applyMu.Unlock()
		if release != nil {
			release()
		}
	}()
	if r.Context().Err() != nil {
		return
	}
	var admitted bool
	release, admitted = s.TrialGate.acquire()
	if !admitted {
		http.Error(w, "trial not committed", http.StatusServiceUnavailable)
		return
	}
	// This check is the cancellation cutoff; later cancellation does not stop effects.
	if r.Context().Err() != nil {
		return
	}
	err := planner.ExecuteBoundPlan(body.PlanID)
	if r.Context().Err() != nil {
		return
	}
	if err != nil {
		if errors.Is(err, manager.ErrBoundPlanRefused) {
			http.Error(w, "stale or unavailable plan; do not retry", http.StatusConflict)
		} else {
			http.Error(w, "execution uncertain; do not retry", http.StatusServiceUnavailable)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

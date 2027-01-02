package api

import (
	"fmt"
	"net/http"
)

func (s *Server) readiness(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.auth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	source, ok := s.Applier.(interface{ Ready() bool })
	// Boot readiness is separate from traffic admission; the gate may close after a probe.
	if !ok || !source.Ready() || !s.TrialGate.Allowed() {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	fmt.Fprintln(w, "ready")
}

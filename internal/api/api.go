package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/state"
)

// Applier executes a validated desired state.
type Applier interface{ Apply(state.State, bool) error }

// MetricsCollector renders the metrics endpoint's Prometheus exposition.
type MetricsCollector interface{ Render(context.Context) []byte }

type Server struct {
	TrialGate        *TrialGate
	Token            string
	AllowMetrics     bool
	Metrics          func() string
	Collector        MetricsCollector
	Applier          Applier
	HopEnabled       bool
	DangerousEnabled bool                          // Default-off reviewed execution gate.
	Apply            func(state.State, bool) error // Deprecated: use Applier.
	ApplyTimeout     time.Duration
	applyMu          contextMutex
	mu               sync.RWMutex
	applied          state.State
}

type stateSource interface{ Applied() state.State }

func (s *Server) currentState() state.State {
	if source, ok := s.Applier.(stateSource); ok {
		return source.Applied()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.applied
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200); fmt.Fprintln(w, "ok") })
	m.HandleFunc("/readyz", s.readiness)
	m.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if !s.AllowMetrics && !s.auth(r) {
			http.Error(w, "unauthorized", 401)
			return
		}
		if s.Collector != nil {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = w.Write(s.Collector.Render(r.Context()))
			return
		}
		if s.Metrics != nil {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			fmt.Fprint(w, s.Metrics())
			return
		}
		s.mu.RLock()
		revision := s.applied.Revision
		s.mu.RUnlock()
		fmt.Fprintf(w, "wgoctopus_agent_applied_revision %d\n", revision)
	})
	m.HandleFunc("/v1/state", s.state)
	m.HandleFunc("/v1/device-preview", s.devicePreview)
	m.HandleFunc("/v1/plan-diagnostic", s.planDiagnostic)
	m.HandleFunc("/v1/reviewed-plan", s.boundPlan)
	m.HandleFunc("/v1/reviewed-execute", s.boundPlan)
	return m
}
func (s *Server) auth(r *http.Request) bool {
	v := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return s.Token != "" && len(v) == len(s.Token) && subtle.ConstantTimeCompare([]byte(v), []byte(s.Token)) == 1
}
func (s *Server) state(w http.ResponseWriter, r *http.Request) {
	if !s.auth(r) {
		http.Error(w, "unauthorized", 401)
		return
	}
	switch r.Method {
	case http.MethodGet:
		var applied state.State
		var revision uint64
		verified := false
		if source, ok := s.Applier.(interface {
			StateSnapshot() (state.State, int64, bool)
		}); ok {
			var appliedRevision int64
			applied, appliedRevision, verified = source.StateSnapshot()
			revision = uint64(appliedRevision)
		} else {
			applied = s.currentState()
			revision = applied.Revision
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"revision": revision, "checksum": applied.Checksum(), "state": applied, "runtime_verified": verified})
	case http.MethodPut:
		if !s.TrialGate.Allowed() {
			http.Error(w, "trial not committed", http.StatusServiceUnavailable)
			return
		}
		var v state.State
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
		d.DisallowUnknownFields()
		if e := d.Decode(&v); e != nil {
			http.Error(w, e.Error(), 422)
			return
		}
		if e := v.Validate(); e != nil {
			http.Error(w, e.Error(), 422)
			return
		}
		if v.Hop != nil && !s.HopEnabled {
			http.Error(w, "hop mode is disabled on this agent (start with --hop-enabled)", 422)
			return
		}
		if r.URL.Query().Get("allow_dangerous") == "true" {
			http.Error(w, "legacy dangerous override is disabled; use reviewed execution", http.StatusConflict)
			return
		}
		if !s.applyMu.LockContext(r.Context()) {
			return
		}
		unlock := true
		var release func()
		defer func() {
			if unlock {
				s.applyMu.Unlock()
			}
			if release != nil {
				release()
			}
		}()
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
		versioned, managerChecksRevision := s.Applier.(interface{ ApplyRevision(state.State) error })
		if !managerChecksRevision && v.Revision <= s.currentState().Revision {
			http.Error(w, "stale revision", 409)
			return
		}
		apply := s.Applier
		if apply != nil || s.Apply != nil {
			var e error
			done := make(chan error, 1)
			operationRelease := release
			release = nil
			unlock = false
			go func() {
				defer operationRelease()
				defer s.applyMu.Unlock()
				var err error
				if managerChecksRevision {
					err = versioned.ApplyRevision(v)
				} else if apply != nil {
					err = apply.Apply(v, false)
				} else {
					err = s.Apply(v, false)
				}
				if err == nil {
					s.mu.Lock()
					s.applied = v
					s.mu.Unlock()
				}
				done <- err
			}()
			timeout := s.ApplyTimeout
			if timeout <= 0 {
				timeout = 60 * time.Second
			}
			timer := time.NewTimer(timeout)
			defer timer.Stop()
			select {
			case <-r.Context().Done():
				return
			case e = <-done:
			case <-timer.C:
				http.Error(w, "apply timed out", http.StatusGatewayTimeout)
				return
			}
			if e != nil {
				code := 422
				var dangerous interface{ GetReasons() []string }
				if errorsAs(e, &dangerous) {
					code = 409
				} else if strings.Contains(e.Error(), "revision") {
					code = 409
				}
				if code == 409 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(code)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": e.Error(), "reasons": dangerousReasons(e)})
					return
				}
				http.Error(w, e.Error(), code)
				return
			}
		} else {
			s.mu.Lock()
			s.applied = v
			s.mu.Unlock()
		}
		w.WriteHeader(204)
	default:
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "method not allowed", 405)
	}
}

func dangerousReasons(err error) []string {
	var e interface{ GetReasons() []string }
	if errorsAs(err, &e) {
		return e.GetReasons()
	}
	return []string{err.Error()}
}

func errorsAs(err error, target any) bool  { return errors.As(err, target) }
func (s *Server) SetApplied(v state.State) { s.mu.Lock(); s.applied = v; s.mu.Unlock() }
func Revision(v string) uint64             { n, _ := strconv.ParseUint(v, 10, 64); return n }

// planDiagnostic exposes a non-executable description of the collected envelope.
func (s *Server) planDiagnostic(w http.ResponseWriter, r *http.Request) {
	if !s.auth(r) {
		http.Error(w, "unauthorized", 401)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var v state.State
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || v.Validate() != nil {
		http.Error(w, "invalid state", 422)
		return
	}
	if v.Hop != nil && !s.HopEnabled {
		http.Error(w, "hop disabled", 422)
		return
	}
	planner, ok := s.Applier.(interface {
		PreviewPlan(state.State) (manager.PlanDiagnostic, error)
	})
	if !ok {
		http.Error(w, "plan diagnostic unavailable", 501)
		return
	}
	if !s.applyMu.LockContext(r.Context()) {
		return
	}
	defer s.applyMu.Unlock()
	if r.Context().Err() != nil {
		return
	}
	applied := s.currentState()
	if r.Context().Err() != nil {
		return
	}
	if v.Revision <= applied.Revision {
		http.Error(w, "stale revision", 409)
		return
	}
	var plan manager.PlanDiagnostic
	var err error
	if cp, ok := s.Applier.(interface {
		PreviewPlanContext(context.Context, state.State) (manager.PlanDiagnostic, error)
	}); ok {
		plan, err = cp.PreviewPlanContext(r.Context(), v)
	} else {
		plan, err = planner.PreviewPlan(v)
	}
	if r.Context().Err() != nil {
		return
	}
	if err != nil {
		http.Error(w, "plan diagnostic unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(plan)
}

func (s *Server) devicePreview(w http.ResponseWriter, r *http.Request) {
	if !s.auth(r) {
		http.Error(w, "unauthorized", 401)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var v state.State
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || v.Validate() != nil {
		http.Error(w, "invalid state", 422)
		return
	}
	if v.Hop != nil && !s.HopEnabled {
		http.Error(w, "hop disabled", 422)
		return
	}
	planner, ok := s.Applier.(interface {
		PreviewDevices(state.State) ([]manager.DevicePreview, error)
	})
	if !ok {
		http.Error(w, "device preview unavailable", 501)
		return
	}
	if !s.applyMu.LockContext(r.Context()) {
		return
	}
	defer s.applyMu.Unlock()
	if r.Context().Err() != nil {
		return
	}
	applied := s.currentState()
	if r.Context().Err() != nil {
		return
	}
	if v.Revision <= applied.Revision {
		http.Error(w, "stale revision", 409)
		return
	}
	var plan []manager.DevicePreview
	var err error
	if cp, ok := s.Applier.(interface {
		PreviewDevicesContext(context.Context, state.State) ([]manager.DevicePreview, error)
	}); ok {
		plan, err = cp.PreviewDevicesContext(r.Context(), v)
	} else {
		plan, err = planner.PreviewDevices(v)
	}
	if r.Context().Err() != nil {
		return
	}
	if err != nil {
		http.Error(w, "device preview unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"scope": "device_uapi_only", "complete": false, "desired_revision": v.Revision, "applied_revision": applied.Revision, "applied_checksum": applied.Checksum(), "interfaces": plan})
}

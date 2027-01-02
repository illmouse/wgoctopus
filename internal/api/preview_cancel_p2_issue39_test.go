package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/state"
)

type cancellationPreviewPlanner struct {
	*effectsPlanner
	previews atomic.Int32
}

func (p *cancellationPreviewPlanner) PreviewPlan(state.State) (manager.PlanDiagnostic, error) {
	p.previews.Add(1)
	return manager.PlanDiagnostic{}, nil
}
func (p *cancellationPreviewPlanner) PreviewDevices(state.State) ([]manager.DevicePreview, error) {
	p.previews.Add(1)
	return nil, nil
}

func TestCanceledActiveApplyAndQueuedPreviews(t *testing.T) {
	p := &cancellationPreviewPlanner{effectsPlanner: &effectsPlanner{started: make(chan struct{}), finish: make(chan struct{})}}
	s := &Server{Token: "secret", TrialGate: &TrialGate{open: true}, Applier: p, ApplyTimeout: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodPut, "/v1/state", strings.NewReader(`{"revision":1}`)).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer secret")
	done := make(chan struct{})
	go func() { s.Handler().ServeHTTP(httptest.NewRecorder(), req); close(done) }()
	finished := false
	defer func() {
		if !finished {
			close(p.finish)
		}
	}()
	effectsWait(t, p.started)
	cancel()
	effectsWait(t, done)
	if s.applyMu.TryLock() {
		s.applyMu.Unlock()
		t.Fatal("canceled handler released the active apply lock")
	}
	for _, tc := range []struct{ path, handler string }{
		{"/v1/plan-diagnostic", "(*Server).planDiagnostic("},
		{"/v1/device-preview", "(*Server).devicePreview("},
	} {
		t.Run(tc.path, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(`{"revision":2}`)).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer secret")
			done := make(chan struct{})
			go func() { s.Handler().ServeHTTP(httptest.NewRecorder(), r); close(done) }()
			waitRequestMutex(t, tc.handler)
			cancel()
			effectsWait(t, done)
		})
	}
	close(p.finish)
	finished = true
	if !s.applyMu.LockContext(context.Background()) {
		t.Fatal("lock failed")
	}
	s.applyMu.Unlock()
	if n := p.previews.Load(); n != 0 {
		t.Fatalf("canceled previews executed: %d", n)
	}
	if got := p.snapshot(); got != "apply" {
		t.Fatalf("effects: %s", got)
	}
}

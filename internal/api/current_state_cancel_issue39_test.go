package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
)

type blockedStatePlanner struct {
	*cancellationPreviewPlanner
	entered, release chan struct{}
}

func (p *blockedStatePlanner) Applied() state.State {
	close(p.entered)
	<-p.release
	return state.State{}
}

func TestPreviewCanceledDuringCurrentState(t *testing.T) {
	for _, path := range []string{"/v1/plan-diagnostic", "/v1/device-preview"} {
		t.Run(path, func(t *testing.T) {
			p := &blockedStatePlanner{cancellationPreviewPlanner: &cancellationPreviewPlanner{effectsPlanner: &effectsPlanner{}}, entered: make(chan struct{}), release: make(chan struct{})}
			s := &Server{Token: "secret", Applier: p}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"revision":1}`)).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer secret")
			done := make(chan struct{})
			go func() { s.Handler().ServeHTTP(httptest.NewRecorder(), r); close(done) }()
			effectsWait(t, p.entered)
			cancel()
			close(p.release)
			effectsWait(t, done)
			if got := p.previews.Load(); got != 0 {
				t.Fatalf("preview calls: %d", got)
			}
		})
	}
}

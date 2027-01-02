package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/manager"
	"github.com/illmouse/wgoctopus/internal/state"
)

type effectsPlanner struct {
	mu                            sync.Mutex
	effects                       []string
	started, finish               chan struct{}
	executeStarted, executeFinish chan struct{}
}

func (p *effectsPlanner) Apply(state.State, bool) error {
	if p.started != nil {
		close(p.started)
		<-p.finish
	}
	p.mu.Lock()
	p.effects = append(p.effects, "apply")
	p.mu.Unlock()
	return nil
}
func (*effectsPlanner) CompileBoundPlanContext(context.Context, state.State) (manager.BoundPlan, error) {
	return manager.BoundPlan{}, nil
}
func (p *effectsPlanner) ExecuteBoundPlan(string) error {
	if p.executeStarted != nil {
		close(p.executeStarted)
		<-p.executeFinish
	}
	p.mu.Lock()
	p.effects = append(p.effects, "execute")
	p.mu.Unlock()
	return nil
}
func (p *effectsPlanner) snapshot() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.effects, ",")
}

type effectsReader struct {
	io.Reader
	once sync.Once
	read chan struct{}
}

func (r *effectsReader) Read(b []byte) (int, error) {
	n, e := r.Reader.Read(b)
	r.once.Do(func() { close(r.read) })
	return n, e
}
func effectsRequest(h http.Handler, method, path string, body io.Reader) <-chan int {
	result := make(chan int, 1)
	go func() {
		r := httptest.NewRequest(method, path, body)
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		result <- w.Code
	}()
	return result
}
func effectsWait[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("operation timed out")
		var v T
		return v
	}
}
func TestGateEffectsLateApplySerializesReviewed(t *testing.T) {
	g := &TrialGate{open: true}
	p := &effectsPlanner{started: make(chan struct{}), finish: make(chan struct{}), executeStarted: make(chan struct{}), executeFinish: make(chan struct{})}
	s := &Server{Token: "secret", TrialGate: g, DangerousEnabled: true, Applier: p, ApplyTimeout: 10 * time.Millisecond}
	h := s.Handler()
	first := effectsRequest(h, "PUT", "/v1/state", strings.NewReader(`{"revision":1}`))
	effectsWait(t, p.started)
	if got := effectsWait(t, first); got != 504 {
		t.Fatalf("apply status %d", got)
	}
	reader := &effectsReader{Reader: strings.NewReader(`{"plan_id":"` + strings.Repeat("a", 64) + `"}`), read: make(chan struct{})}
	second := effectsRequest(h, "POST", "/v1/reviewed-execute", reader)
	close(p.finish)
	effectsWait(t, reader.read)
	effectsWait(t, p.executeStarted)
	if got := p.snapshot(); got != "apply" {
		t.Fatalf("effects before execution: %q", got)
	}
	close(p.executeFinish)
	if got := effectsWait(t, second); got != 204 {
		t.Fatalf("reviewed status %d", got)
	}
	g.Stop()
	if got := p.snapshot(); got != "apply,execute" {
		t.Fatalf("effects: %q", got)
	}
}
func TestGateEffectsShutdownWaitsForReviewed(t *testing.T) {
	g := &TrialGate{open: true}
	p := &effectsPlanner{executeStarted: make(chan struct{}), executeFinish: make(chan struct{})}
	h := (&Server{Token: "secret", TrialGate: g, DangerousEnabled: true, Applier: p}).Handler()
	first := effectsRequest(h, "POST", "/v1/reviewed-execute", strings.NewReader(`{"plan_id":"`+strings.Repeat("a", 64)+`"}`))
	effectsWait(t, p.executeStarted)
	reader := &effectsReader{Reader: strings.NewReader(`{"revision":1}`), read: make(chan struct{})}
	second := effectsRequest(h, "PUT", "/v1/state", reader)
	effectsWait(t, reader.read)
	stopped := make(chan struct{})
	go func() { g.Stop(); close(stopped) }()
	deadline := time.After(5 * time.Second)
	for g.Allowed() {
		select {
		case <-deadline:
			t.Fatal("gate did not close")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	select {
	case <-stopped:
		t.Fatal("shutdown returned before execute")
	default:
	}
	close(p.executeFinish)
	if got := effectsWait(t, first); got != 204 {
		t.Fatalf("execute status %d", got)
	}
	effectsWait(t, stopped)
	if got := effectsWait(t, second); got != 503 {
		t.Fatalf("queued state status %d", got)
	}
	for _, r := range []struct{ method, path, body string }{{"PUT", "/v1/state", `{"revision":2}`}, {"POST", "/v1/reviewed-execute", `{"plan_id":"` + strings.Repeat("a", 64) + `"}`}} {
		if got := effectsWait(t, effectsRequest(h, r.method, r.path, strings.NewReader(r.body))); got != 503 {
			t.Fatalf("after stop %s: %d", r.path, got)
		}
	}
	if got := p.snapshot(); got != "execute" {
		t.Fatalf("effects: %q", got)
	}
}

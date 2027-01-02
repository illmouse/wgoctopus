package api

import (
	"bytes"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Observe the reviewed handler parked in the mutex, not merely scheduled.
func waitReviewedMutex(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		if n == len(buf) {
			t.Fatal("goroutine stack buffer exhausted")
		}
		for _, stack := range bytes.Split(buf[:n], []byte("\n\n")) {
			if bytes.Contains(stack, []byte("(*contextMutex).LockContext(")) && bytes.Contains(stack, []byte("(*Server).boundPlan(")) {
				return
			}
		}
		runtime.Gosched()
	}
	t.Fatal("reviewed handler did not block on mutex")
}

func TestGateQueueLateApplyBlocksReviewed(t *testing.T)        { testGateQueue(t, false) }
func TestGateQueueShutdownRejectsWaitingReviewed(t *testing.T) { testGateQueue(t, true) }

func testGateQueue(t *testing.T, shutdown bool) {
	g := &TrialGate{open: true}
	p := &effectsPlanner{started: make(chan struct{}), finish: make(chan struct{}), executeStarted: make(chan struct{}), executeFinish: make(chan struct{})}
	var applyOnce, executeOnce sync.Once
	releaseApply := func() { applyOnce.Do(func() { close(p.finish) }) }
	releaseExecute := func() { executeOnce.Do(func() { close(p.executeFinish) }) }
	defer releaseApply()
	defer releaseExecute()
	h := (&Server{Token: "secret", TrialGate: g, DangerousEnabled: true, Applier: p, ApplyTimeout: 10 * time.Millisecond}).Handler()
	first := effectsRequest(h, http.MethodPut, "/v1/state", strings.NewReader(`{"revision":1}`))
	effectsWait(t, p.started)
	if got := effectsWait(t, first); got != http.StatusGatewayTimeout {
		t.Fatalf("apply status %d", got)
	}
	second := effectsRequest(h, http.MethodPost, "/v1/reviewed-execute", strings.NewReader(`{"plan_id":"`+strings.Repeat("a", 64)+`"}`))
	waitReviewedMutex(t)
	if got := p.snapshot(); got != "" {
		t.Fatalf("effects while blocked: %q", got)
	}
	select {
	case <-second:
		t.Fatal("reviewed returned while apply held lock")
	default:
	}
	if shutdown {
		stopped := make(chan struct{})
		go func() { g.Stop(); close(stopped) }()
		deadline := time.Now().Add(5 * time.Second)
		for g.Allowed() {
			if time.Now().After(deadline) {
				t.Fatal("gate did not close")
			}
			runtime.Gosched()
		}
		select {
		case <-stopped:
			t.Fatal("shutdown returned while apply was active")
		default:
		}
		releaseApply()
		effectsWait(t, stopped)
		if got := effectsWait(t, second); got != http.StatusServiceUnavailable {
			t.Fatalf("queued reviewed status %d", got)
		}
		if got := p.snapshot(); got != "apply" {
			t.Fatalf("effects: %q", got)
		}
		return
	}
	releaseApply()
	effectsWait(t, p.executeStarted)
	if got := p.snapshot(); got != "apply" {
		t.Fatalf("effects before execution: %q", got)
	}
	releaseExecute()
	if got := effectsWait(t, second); got != http.StatusNoContent {
		t.Fatalf("reviewed status %d", got)
	}
	g.Stop()
	if got := p.snapshot(); got != "apply,execute" {
		t.Fatalf("effects: %q", got)
	}
}

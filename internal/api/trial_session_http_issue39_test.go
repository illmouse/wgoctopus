package api

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/state"
)

func TestTrialSessionHTTPShutdownUnblocksActiveMutation(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	g := &TrialGate{}
	rt := &sessionRuntime{syncStarted: make(chan struct{}), syncDone: make(chan struct{}), shutdown: make(chan struct{})}
	close(rt.syncDone)
	entered := make(chan struct{})
	h := (&Server{Token: "secret", TrialGate: g, Apply: func(state.State, bool) error { close(entered); <-rt.shutdown; return nil }}).Handler()
	request := func() int {
		req := httptest.NewRequest(http.MethodPut, "/v1/state", strings.NewReader(`{"revision":1}`))
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	done := make(chan error, 1)
	go func() { done <- RunTrialSession(context.Background(), a, "id", g, rt) }()
	r := bufio.NewReader(b)
	read := func() {
		t.Helper()
		if _, err := r.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if got := request(); got != http.StatusServiceUnavailable {
		t.Fatalf("before commit: %d", got)
	}
	if _, err := fmt.Fprintln(b, "QUIESCE"); err != nil {
		t.Fatal(err)
	}
	read()
	if _, err := fmt.Fprintln(b, "COMMIT"); err != nil {
		t.Fatal(err)
	}
	read()
	result := make(chan int, 1)
	go func() { result <- request() }()
	<-entered
	if _, err := fmt.Fprintln(b, "SHUTDOWN"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown deadlocked on active mutation")
	}
	if got := <-result; got != http.StatusNoContent {
		t.Fatalf("mutation status %d", got)
	}
	if got := request(); got != http.StatusServiceUnavailable {
		t.Fatalf("after shutdown: %d", got)
	}
}

func TestReviewedPlanDeniedByTrialGate(t *testing.T) {
	h := (&Server{Token: "secret", DangerousEnabled: true, TrialGate: &TrialGate{}, Applier: &reviewedHTTPPlanner{}}).Handler()
	req := httptest.NewRequest(http.MethodPost, "/v1/reviewed-plan", strings.NewReader(`{"revision":1}`))
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d", rec.Code)
	}
}

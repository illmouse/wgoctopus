package api

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// READY is boot evidence, not permission to route mutation traffic.
func TestTrialReadinessTracksGate(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	g := &TrialGate{}
	rt := &sessionRuntime{syncStarted: make(chan struct{}), syncDone: make(chan struct{}), shutdown: make(chan struct{})}
	h := (&Server{Token: "secret", TrialGate: g, Applier: readyApplier(true)}).Handler()
	probe := func(want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("readiness: got %d, want %d", rec.Code, want)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("readiness must not be cached")
		}
	}
	done := make(chan error, 1)
	go func() { done <- RunTrialSession(context.Background(), a, "id", g, rt) }()
	r := bufio.NewReader(b)
	read := func(want string) {
		t.Helper()
		line, err := r.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != want {
			t.Fatalf("frame %q, err %v, want %q", line, err, want)
		}
	}
	send := func(frame string) {
		t.Helper()
		if _, err := fmt.Fprintln(b, frame); err != nil {
			t.Fatal(err)
		}
	}
	read(fmt.Sprintf("READY %d id", os.Getpid()))
	probe(http.StatusServiceUnavailable)
	send("QUIESCE")
	<-rt.syncStarted
	probe(http.StatusServiceUnavailable)
	close(rt.syncDone)
	read("QUIESCED")
	probe(http.StatusServiceUnavailable)
	send("COMMIT")
	read("OPENED")
	probe(http.StatusOK)
	send("SHUTDOWN")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	probe(http.StatusServiceUnavailable)
}

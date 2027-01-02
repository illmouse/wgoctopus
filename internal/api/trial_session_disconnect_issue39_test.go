package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/state"
)

func TestTrialHTTPDisconnectDrainsActiveMutation(t *testing.T) {
	for _, mode := range []string{"eof", "cancel", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			if err := b.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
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
			go func() { done <- RunTrialSession(ctx, a, "id", g, rt) }()
			r := bufio.NewReader(b)
			read := func(want string) {
				t.Helper()
				s, err := r.ReadString('\n')
				if err != nil || s != want+"\n" {
					t.Fatalf("frame %q: %v, want %q", s, err, want)
				}
			}
			send := func(s string) {
				t.Helper()
				if _, err := fmt.Fprintln(b, s); err != nil {
					t.Fatal(err)
				}
			}
			read(fmt.Sprintf("READY %d id", os.Getpid()))
			send("QUIESCE")
			read("QUIESCED")
			send("COMMIT")
			read("OPENED")
			result := make(chan int, 1)
			go func() { result <- request() }()
			<-entered
			switch mode {
			case "eof":
				if err := b.Close(); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				cancel()
			case "invalid":
				send("INVALID")
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("missing error")
				}
				if mode == "eof" && !errors.Is(err, io.EOF) {
					t.Fatal(err)
				}
				if mode == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if mode == "invalid" && !strings.Contains(err.Error(), "unexpected frame") {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown did not unblock and drain active operation")
			}
			if got := <-result; got != http.StatusNoContent {
				t.Fatalf("active status %d", got)
			}
			if got := request(); got != http.StatusServiceUnavailable {
				t.Fatalf("closed status %d", got)
			}
		})
	}
}

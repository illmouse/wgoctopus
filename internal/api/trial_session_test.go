package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

type sessionRuntime struct {
	syncStarted chan struct{}
	syncDone    chan struct{}
	shutdown    chan struct{}
	syncErr     error
}

func (r *sessionRuntime) Boot(context.Context) error { return nil }
func (r *sessionRuntime) Quiesce(ctx context.Context) (func() error, error) {
	close(r.syncStarted)
	select {
	case <-r.syncDone:
		return func() error { return nil }, r.syncErr
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (r *sessionRuntime) Shutdown() error { close(r.shutdown); return nil }

func TestTrialSessionRealGateAndIPC(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			_ = b.SetDeadline(time.Now().Add(5 * time.Second))
			g := &TrialGate{}
			r := &sessionRuntime{syncStarted: make(chan struct{}), syncDone: make(chan struct{}), shutdown: make(chan struct{})}
			if fail {
				r.syncErr = errors.New("sync failed")
			}
			done := make(chan error, 1)
			go func() { done <- RunTrialSession(context.Background(), a, "launch", g, r) }()
			rd := bufio.NewReader(b)
			line := func() string {
				t.Helper()
				s, e := rd.ReadString('\n')
				if e != nil {
					t.Fatal(e)
				}
				return strings.TrimSpace(s)
			}
			send := func(s string) {
				t.Helper()
				if _, e := fmt.Fprintln(b, s); e != nil {
					t.Fatal(e)
				}
			}
			if got := line(); got != fmt.Sprintf("READY %d launch", os.Getpid()) {
				t.Fatal(got)
			}
			if g.Allowed() {
				t.Fatal("opened before commit")
			}
			send("QUIESCE")
			<-r.syncStarted
			if g.Allowed() {
				t.Fatal("opened while syncing")
			}
			close(r.syncDone)
			if fail {
				if e := <-done; !errors.Is(e, r.syncErr) {
					t.Fatal(e)
				}
				if g.Allowed() {
					t.Fatal("opened on sync error")
				}
				return
			}
			if got := line(); got != "QUIESCED" {
				t.Fatal(got)
			}
			if g.Allowed() {
				t.Fatal("opened before commit")
			}
			send("COMMIT")
			if got := line(); got != "OPENED" {
				t.Fatal(got)
			}
			release, ok := g.acquire()
			if !ok {
				t.Fatal("not admitted")
			}
			send("SHUTDOWN")
			select {
			case e := <-done:
				t.Fatalf("shutdown did not drain: %v", e)
			default:
			}
			release()
			if e := <-done; e != nil {
				t.Fatal(e)
			}
			if g.Allowed() {
				t.Fatal("open after shutdown")
			}
			<-r.shutdown
		})
	}
}

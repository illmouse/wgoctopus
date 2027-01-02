package trialipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
)

type lifecycleHooks struct {
	*fake
	ctx           context.Context
	releaseCtxErr error
	released      bool
	shutdownErr   error
}

func (h *lifecycleHooks) Quiesce(ctx context.Context) (func() error, error) {
	h.add("quiesce")
	h.ctx = ctx
	return func() error { h.add("release"); h.released = true; h.releaseCtxErr = ctx.Err(); return nil }, nil
}
func (h *lifecycleHooks) Shutdown() error { h.add("shutdown"); return h.shutdownErr }

func TestCleanupReleaseContextLifecycle(t *testing.T) {
	for _, how := range []string{"protocol", "cancel", "eof", "shutdown failure"} {
		t.Run(how, func(t *testing.T) {
			a, b := pair(t)
			defer b.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &fake{}
			h := &lifecycleHooks{fake: f}
			if how == "shutdown failure" {
				h.shutdownErr = errors.New("shutdown failure")
			}
			done := make(chan error, 1)
			go func() { done <- Run(ctx, a, "id", f, h) }()
			r := bufio.NewReader(b)
			line(t, r, fmt.Sprintf("READY %d id", os.Getpid()))
			if _, err := fmt.Fprintln(b, "QUIESCE"); err != nil {
				t.Fatal(err)
			}
			line(t, r, "QUIESCED")
			switch how {
			case "cancel":
				cancel()
			case "eof":
				if err := b.Close(); err != nil {
					t.Fatal(err)
				}
			default:
				if _, err := fmt.Fprintln(b, "INVALID"); err != nil {
					t.Fatal(err)
				}
			}
			err := <-done
			if err == nil {
				t.Fatal("expected error")
			}
			if how == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if how == "eof" && !errors.Is(err, io.EOF) {
				t.Fatal(err)
			}
			if how == "shutdown failure" {
				if !errors.Is(err, h.shutdownErr) || h.released {
					t.Fatalf("err=%v released=%v", err, h.released)
				}
				return
			}
			if !h.released {
				t.Fatal("release not called")
			}
			if how == "protocol" && h.releaseCtxErr != nil {
				t.Fatalf("premature cancellation: %v", h.releaseCtxErr)
			}
			if (how == "cancel" || how == "eof") && !errors.Is(h.releaseCtxErr, context.Canceled) {
				t.Fatalf("expected canceled operation context: %v", h.releaseCtxErr)
			}
			if h.ctx.Err() == nil {
				t.Fatal("operation context not canceled on return")
			}
		})
	}
}

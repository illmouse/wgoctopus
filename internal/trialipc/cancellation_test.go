package trialipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

type waitingHooks struct {
	*fake
	stage   string
	entered chan struct{}
}

func (h *waitingHooks) Boot(ctx context.Context) error {
	h.add("boot")
	if h.stage == "boot" {
		close(h.entered)
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}
func (h *waitingHooks) Quiesce(ctx context.Context) (func() error, error) {
	h.add("quiesce")
	close(h.entered)
	<-ctx.Done()
	return func() error { h.add("release"); return nil }, ctx.Err()
}

func TestPeerClosesWithPendingFrameDuringHook(t *testing.T) {
	for _, stage := range []string{"boot", "quiesce"} {
		t.Run(stage, func(t *testing.T) {
			a, b := pair(t)
			defer b.Close()
			f := &fake{}
			h := &waitingHooks{fake: f, stage: stage, entered: make(chan struct{})}
			done := make(chan error, 1)
			go func() { done <- Run(context.Background(), a, "id", f, h) }()
			if stage == "quiesce" {
				line(t, bufio.NewReader(b), fmt.Sprintf("READY %d id", os.Getpid()))
				if _, err := fmt.Fprintln(b, "QUIESCE"); err != nil {
					t.Fatal(err)
				}
			}
			<-h.entered
			if _, err := fmt.Fprintln(b, "COMMIT"); err != nil {
				t.Fatal(err)
			}
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, io.EOF) || !errors.Is(err, context.Canceled) {
				t.Fatalf("cause: %v", err)
			}
			f.mu.Lock()
			got := strings.Join(f.events, ",")
			f.mu.Unlock()
			want := "close,boot,close,shutdown,drain"
			if stage == "quiesce" {
				want = "close,boot,quiesce,close,shutdown,drain,release"
			}
			if got != want {
				t.Fatalf("events %q want %q", got, want)
			}
		})
	}
}

type barrierGate struct {
	*fake
	entered chan context.Context
	proceed chan struct{}
}

func (g *barrierGate) Open(ctx context.Context) error {
	g.entered <- ctx
	<-g.proceed
	if err := ctx.Err(); err != nil {
		return err
	}
	g.add("open")
	return nil
}

func TestCancellationAtOpenBarrier(t *testing.T) {
	for _, how := range []string{"cancel", "eof"} {
		t.Run(how, func(t *testing.T) {
			a, b := pair(t)
			defer b.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &fake{}
			g := &barrierGate{fake: f, entered: make(chan context.Context, 1), proceed: make(chan struct{})}
			done := make(chan error, 1)
			go func() { done <- Run(ctx, a, "id", g, f) }()
			r := bufio.NewReader(b)
			line(t, r, fmt.Sprintf("READY %d id", os.Getpid()))
			if _, err := fmt.Fprintln(b, "QUIESCE"); err != nil {
				t.Fatal(err)
			}
			line(t, r, "QUIESCED")
			if _, err := fmt.Fprintln(b, "COMMIT"); err != nil {
				t.Fatal(err)
			}
			openCtx := <-g.entered
			if how == "cancel" {
				cancel()
			} else if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			<-openCtx.Done()
			close(g.proceed)
			err := <-done
			want := error(context.Canceled)
			if how == "eof" {
				want = io.EOF
			}
			if !errors.Is(err, want) {
				t.Fatalf("cause %v want %v", err, want)
			}
			f.mu.Lock()
			got := strings.Join(f.events, ",")
			f.mu.Unlock()
			if got != "close,boot,quiesce,release,close,shutdown,drain" {
				t.Fatal(got)
			}
		})
	}
}

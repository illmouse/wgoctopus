package trialipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

type drainFailure struct {
	*failingCleanup
	drainErr error
}

func (f *drainFailure) Drain() error { f.add("drain"); return f.drainErr }

func TestCleanupRetainsExclusionOnFailure(t *testing.T) {
	for _, stage := range []string{"shutdown", "drain"} {
		t.Run(stage, func(t *testing.T) {
			a, b := pair(t)
			defer b.Close()
			sentinel := errors.New(stage)
			f := &drainFailure{failingCleanup: &failingCleanup{fake: &fake{}}}
			if stage == "shutdown" {
				f.shutdownErr = sentinel
			} else {
				f.drainErr = sentinel
			}
			done := make(chan error, 1)
			go func() { done <- Run(context.Background(), a, "id", f, f) }()
			line(t, bufio.NewReader(b), fmt.Sprintf("READY %d id", os.Getpid()))
			if _, err := fmt.Fprintln(b, "QUIESCE"); err != nil {
				t.Fatal(err)
			}
			err := <-done
			if !errors.Is(err, sentinel) || !strings.Contains(err.Error(), "quiesce failed") {
				t.Fatal(err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if got := strings.Join(f.events, ","); got != "close,boot,quiesce,close,shutdown,drain" {
				t.Fatal(got)
			}
		})
	}
}

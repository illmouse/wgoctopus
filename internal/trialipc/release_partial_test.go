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

type partialRelease struct {
	*fake
	releaseErr   error
	releasedPart bool
	failQuiesce  bool
}

func (f *partialRelease) Quiesce(context.Context) (func() error, error) {
	f.add("quiesce")
	release := func() error {
		f.add("release")
		f.releasedPart = true
		return f.releaseErr
	}
	if f.failQuiesce {
		return release, errors.New("quiesce failed")
	}
	return release, nil
}

func TestPartialReleaseFailureFailsClosed(t *testing.T) {
	for _, cleanup := range []bool{false, true} {
		name := "commit"
		if cleanup {
			name = "cleanup"
		}
		t.Run(name, func(t *testing.T) {
			a, b := pair(t)
			defer b.Close()
			sentinel := errors.New("partial release")
			f := &partialRelease{fake: &fake{}, releaseErr: sentinel, failQuiesce: cleanup}
			done := make(chan error, 1)
			go func() { done <- Run(context.Background(), a, "id", f, f) }()
			r := bufio.NewReader(b)
			line(t, r, fmt.Sprintf("READY %d id", os.Getpid()))
			if _, err := fmt.Fprintln(b, "QUIESCE"); err != nil {
				t.Fatal(err)
			}
			if !cleanup {
				line(t, r, "QUIESCED")
				if _, err := fmt.Fprintln(b, "COMMIT"); err != nil {
					t.Fatal(err)
				}
			}
			err := <-done
			if !errors.Is(err, sentinel) {
				t.Fatalf("release error not observable: %v", err)
			}
			if !f.releasedPart {
				t.Fatal("partial release not simulated")
			}
			if got := strings.Join(f.events, ","); got != "close,boot,quiesce,release,close,shutdown,drain" && (!cleanup || got != "close,boot,quiesce,close,shutdown,drain,release") {
				t.Fatalf("unexpected operations: %s", got)
			}
			if frame, err := r.ReadString('\n'); frame != "" || !errors.Is(err, io.EOF) {
				t.Fatalf("unexpected frame %q: %v", frame, err)
			}
		})
	}
}

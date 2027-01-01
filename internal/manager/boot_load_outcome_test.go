package manager

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBootLoadOutcomeWithConcurrentMutation(t *testing.T) {
	loadErr := errors.New("injected load failure")
	for _, outcome := range []string{"missing", "error"} {
		for _, mutation := range []string{"none", "success", "partial apply", "reviewed partial"} {
			t.Run(outcome+"/"+mutation, func(t *testing.T) {
				m, _, _, _ := bindManager()
				s := &bootRaceStore{entered: make(chan struct{}), release: make(chan struct{}), noFound: outcome == "missing"}
				if outcome == "error" {
					s.loadErr = loadErr
				}
				if mutation == "partial apply" {
					s.failAfterWrite = true
				}
				m.Store = s
				done := make(chan error, 1)
				go func() { done <- m.Boot(context.Background(), time.Hour) }()
				waitBootSignal(t, s.entered)
				newer := bindState("192.0.2.1")
				newer.Revision = 43
				var applyErr error
				switch mutation {
				case "success", "partial apply":
					applyErr = m.Apply(newer, true)
					if (applyErr != nil) != (mutation == "partial apply") {
						t.Fatalf("apply: %v", applyErr)
					}
				case "reviewed partial":
					m.mu.Lock()
					m.recordFrozenFailure("test")
					m.notifyBoot(errors.New("reviewed execution failed"))
					m.mu.Unlock()
				}
				close(s.release)
				err := waitBootResult(t, done)
				switch mutation {
				case "none":
					if outcome == "error" && !errors.Is(err, loadErr) {
						t.Fatalf("lost load error: %v", err)
					}
					if outcome == "missing" && err != nil {
						t.Fatalf("missing: %v", err)
					}
				case "success":
					if err != nil {
						t.Fatalf("successful superseding apply: %v", err)
					}
					got, rev, verified := m.StateSnapshot()
					if rev != 43 || !verified || got.Checksum() != newer.Checksum() {
						t.Fatalf("snapshot: revision=%d verified=%v", rev, verified)
					}
				case "partial apply":
					if !errors.Is(err, applyErr) {
						t.Fatalf("lost apply failure: %v", err)
					}
					s.mu.Lock()
					if s.saves != 1 || s.value.Checksum() != newer.Checksum() {
						t.Error("boot overwrote partial apply")
					}
					s.mu.Unlock()
				case "reviewed partial":
					if !errors.Is(err, ErrBootSuperseded) {
						t.Fatalf("expected recovery error: %v", err)
					}
				}
			})
		}
	}
}

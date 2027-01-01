package manager

import (
	"errors"
	"github.com/illmouse/wgoctopus/internal/state"
	"testing"
)

func TestPeriodicRecoveryRequiresSuccessfulSaveAfterAmbiguousRename(t *testing.T) {
	for _, afterRename := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-rename", true: "after-rename"}[afterRename], func(t *testing.T) {
			s := &periodicRecoveryStore{value: state.State{Revision: 1}, found: true, failSave: true, writeBeforeError: afterRename}
			m := &Manager{Store: s, Hop: &periodicRecoveryHop{}}
			if err := m.ApplyRevision(periodicRecoveryCandidate()); !errors.Is(err, errPeriodicInjected) {
				t.Fatalf("apply: %v", err)
			}
			err := periodicRecoveryRun(m)
			if afterRename {
				if !errors.Is(err, errPeriodicInjected) {
					t.Fatalf("recovery must retry durability: %v", err)
				}
				_, rev, verified := m.StateSnapshot()
				if rev == 2 || verified {
					t.Fatalf("uncommitted revision=%d verified=%t", rev, verified)
				}
				s.failSave = false
				if err := periodicRecoveryRun(m); err != nil {
					t.Fatalf("retry: %v", err)
				}
			} else if err != nil {
				t.Fatalf("old state recovery: %v", err)
			}
			_, rev, verified := m.StateSnapshot()
			want := int64(1)
			if afterRename {
				want = 2
			}
			if rev != want || !verified {
				t.Fatalf("revision=%d verified=%t", rev, verified)
			}
		})
	}
}

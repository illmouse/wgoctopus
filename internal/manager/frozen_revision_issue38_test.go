package manager

import (
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
)

func TestFrozenFailureKeepsLastKnownRevision(t *testing.T) {
	saved := state.State{Revision: 42}
	m := &Manager{desired: saved, appliedRevision: 42, checksum: saved.Checksum(), runtimeVerified: true, applyVerified: true}
	m.recordFrozenFailure("test")
	got, revision, verified := m.StateSnapshot()
	if revision != 42 || got.Checksum() != saved.Checksum() || m.Checksum() != saved.Checksum() || verified {
		t.Fatalf("failure lost last known revision or retained verification: revision=%d verified=%v", revision, verified)
	}
}

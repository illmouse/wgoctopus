package manager

import "testing"

func TestFrozenStateRejectsQueuedRestart(t *testing.T) {
	m := &Manager{restartEligible: map[string]uint64{"wg0": 7}}
	m.mu.Lock()
	done, started := make(chan struct{}), make(chan struct{})
	admitted := false
	go func() {
		close(started)
		m.admitRestart("wg0", 7, func(func() error) { admitted = true })
		close(done)
	}()
	<-started
	m.frozenPartial = true
	m.mu.Unlock()
	<-done
	if admitted {
		t.Fatal("restart admitted after frozen failure")
	}
	if m.TryKeep(func() { t.Error("keep admitted after frozen failure") }) {
		t.Fatal("TryKeep succeeded in frozen state")
	}
}

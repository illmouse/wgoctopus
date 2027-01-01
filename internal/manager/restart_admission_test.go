package manager

import (
	"testing"
	"time"
)

func TestRestartAdmissionSerializesAndRejectsStale(t *testing.T) {
	m := &Manager{restartEligible: map[string]uint64{"wg0": 1}}
	m.mu.Lock()
	started, done := make(chan struct{}), make(chan struct{})
	go func() {
		close(started)
		m.admitRestart("wg0", 1, func(func() error) { t.Error("stale restart admitted") })
		close(done)
	}()
	<-started
	m.stateMu.Lock()
	m.restartEligible["wg0"] = 2
	m.stateMu.Unlock()
	m.mu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("admission blocked")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done = make(chan struct{})
	go func() { m.admitRestart("wg0", 2, func(func() error) { close(entered); <-release }); close(done) }()
	<-entered
	if m.mu.TryLock() {
		m.mu.Unlock()
		t.Error("manager lock not held during restart")
	}
	close(release)
	<-done
}

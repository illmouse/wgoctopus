package api

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"
)

type pausedRegistration struct {
	context.Context
	entered, resume chan struct{}
}

func (c *pausedRegistration) Value(key any) any { return nil }

func (c *pausedRegistration) AfterFunc(f func()) func() bool {
	close(c.entered)
	<-c.resume
	return context.AfterFunc(c.Context, f)
}
func waitGate(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for gate")
		}
		runtime.Gosched()
	}
}
func TestGateRegistrationAgainstStop(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &pausedRegistration{Context: ctx, entered: make(chan struct{}), resume: make(chan struct{})}
	g := &TrialGate{}
	done := make(chan struct{})
	go func() { g.Watch(c, r); close(done) }()
	<-c.entered
	stopped := make(chan struct{})
	go func() { g.Stop(); close(stopped) }()
	waitGate(t, func() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.stopped })
	select {
	case <-stopped:
		t.Fatal("Stop returned before watcher exited")
	default:
	}
	close(c.resume)
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop blocked")
	}
	<-done
	if g.Allowed() {
		t.Fatal("gate open after Stop")
	}
}
func TestGateWatchRejectedAfterStop(t *testing.T) {
	g := &TrialGate{}
	g.Stop()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	g.Watch(context.Background(), r)
	if _, err := r.Read(make([]byte, 1)); err == nil {
		t.Fatal("rejected reader not closed")
	}
}
func TestGateDuplicateRegistrationKeepsReader(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &pausedRegistration{Context: ctx, entered: make(chan struct{}), resume: make(chan struct{})}
	g := &TrialGate{}
	done := make(chan struct{})
	go func() { g.Watch(c, r); close(done) }()
	<-c.entered
	g.Watch(context.Background(), r)
	if _, err := w.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	close(c.resume)
	waitGate(t, g.Allowed)
	g.Stop()
	<-done
}
func TestGateCancellationAfterCommit(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := &TrialGate{}
	done := make(chan struct{})
	go func() { g.Watch(ctx, r); close(done) }()
	if _, err := w.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	waitGate(t, g.Allowed)
	release, ok := g.acquire()
	if !ok {
		t.Fatal("not admitted")
	}
	cancel()
	if g.Allowed() {
		t.Fatal("allowed after cancellation")
	}
	if _, ok := g.acquire(); ok {
		t.Fatal("admitted after cancellation")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watch blocked")
	}
	stopped := make(chan struct{})
	go func() { g.Stop(); close(stopped) }()
	waitGate(t, func() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.idle != nil })
	select {
	case <-stopped:
		t.Fatal("Stop did not wait for operation")
	default:
	}
	release()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop blocked")
	}
}

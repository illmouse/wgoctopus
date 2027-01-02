package api

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestTrialGateEOFBeforeByteFailsClosed(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	g := &TrialGate{}
	done := make(chan struct{})
	go func() { g.Watch(context.Background(), r); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watch did not return on EOF")
	}
	defer g.Stop()
	if g.Allowed() {
		t.Fatal("EOF opened gate")
	}
	if release, ok := g.acquire(); ok {
		release()
		t.Fatal("EOF admitted operation")
	}
}

func TestTrialGateByteThenEOFDoesNotRequireDurabilityProof(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	g := &TrialGate{}
	done := make(chan struct{})
	go func() { g.Watch(context.Background(), r); close(done) }()
	defer func() { g.Stop(); <-done }()
	// The pipe contains only byte 1 followed by EOF, with no durability proof.
	waitGate(t, g.Allowed)
	release, ok := g.acquire()
	if !ok {
		t.Fatal("EOF after byte 1 revoked admission")
	}
	release()
	select {
	case <-done:
		t.Fatal("watch returned after EOF following byte 1")
	default:
	}
}

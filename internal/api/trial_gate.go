package api

import (
	"context"
	"io"
	"os"
	"sync"
)

// TrialGate opens when Watch reads byte 1. The controller is responsible for
// ensuring a durable commit before sending it; Watch does not verify durability.
// Watch takes ownership of a pollable *os.File pipe.
type TrialGate struct {
	mu                      sync.Mutex
	open, stopped, watching bool
	reader                  *os.File
	ctx                     context.Context
	watchDone               chan struct{}
	stopCh                  chan struct{}
	active                  int
	idle                    *sync.Cond
}

func (g *TrialGate) Allowed() bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open && !g.stopped && (g.ctx == nil || g.ctx.Err() == nil)
}

// acquire atomically admits an operation; release must run after its effects.
func (g *TrialGate) acquire() (func(), bool) {
	if g == nil {
		return func() {}, true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open || g.stopped || (g.ctx != nil && g.ctx.Err() != nil) {
		return nil, false
	}
	g.active++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.active--
		if g.active == 0 && g.idle != nil {
			g.idle.Broadcast()
		}
	}, true
}

// close prevents new admissions and interrupts an outstanding pipe read.
func (g *TrialGate) close() {
	g.mu.Lock()
	if !g.stopped && g.stopCh != nil {
		close(g.stopCh)
	}
	g.stopped = true
	g.open = false
	if g.reader != nil {
		_ = g.reader.Close()
	}
	g.mu.Unlock()
}

// Watch may be called once. The pipe must support interruption by Close, as
// with an os.Pipe created in this process. EOF before byte 1 and invalid bytes
// fail closed. After byte 1, Watch does not read again: subsequent EOF is not
// observed and does not revoke admission. Stop waits for the registered watcher;
// later registrations are rejected.
func (g *TrialGate) Watch(ctx context.Context, r *os.File) {
	g.mu.Lock()
	if g.stopped || g.watching {
		// Do not close the active watcher when it is registered twice.
		if r != g.reader {
			_ = r.Close()
		}
		g.mu.Unlock()
		return
	}
	g.watching = true
	g.ctx = ctx
	g.reader = r
	g.watchDone = make(chan struct{})
	g.stopCh = make(chan struct{})
	done := g.watchDone
	g.mu.Unlock()
	defer func() {
		_ = r.Close()
		g.mu.Lock()
		g.reader = nil
		close(done)
		g.mu.Unlock()
	}()
	cancelWatch := context.AfterFunc(ctx, g.close)
	defer cancelWatch()
	var b [1]byte
	n, err := io.ReadFull(r, b[:])
	g.mu.Lock()
	if n == 1 && err == nil && b[0] == 1 && ctx.Err() == nil && !g.stopped {
		g.open = true
	}
	opened := g.open
	g.mu.Unlock()
	if !opened {
		return
	}
	// Keep cancellation observation alive after admission, until Stop.
	select {
	case <-ctx.Done():
		g.close()
	case <-g.stopCh:
	}
}

func (g *TrialGate) Stop() {
	if g == nil {
		return
	}
	g.close()
	g.mu.Lock()
	done := g.watchDone
	if g.idle == nil {
		g.idle = sync.NewCond(&g.mu)
	}
	for g.active != 0 {
		g.idle.Wait()
	}
	g.mu.Unlock()
	if done != nil {
		<-done
	}
}

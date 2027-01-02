package api

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/illmouse/wgoctopus/internal/trialipc"
)

// TrialRuntime must stop and drain all non-HTTP state writers, durably sync
// state, and retain exclusion until release. Quiesce must honor cancellation
// and return a release function on partial acquisition. Cancellation must not
// release exclusion; release must work after cancellation. Shutdown must stop
// writers without releasing exclusion, including on failure. No production
// implementation of this durability contract is implied.
type TrialRuntime interface {
	Boot(context.Context) error
	Quiesce(context.Context) (func() error, error)
	Shutdown() error
}

type sessionGate struct{ g *TrialGate }

func (s sessionGate) Close() error {
	s.g.mu.Lock()
	s.g.open = false
	s.g.mu.Unlock()
	return nil
}

func (s sessionGate) Drain() error {
	s.g.mu.Lock()
	if s.g.idle == nil {
		s.g.idle = sync.NewCond(&s.g.mu)
	}
	for s.g.active != 0 {
		s.g.idle.Wait()
	}
	s.g.mu.Unlock()
	return nil
}

func (s sessionGate) Open(ctx context.Context) error {
	s.g.mu.Lock()
	defer s.g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.g.stopped || s.g.watching {
		return errors.New("trial gate unavailable")
	}
	s.g.ctx = ctx
	s.g.open = true
	return nil
}

// RunTrialSession composes HTTP admission with the IPC protocol. The dedicated
// gate must start closed and must not be used by Watch or another session.
func RunTrialSession(ctx context.Context, conn net.Conn, nonce string, gate *TrialGate, runtime TrialRuntime) error {
	if gate == nil || runtime == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return errors.New("trial requires gate and durable runtime")
	}
	return trialipc.Run(ctx, conn, nonce, sessionGate{gate}, runtime)
}

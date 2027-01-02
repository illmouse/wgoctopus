// Package trialipc implements an isolated agent-side trial control session.
// It does not establish that a supervisor has durably committed anything.
package trialipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

const maxFrame = 256

// Gate must initially deny admission. Close revokes admission without waiting; Drain waits for admitted work. Open checks ctx at its admission linearization point.
// Cancellation after that point is handled by Close. An unobserved EOF cannot
// prevent opening.
type Gate interface {
	Close() error
	Drain() error
	Open(context.Context) error
}

// Boot and Quiesce honor cancellation, which may occur before cleanup. Quiesce
// returns a release even on partial acquisition when resources need releasing.
// Release must work after cancellation and cancellation must not release
// exclusion. Shutdown stops writers without releasing exclusion, even on
// failure. If cleanup fails before release, Run does not call release. Release
// may fail after partially releasing exclusion, leaving its state uncertain.
// On any release error the caller must keep the process isolated; Run does not
// retry release or open the gate. Exclusion depends on the Hooks backend.
type Hooks interface {
	Boot(context.Context) error
	Quiesce(context.Context) (release func() error, err error)
	Shutdown() error
}

// Run owns conn and keeps supervising after OPENED until shutdown or failure.
// nonce identifies this launch, supplied by its caller over a trusted channel.
// The supervisor must authenticate the endpoint and make its own durable commit
// before sending COMMIT. Receipt of COMMIT is not proof of durability.
func Run(ctx context.Context, conn net.Conn, nonce string, gate Gate, hooks Hooks) (err error) {
	if gate == nil || hooks == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return errors.New("trial requires gate and hooks")
	}
	parent := ctx
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if conn != nil {
		defer conn.Close()
	}
	var release func() error
	defer func() {
		closeErr := gate.Close()
		shutdownErr := hooks.Shutdown()
		drainErr := gate.Drain()
		err = errors.Join(err, closeErr, shutdownErr, drainErr)
		if release != nil && closeErr == nil && shutdownErr == nil && drainErr == nil {
			err = errors.Join(err, release())
		}
	}()
	if err = gate.Close(); err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return err
	}
	if conn == nil {
		return errors.New("missing supervisor connection")
	}
	if nonce == "" || len(nonce) > 128 || strings.ContainsAny(nonce, " \r\n\t") {
		return errors.New("invalid launch identity")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	type result struct {
		frame string
		err   error
	}
	frames := make(chan result, 4)
	go func() {
		r := bufio.NewReaderSize(conn, maxFrame+1)
		for {
			b, e := r.ReadSlice('\n')
			if e == nil && len(b) > maxFrame {
				e = errors.New("frame too large")
			}
			if e != nil {
				if errors.Is(e, io.EOF) && len(b) != 0 {
					e = io.ErrUnexpectedEOF
				}
				cancel(e)
				return
			}
			select {
			case frames <- result{frame: string(b[:len(b)-1])}:
			case <-ctx.Done():
				return
			default:
				cancel(errors.New("too many pending frames"))
				return
			}
		}
	}()
	send := func(s string) error {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		n, e := io.WriteString(conn, s+"\n")
		if e != nil && ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if e == nil && n != len(s)+1 {
			return io.ErrShortWrite
		}
		return e
	}
	receive := func(want string) error {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case f := <-frames:
			if parent.Err() != nil {
				return context.Cause(parent)
			}
			if f.err != nil {
				return f.err
			}
			if f.frame != want {
				return fmt.Errorf("unexpected frame %q, want %q", f.frame, want)
			}
			return nil
		}
	}
	if err = hooks.Boot(ctx); err != nil {
		return errors.Join(err, context.Cause(ctx))
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err = send(fmt.Sprintf("READY %d %s", os.Getpid(), nonce)); err != nil {
		return err
	}
	if err = receive("QUIESCE"); err != nil {
		return err
	}
	release, err = hooks.Quiesce(ctx)
	if err != nil {
		return errors.Join(err, context.Cause(ctx))
	}
	if release == nil {
		return errors.New("quiescence returned no release")
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err = send("QUIESCED"); err != nil {
		return err
	}
	if err = receive("COMMIT"); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err = release(); err != nil {
		release = nil
		return err
	}
	release = nil
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	if err = gate.Open(ctx); err != nil {
		return errors.Join(err, context.Cause(ctx))
	}
	if err = send("OPENED"); err != nil {
		return err
	}
	// A queued SHUTDOWN precedes EOF on the stream; other failures win.
	if err = receive("SHUTDOWN"); errors.Is(err, io.EOF) {
		select {
		case f := <-frames:
			if parent.Err() == nil {
				if f.frame == "SHUTDOWN" {
					return nil
				}
				return fmt.Errorf("unexpected frame %q, want %q", f.frame, "SHUTDOWN")
			}
		default:
		}
	}
	if parent.Err() != nil {
		return errors.Join(err, context.Cause(parent), context.Cause(ctx))
	}
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, io.EOF) {
		return errors.Join(err, cause)
	}
	return err
}

package trialipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type signalWrite struct {
	net.Conn
	entered chan struct{}
}

func (c *signalWrite) Write(p []byte) (int, error) { close(c.entered); return c.Conn.Write(p) }

func TestCancelFullSocketWrite(t *testing.T) {
	a, b := pair(t)
	defer b.Close()
	raw, err := a.(*net.UnixConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var fillErr error
	err = raw.Control(func(fd uintptr) {
		if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, 4096); e != nil {
			fillErr = e
			return
		}
		for {
			_, e := unix.Write(int(fd), make([]byte, 4096))
			if e == unix.EAGAIN {
				break
			}
			if e != nil {
				fillErr = e
				return
			}
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, e := unix.Poll(p, 0)
		if e != nil || n != 0 {
			fillErr = fmt.Errorf("socket writable: %d %v", n, e)
		}
	})
	if err != nil || fillErr != nil {
		t.Fatalf("fill: %v %v", err, fillErr)
	}
	c := &signalWrite{Conn: a, entered: make(chan struct{})}
	ctx, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("cancel blocked send")
	done := make(chan error, 1)
	f := &fake{}
	go func() { done <- Run(ctx, c, "id", f, f) }()
	<-c.entered
	select {
	case e := <-done:
		t.Fatalf("write returned before cancel: %v", e)
	case <-time.After(20 * time.Millisecond):
	}
	cancel(cause)
	select {
	case e := <-done:
		if !errors.Is(e, cause) {
			t.Fatalf("cause: %v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked write not interrupted")
	}
}

type failingCleanup struct {
	*fake
	closeErr, releaseErr, shutdownErr error
}

func (f *failingCleanup) Close() error { f.add("close"); return f.closeErr }
func (f *failingCleanup) Quiesce(context.Context) (func() error, error) {
	f.add("quiesce")
	return func() error { f.add("release"); return f.releaseErr }, errors.New("quiesce failed")
}
func (f *failingCleanup) Shutdown() error { f.add("shutdown"); return f.shutdownErr }
func TestCleanupErrors(t *testing.T) {
	a, b := pair(t)
	defer b.Close()
	f := &failingCleanup{fake: &fake{}, releaseErr: errors.New("release"), shutdownErr: errors.New("shutdown")}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), a, "id", f, f) }()
	line(t, bufio.NewReader(b), fmt.Sprintf("READY %d id", os.Getpid()))
	fmt.Fprintln(b, "QUIESCE")
	e := <-done
	if errors.Is(e, f.releaseErr) || !errors.Is(e, f.shutdownErr) || !strings.Contains(e.Error(), "quiesce failed") {
		t.Fatal(e)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Join(f.events, ",") != "close,boot,quiesce,close,shutdown,drain" {
		t.Fatal(f.events)
	}
}

type shutdownBarrier struct {
	net.Conn
	read    chan struct{}
	written chan struct{}
	proceed chan struct{}
}

func (c *shutdownBarrier) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	if strings.Contains(string(p[:n]), "SHUTDOWN\n") {
		close(c.read)
	}
	return n, e
}
func (c *shutdownBarrier) Write(p []byte) (int, error) {
	n, e := c.Conn.Write(p)
	if string(p) == "OPENED\n" {
		close(c.written)
		<-c.proceed
	}
	return n, e
}
func TestExternalCancelAfterShutdownReceived(t *testing.T) {
	a, b := pair(t)
	defer b.Close()
	c := &shutdownBarrier{Conn: a, read: make(chan struct{}), written: make(chan struct{}), proceed: make(chan struct{})}
	ctx, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("external cancel")
	f := &fake{}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c, "id", f, f) }()
	r := bufio.NewReader(b)
	line(t, r, fmt.Sprintf("READY %d id", os.Getpid()))
	fmt.Fprintln(b, "QUIESCE")
	line(t, r, "QUIESCED")
	fmt.Fprintln(b, "COMMIT")
	line(t, r, "OPENED")
	<-c.written
	fmt.Fprintln(b, "SHUTDOWN")
	<-c.read
	cancel(cause)
	close(c.proceed)
	if e := <-done; !errors.Is(e, cause) {
		t.Fatalf("cause: %v", e)
	}
}

func TestQueueOverflow(t *testing.T) {
	a, b := pair(t)
	defer b.Close()
	f := &fake{}
	h := &waitingHooks{fake: f, stage: "boot", entered: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), a, "id", f, h) }()
	<-h.entered
	if _, e := fmt.Fprint(b, strings.Repeat("X\n", 5)); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-done:
		if !strings.Contains(e.Error(), "too many pending frames") {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("overflow not detected")
	}
}

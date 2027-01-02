package trialipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
)

// The wrapper signals entry into the real socket write while the peer is not reading.
type writeBarrier struct {
	net.Conn
	entered chan struct{}
	proceed chan struct{}
}

func (c *writeBarrier) Write(p []byte) (int, error) {
	close(c.entered)
	<-c.proceed
	return c.Conn.Write(p)
}

func TestSendCancellationCause(t *testing.T) {
	a, b := pair(t)
	defer b.Close()
	c := &writeBarrier{Conn: a, entered: make(chan struct{}), proceed: make(chan struct{})}
	ctx, cancel := context.WithCancelCause(context.Background())
	cause := errors.New("cancel write")
	f := &fake{}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, c, "id", f, f) }()
	<-c.entered
	cancel(cause)
	close(c.proceed)
	if err := <-done; !errors.Is(err, cause) {
		t.Fatalf("got %v", err)
	}
}

func TestShutdownThenEOF(t *testing.T) {
	a, b := pair(t)
	defer b.Close()
	f := &fake{}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), a, "id", f, f) }()
	r := bufio.NewReader(b)
	line(t, r, fmt.Sprintf("READY %d id", os.Getpid()))
	if _, err := fmt.Fprintln(b, "QUIESCE"); err != nil {
		t.Fatal(err)
	}
	line(t, r, "QUIESCED")
	if _, err := fmt.Fprintln(b, "COMMIT"); err != nil {
		t.Fatal(err)
	}
	line(t, r, "OPENED")
	if _, err := fmt.Fprintln(b, "SHUTDOWN"); err != nil {
		t.Fatal(err)
	}
	if err := b.(*net.UnixConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestEOFWithoutShutdown(t *testing.T) {
	a, b := pair(t)
	defer b.Close()
	f := &fake{}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), a, "id", f, f) }()
	r := bufio.NewReader(b)
	line(t, r, fmt.Sprintf("READY %d id", os.Getpid()))
	fmt.Fprintln(b, "QUIESCE")
	line(t, r, "QUIESCED")
	fmt.Fprintln(b, "COMMIT")
	line(t, r, "OPENED")
	if err := b.(*net.UnixConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, io.EOF) {
		t.Fatalf("got %v", err)
	}
}

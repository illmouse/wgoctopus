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
	"sync"
	"testing"
	"time"
)

type shutdownFailureConn struct {
	net.Conn
	opened, proceed, closed chan struct{}
	once                    sync.Once
}

func (c *shutdownFailureConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if string(p) == "OPENED\n" {
		close(c.opened)
		<-c.proceed
	}
	return n, err
}

func (c *shutdownFailureConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

func TestShutdownThenReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name, suffix, want string
		truncated          bool
	}{
		{name: "oversized", suffix: strings.Repeat("x", maxFrame+1) + "\n", want: "buffer full"},
		{name: "overflow", suffix: strings.Repeat("x\n", 4), want: "too many pending frames"},
		{name: "truncated", suffix: "partial", truncated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := pair(t)
			defer b.Close()
			c := &shutdownFailureConn{Conn: a, opened: make(chan struct{}), proceed: make(chan struct{}), closed: make(chan struct{})}
			f := &fake{}
			done := make(chan error, 1)
			go func() { done <- Run(context.Background(), c, "id", f, f) }()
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
			<-c.opened
			if _, err := fmt.Fprint(b, "SHUTDOWN\n"+tc.suffix); err != nil {
				t.Fatal(err)
			}
			if tc.truncated {
				if err := b.(*net.UnixConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-c.closed:
			case <-time.After(time.Second):
				t.Fatal("reader did not report failure")
			}
			close(c.proceed)
			err := <-done
			if tc.truncated {
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("got %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if got := strings.Join(f.events, ","); got != "close,boot,quiesce,release,open,close,shutdown,drain" {
				t.Fatal(got)
			}
		})
	}
}

func TestQueuedInvalidBeforeShutdownAndEOF(t *testing.T) {
	a, b := pair(t)
	defer b.Close()
	c := &shutdownFailureConn{Conn: a, opened: make(chan struct{}), proceed: make(chan struct{}), closed: make(chan struct{})}
	f := &fake{}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), c, "id", f, f) }()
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
	<-c.opened
	if _, err := fmt.Fprint(b, "INVALID\nSHUTDOWN\n"); err != nil {
		t.Fatal(err)
	}
	if err := b.(*net.UnixConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.closed:
	case <-time.After(time.Second):
		t.Fatal("reader did not observe EOF")
	}
	close(c.proceed)
	if err := <-done; err == nil || !strings.Contains(err.Error(), `unexpected frame "INVALID", want "SHUTDOWN"`) {
		t.Fatalf("got %v, want invalid frame error", err)
	}
}

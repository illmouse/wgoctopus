package trialipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type fake struct {
	mu                sync.Mutex
	events            []string
	bootErr, quietErr error
}

func (f *fake) add(s string) { f.mu.Lock(); defer f.mu.Unlock(); f.events = append(f.events, s) }
func (f *fake) Close() error { f.add("close"); return nil }
func (f *fake) Drain() error { f.add("drain"); return nil }
func (f *fake) Open(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.add("open")
	return nil
}
func (f *fake) Boot(context.Context) error { f.add("boot"); return f.bootErr }
func (f *fake) Quiesce(context.Context) (func() error, error) {
	f.add("quiesce")
	return func() error { f.add("release"); return nil }, f.quietErr
}
func (f *fake) Shutdown() error { f.add("shutdown"); return nil }
func pair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	files := []*os.File{os.NewFile(uintptr(fd[0]), "a"), os.NewFile(uintptr(fd[1]), "b")}
	var c [2]net.Conn
	for i, f := range files {
		c[i], err = net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		c[i].SetDeadline(time.Now().Add(2 * time.Second))
	}
	return c[0], c[1]
}
func line(t *testing.T, r *bufio.Reader, want string) {
	t.Helper()
	got, e := r.ReadString('\n')
	if e != nil || got != want+"\n" {
		t.Fatalf("got %q %v want %q", got, e, want)
	}
}
func TestSession(t *testing.T) {
	a, b := pair(t)
	defer b.Close()
	f := &fake{}
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), a, "launch", f, f) }()
	r := bufio.NewReader(b)
	line(t, r, fmt.Sprintf("READY %d launch", os.Getpid()))
	fmt.Fprintln(b, "QUIESCE")
	line(t, r, "QUIESCED")
	f.mu.Lock()
	before := strings.Join(f.events, ",")
	f.mu.Unlock()
	if strings.Contains(before, "open") || strings.Contains(before, "release") {
		t.Fatal(before)
	}
	fmt.Fprintln(b, "COMMIT")
	line(t, r, "OPENED")
	fmt.Fprintln(b, "SHUTDOWN")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if got := strings.Join(f.events, ","); got != "close,boot,quiesce,release,open,close,shutdown,drain" {
		t.Fatal(got)
	}
}
func TestFailures(t *testing.T) {
	for _, tc := range []struct {
		name, frame string
		boot, quiet bool
	}{{name: "eof"}, {name: "invalid", frame: "COMMIT"}, {name: "oversize", frame: strings.Repeat("X", 300)}, {name: "boot", boot: true}, {name: "quiesce", frame: "QUIESCE", quiet: true}} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := pair(t)
			defer b.Close()
			f := &fake{}
			if tc.boot {
				f.bootErr = errors.New("boot")
			}
			if tc.quiet {
				f.quietErr = errors.New("quiet")
			}
			done := make(chan error, 1)
			go func() { done <- Run(context.Background(), a, "id", f, f) }()
			if !tc.boot {
				line(t, bufio.NewReader(b), fmt.Sprintf("READY %d id", os.Getpid()))
				if tc.frame == "" {
					b.Close()
				} else {
					fmt.Fprintln(b, tc.frame)
				}
			}
			if err := <-done; err == nil {
				t.Fatal("expected failure")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			got := strings.Join(f.events, ",")
			if strings.Contains(got, "open") || !strings.Contains(got, "shutdown") || (tc.quiet && !strings.Contains(got, "release")) {
				t.Fatal(got)
			}
		})
	}
}
func TestMissingAndCancel(t *testing.T) {
	f := &fake{}
	if Run(context.Background(), nil, "id", f, f) == nil {
		t.Fatal("missing supervisor accepted")
	}
	a, b := pair(t)
	defer b.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	f = &fake{}
	go func() { done <- Run(ctx, a, "id", f, f) }()
	line(t, bufio.NewReader(b), fmt.Sprintf("READY %d id", os.Getpid()))
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancellation accepted")
	}
}

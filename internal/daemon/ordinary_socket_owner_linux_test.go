package daemon

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type otherPID struct{ *launchRaceProcess }

func (otherPID) PID() int { return os.Getpid() + 1 }

func TestOrdinaryReadinessRejectsDifferentSocketPID(t *testing.T) {
	for _, restart := range []bool{false, true} {
		name := "start"
		if restart {
			name = "restart"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			listener, err := net.Listen("unix", filepath.Join(dir, "wg0.sock"))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			process := otherPID{&launchRaceProcess{stopped: make(chan struct{})}}
			children := make(chan Process, 1)
			children <- process
			s := &Supervisor{Config: Config{SockDir: dir, Runner: generationTestRunner{children}, StartTimeout: 30 * time.Millisecond}}
			if restart {
				if _, err := s.waitSocket(context.Background(), "wg0", processLaunch{process: process}); err == nil {
					t.Fatal("restart accepted a foreign listener")
				}
			} else if err := s.StartBound(context.Background(), "wg0", ""); err == nil {
				t.Fatal("start accepted a foreign listener")
			}
			if err := s.Stop("wg0"); err == nil {
				t.Fatal("stop claimed ownership of a foreign socket")
			}
			conn, err := net.DialTimeout("unix", filepath.Join(dir, "wg0.sock"), time.Second)
			if err != nil {
				t.Fatalf("foreign socket no longer reachable: %v", err)
			}
			conn.Close()
		})
	}
}

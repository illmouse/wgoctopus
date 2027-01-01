package daemon

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestStopDuringReadinessRejectsConcurrentStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &launchRaceProcess{stopped: make(chan struct{}), waitEntered: make(chan struct{}), releaseWait: make(chan struct{})}
		r := &launchRaceRunner{entered: make(chan struct{}), release: make(chan struct{}), process: p}
		s := &Supervisor{Config: Config{SockDir: t.TempDir(), Runner: r, StartTimeout: time.Hour}}
		start := make(chan error, 1)
		go func() { start <- s.Start(context.Background(), "wg0") }()
		<-r.entered
		close(r.release)
		synctest.Wait()
		stop := make(chan error, 1)
		go func() { stop <- s.Stop("wg0") }()
		<-p.waitEntered
		if err := s.Start(context.Background(), "wg0"); err == nil {
			t.Error("concurrent start succeeded during stop")
		}
		select {
		case <-stop:
			t.Error("stop returned before process was reaped")
		default:
		}
		close(p.releaseWait)
		if err := <-stop; err != nil {
			t.Fatal(err)
		}
		if err := <-start; err == nil {
			t.Fatal("start succeeded after stop")
		}
		if s.LifecycleSnapshot("wg0").Present {
			t.Fatal("entry remains after stop")
		}
	})
}

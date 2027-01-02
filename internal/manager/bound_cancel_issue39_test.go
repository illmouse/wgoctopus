package manager

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/state"
)

func TestCompileBoundPlanCanceledWaitingForManager(t *testing.T) {
	m := &Manager{boundPlans: make(map[string]retainedPlan)}
	for i := 0; i < 127; i++ {
		m.boundPlans[fmt.Sprint(i)] = retainedPlan{expires: time.Now().Add(time.Hour)}
	}
	m.mu.Lock()
	locked := true
	defer func() {
		if locked {
			m.mu.Unlock()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := m.CompileBoundPlanContext(ctx, state.State{Revision: 1}); result <- err }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		b := make([]byte, 1<<20)
		n := runtime.Stack(b, true)
		waiting := false
		for _, stack := range bytes.Split(b[:n], []byte("\n\n")) {
			if bytes.Contains(stack, []byte("lockContext(")) && bytes.Contains(stack, []byte("(*Manager).CompileBoundPlanContext(")) {
				waiting = true
				break
			}
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("compile did not block on manager mutex")
		}
		runtime.Gosched()
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation blocked on manager mutex")
	}
	m.mu.Unlock()
	locked = false
	if err := ctx.Err(); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v", err)
	}
	m.mu.Lock()
	if len(m.boundPlans) != 127 {
		t.Errorf("retained %d plans, want 127", len(m.boundPlans))
	}
	m.mu.Unlock()
}

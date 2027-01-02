package manager

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/state"
)

func TestPreviewContextCanceledWhileManagerLocked(t *testing.T) {
	tests := []struct {
		name string
		call func(context.Context, *Manager) error
	}{
		{"plan", func(ctx context.Context, m *Manager) error {
			_, err := m.PreviewPlanContext(ctx, state.State{})
			return err
		}},
		{"devices", func(ctx context.Context, m *Manager) error {
			_, err := m.PreviewDevicesContext(ctx, state.State{})
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &Manager{}
			m.mu.Lock()
			defer m.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			started := make(chan struct{})
			result := make(chan error, 1)
			go func() { close(started); result <- tt.call(ctx, m) }()
			<-started
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("blocked after cancellation")
			}
		})
	}
}

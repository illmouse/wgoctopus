package manager

import (
	"context"
	"log/slog"
	"time"
)

// ReconcilePeriodically restores the latest persisted state until cancellation or shutdown.
// Boot must complete before this method is called.
func (m *Manager) ReconcilePeriodically(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		m.mu.Lock()
		if m.stopped || ctx.Err() != nil {
			m.mu.Unlock()
			return
		}
		if m.bootChanged == nil {
			m.bootChanged = make(chan struct{})
		}
		changed := m.bootChanged
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-changed:
			continue
		case <-ticker.C:
		}
		m.mu.Lock()
		if m.stopped || ctx.Err() != nil {
			m.mu.Unlock()
			return
		}
		err := m.reconcilePersistedLocked(ctx)
		m.mu.Unlock()
		if err != nil && ctx.Err() == nil {
			slog.Warn("periodic reconcile failed", "error", err)
		}
	}
}

func (m *Manager) reconcilePersistedLocked(ctx context.Context) (result error) {
	m.readinessReconcile = false
	defer func() {
		if result == nil && m.Store != nil {
			m.readinessBoot = true
			m.readinessReconcile = true
		}
	}()
	if m.Store == nil {
		return nil
	}
	if err := m.retireFrozenMarker(); err != nil {
		return err
	}
	v, found, err := m.Store.Load()
	if err != nil {
		return err
	}
	if !found {
		return m.cleanupUncommittedBoot(ctx)
	}
	// A failed save may have renamed this state without syncing the directory.
	// Re-save it before boot-mode apply can publish the revision as verified.
	if m.failedSaveChecksum != "" && v.Checksum() == m.failedSaveChecksum {
		if err := m.Store.Save(v); err != nil {
			return err
		}
	}
	return m.applyLocked(ctx, v, true, true)
}

package manager

// Ready checks persisted and runtime state under the mutation lock.
func (m *Manager) Ready() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped || !m.readinessBoot || !m.readinessReconcile || m.Store == nil || m.mutationUncertain || m.failedSaveChecksum != "" {
		return false
	}
	if err := m.checkFrozenMarker(); err != nil {
		return false
	}
	saved, found, err := m.Store.Load()
	if err != nil {
		m.readinessReconcile = false
		return false
	}
	if !found {
		m.readinessReconcile = false
		return false
	}
	applied, revision, verified := m.StateSnapshot()
	if len(applied.Interfaces) != 0 {
		if _, ok := m.Daemons.(snapshotProvider); !ok {
			return false
		}
	}
	if revision != int64(saved.Revision) || applied.Checksum() != saved.Checksum() {
		m.readinessReconcile = false
		return false
	}
	if !verified {
		return false
	}
	for _, in := range applied.Interfaces {
		if m.Links == nil {
			return false
		}
		exists, err := m.Links.Exists(in.Name)
		if err != nil || !exists {
			return false
		}
	}
	return true
}

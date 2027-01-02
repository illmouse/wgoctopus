package api

import (
	"context"
	"sync"
)

// contextMutex has a usable zero value and supports ownership transfer.
type contextMutex struct {
	once  sync.Once
	token chan struct{}
}

func (m *contextMutex) init() {
	m.once.Do(func() { m.token = make(chan struct{}, 1); m.token <- struct{}{} })
}

func (m *contextMutex) LockContext(ctx context.Context) bool {
	m.init()
	select {
	case <-ctx.Done():
		return false
	case <-m.token:
		if ctx.Err() != nil {
			m.Unlock()
			return false
		}
		return true
	}
}

func (m *contextMutex) Lock() { m.LockContext(context.Background()) }
func (m *contextMutex) TryLock() bool {
	m.init()
	select {
	case <-m.token:
		return true
	default:
		return false
	}
}
func (m *contextMutex) Unlock() { m.token <- struct{}{} }

package manager

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/store"
)

// Done is observed only after lockContext fails to acquire the held mutex.
type waitObservedContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *waitObservedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestPreviewCancellationAfterMutexWait(t *testing.T) {
	for _, tc := range []struct {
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &Manager{}
			m.mu.Lock()
			base, cancel := context.WithCancel(context.Background())
			ctx := &waitObservedContext{Context: base, waiting: make(chan struct{})}
			result := make(chan error, 1)
			done := make(chan struct{})
			go func() { defer close(done); result <- tc.call(ctx, m) }()
			defer func() { cancel(); m.mu.Unlock(); <-done }()
			select {
			case <-ctx.waiting:
			case <-done:
				t.Fatal("preview returned before waiting for mutex")
			case <-time.After(5 * time.Second):
				t.Fatal("preview did not wait for mutex")
			}
			cancel()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("error = %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("cancellation blocked while mutex held")
			}
		})
	}
}

func TestBoundPlanCanceledDuringFinalVersion(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "firewall")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nif [ $3 = nat ]; then echo '-P PREROUTING ACCEPT'; echo '-P POSTROUTING ACCEPT'; else echo '-P FORWARD ACCEPT'; fi\necho '-P INPUT ACCEPT'; echo '-P OUTPUT ACCEPT'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(script, filepath.Join(dir, "iptables")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(script, filepath.Join(dir, "ip6tables")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	saved := store.Store{Dir: dir}
	initial := state.State{Revision: 1}
	if err := saved.Save(initial); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Store: FileStore{Store: saved}, Daemons: &daemon.Supervisor{Config: daemon.Config{SockDir: dir}}, Firewall: netsetup.IPTables{}, Links: netsetup.Netlink{}, Router: netsetup.Router{Ops: netsetup.NetlinkRoutes{}}, desired: initial, appliedRevision: 1, checksum: initial.Checksum(), boundPlans: map[string]retainedPlan{"existing": {expires: time.Now().Add(time.Hour)}}}
	reached := make(chan struct{})
	proceed := make(chan struct{})
	m.beforeBoundPlanVersion = func() { close(reached); <-proceed }
	ctx, cancel := context.WithCancel(context.Background())
	type response struct {
		plan BoundPlan
		err  error
	}
	result := make(chan response, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		p, err := m.CompileBoundPlanContext(ctx, state.State{Revision: 2})
		result <- response{p, err}
	}()
	var release sync.Once
	defer func() { cancel(); release.Do(func() { close(proceed) }); <-done }()
	select {
	case <-reached:
	case r := <-result:
		t.Fatalf("planning failed before version: %v", r.err)
	case <-time.After(5 * time.Second):
		t.Fatal("planning did not reach final version")
	}
	// Cancel inside the final version read, before publication.
	cancel()
	release.Do(func() { close(proceed) })
	select {
	case r := <-result:
		if !errors.Is(r.err, context.Canceled) || r.plan.ID != "" {
			t.Fatalf("result = %+v, %v", r.plan, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("compile did not finish")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.boundPlans) != 1 {
		t.Fatalf("retained %d plans", len(m.boundPlans))
	}
	if _, ok := m.boundPlans["existing"]; !ok {
		t.Fatal("existing plan lost")
	}
}

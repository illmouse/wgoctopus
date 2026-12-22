//go:build linux

package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
)

// LaunchReceipt binds the identities assigned during one owned launch.
// It is execution-local and must not be stored in a reviewed plan.
type LaunchReceipt struct {
	Process   ProcessSnapshot
	LinkIndex int
	socket    os.FileInfo
}

// CanLaunchFrozen reports whether the configured runner supports owned launches.
func (s *Supervisor) CanLaunchFrozen(socketDir string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.defaults()
	runner, ok := s.Runner.(execRunner)
	return !s.stopped && s.OwnedTUN && ok && runner.ownedTUN && filepath.Clean(s.SockDir) == filepath.Clean(socketDir)
}

// LaunchFrozen reserves an absent entry and starts an exclusively owned TUN.
// Errors after launch may leave effects, so the caller must require recovery.
func (s *Supervisor) LaunchFrozen(ctx context.Context, name string) (LaunchReceipt, error) {
	return s.LaunchFrozenBound(ctx, name, "")
}

// LaunchFrozenBound launches with the retained bind address.
func (s *Supervisor) LaunchFrozenBound(ctx context.Context, name, bindIP string) (LaunchReceipt, error) {
	if err := validateBindIP(bindIP); err != nil {
		return LaunchReceipt{}, err
	}
	if !validName(name) {
		return LaunchReceipt{}, errors.New("invalid launch target")
	}
	s.mu.Lock()
	s.defaults()
	runner, production := s.Runner.(execRunner)
	if s.stopped || !s.OwnedTUN || !production || !runner.ownedTUN || s.items[name] != nil {
		s.mu.Unlock()
		return LaunchReceipt{}, errors.New("owned launch unavailable or target occupied")
	}
	if _, err := os.Lstat(filepath.Join(s.SockDir, name+".sock")); !errors.Is(err, os.ErrNotExist) {
		s.mu.Unlock()
		return LaunchReceipt{}, errors.New("socket absence unavailable")
	}
	delete(s.stoppedNames, name)
	e := &entry{bindIP: bindIP}
	s.items[name] = e
	s.mu.Unlock()
	if _, err := s.launch(name, e); err != nil {
		s.mu.Lock()
		if s.items[name] == e {
			delete(s.items, name)
		}
		s.mu.Unlock()
		return LaunchReceipt{}, err
	}
	s.mu.Lock()
	launched := e.process
	s.mu.Unlock()
	// Stop removes sockets by name and could remove a replacement.
	fail := func(err error) (LaunchReceipt, error) {
		s.mu.Lock()
		if s.items[name] == e {
			if e.cancel != nil {
				e.cancel()
			}
			if e.process != nil {
				_ = e.process.Kill()
			}
		}
		s.mu.Unlock()
		return LaunchReceipt{}, err
	}
	if err := s.waitSocket(ctx, name); err != nil {
		return fail(err)
	}
	snapshots, err := s.Snapshot()
	if err != nil {
		return fail(err)
	}
	var process ProcessSnapshot
	for _, candidate := range snapshots {
		if candidate.Name == name {
			process = candidate
			break
		}
	}
	s.mu.Lock()
	var index int
	if s.items[name] == e && e.process == launched {
		if p, ok := e.process.(*execProcess); ok {
			index = p.ownedIndex
		}
	}
	s.mu.Unlock()
	if !process.Running || process.PID <= 0 || process.StartTicks == 0 || index <= 0 || !s.OwnsLink(name, index) {
		return fail(errors.New("launch identity unavailable"))
	}
	socket, err := observeLaunchSocket(filepath.Join(s.SockDir, name+".sock"), process.PID)
	if err != nil {
		return fail(err)
	}
	receipt := LaunchReceipt{Process: process, LinkIndex: index, socket: socket}
	if err := s.ValidateLaunchReceipt(receipt); err != nil {
		return fail(err)
	}
	s.mu.Lock()
	if s.items[name] != e || e.process != launched {
		s.mu.Unlock()
		return fail(errors.New("launch process changed before readiness"))
	}
	e.ready = true
	s.mu.Unlock()
	return receipt, nil
}

// ValidateLaunchReceipt checks process, owned TUN and socket identity.
func (s *Supervisor) ValidateLaunchReceipt(receipt LaunchReceipt) error {
	if receipt.socket == nil || receipt.LinkIndex <= 0 || receipt.Process.PID <= 0 {
		return errors.New("invalid launch receipt")
	}
	if err := s.ValidateFrozen(receipt.Process); err != nil {
		return err
	}
	if !s.OwnsLink(receipt.Process.Name, receipt.LinkIndex) {
		return errors.New("launch link identity changed")
	}
	current, err := observeLaunchSocket(filepath.Join(s.SockDir, receipt.Process.Name+".sock"), receipt.Process.PID)
	if err != nil || !os.SameFile(receipt.socket, current) {
		return errors.New("launch socket identity changed")
	}
	return nil
}

// ValidateLaunchConn checks the receipt against the UAPI connection.
func (s *Supervisor) ValidateLaunchConn(receipt LaunchReceipt, conn *net.UnixConn) error {
	if receipt.socket == nil || receipt.LinkIndex <= 0 || receipt.Process.PID <= 0 {
		return errors.New("invalid launch receipt")
	}
	if err := s.ValidateFrozen(receipt.Process); err != nil {
		return err
	}
	if !s.OwnsLink(receipt.Process.Name, receipt.LinkIndex) {
		return errors.New("launch link identity changed")
	}
	return validateLaunchSocketConn(filepath.Join(s.SockDir, receipt.Process.Name+".sock"), receipt.Process.PID, receipt.socket, conn)
}

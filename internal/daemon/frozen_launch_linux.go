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
	e := &entry{bindIP: bindIP, startPending: make(chan struct{})}
	s.items[name] = e
	s.mu.Unlock()
	pending := true
	defer func() {
		if pending {
			s.finishStart(name, e)
		}
	}()
	launch, err := s.launch(name, e)
	if err != nil {
		return LaunchReceipt{}, err
	}
	s.finishStart(name, e)
	pending = false
	return s.finishFrozenLaunch(ctx, name, e, launch)
}

func (s *Supervisor) finishFrozenLaunch(ctx context.Context, name string, e *entry, launch processLaunch) (LaunchReceipt, error) {
	// Preserve any launch effects for recovery, without touching a successor.
	fail := func(err error) (LaunchReceipt, error) {
		s.mu.Lock()
		if s.ownsLaunchLocked(name, e, launch.generation) && e.stopDone == nil {
			e.cancel()
			_ = launch.process.Kill()
		}
		s.mu.Unlock()
		return LaunchReceipt{}, err
	}
	if _, err := s.waitSocket(ctx, name, launch); err != nil {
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
	if s.ownsLaunchLocked(name, e, launch.generation) {
		if p, ok := launch.process.(*execProcess); ok {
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
	if !s.ownsLaunchLocked(name, e, launch.generation) || e.stopDone != nil {
		s.mu.Unlock()
		return fail(errors.New("launch process changed before readiness"))
	}
	e.socket = socket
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

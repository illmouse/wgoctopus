package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

// ValidateFrozen checks a process-bound operation without mutation.
func (s *Supervisor) ValidateFrozen(expected ProcessSnapshot) error {
	live, err := s.Snapshot()
	if err != nil {
		return err
	}
	for _, p := range live {
		if p.Name == expected.Name {
			if !reflect.DeepEqual(p, expected) || !p.Running {
				return errors.New("stale daemon identity")
			}
			return nil
		}
	}
	return errors.New("daemon identity unavailable")
}

// ExecuteFrozen serializes identity checking with supervisor restarts. Ensuring
// a reviewed running child is a no-op; creation needs a separate launch receipt.
func (s *Supervisor) ExecuteFrozen(expected ProcessSnapshot, remove bool) error {
	if err := s.ValidateFrozen(expected); err != nil {
		return err
	}
	s.mu.Lock()
	e := s.items[expected.Name]
	if e == nil || e.stopDone != nil || e.waitErr != nil {
		s.mu.Unlock()
		return errors.New("stale daemon entry")
	}
	p, ok := e.process.(*execProcess)
	if !ok || p.cmd == nil || p.cmd.Process == nil || p.cmd.Process.Pid != expected.PID {
		s.mu.Unlock()
		return errors.New("stale daemon process")
	}
	p.observationMu.Lock()
	valid := false
	if !p.reaped && p.procDir != nil {
		ticks, status, err := processStat(p.procDir)
		valid = err == nil && ticks == expected.StartTicks && (status == "R" || status == "S" || status == "D" || status == "I")
	}
	if !valid {
		p.observationMu.Unlock()
		s.mu.Unlock()
		return errors.New("daemon identity changed")
	}
	if !remove {
		p.observationMu.Unlock()
		s.mu.Unlock()
		return nil
	}
	socket := filepath.Join(s.SockDir, expected.Name+".sock")
	info, statErr := os.Lstat(socket)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		p.observationMu.Unlock()
		s.mu.Unlock()
		return statErr
	}
	if e.cancel != nil {
		e.cancel()
	}
	err := p.Kill()
	done := e.done
	p.observationMu.Unlock()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		return errors.New("daemon stop uncertain")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.items[expected.Name] != e || e.process != nil || e.stopDone != nil {
		return errors.New("daemon entry changed while stopping")
	}
	if info != nil {
		current, err := os.Lstat(socket)
		if err == nil {
			if !os.SameFile(info, current) {
				return errors.New("socket identity changed")
			}
			if err := os.Remove(socket); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	delete(s.items, expected.Name)
	return nil
}

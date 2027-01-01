package daemon

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ProcessSnapshot identifies a managed process. Readiness is not observed.
type ProcessSnapshot struct {
	Name       string
	Running    bool
	PID        int
	StartTicks uint64
	Ready      bool
	ReadyKnown bool
}

// Snapshot observes production child processes. Custom runners are unsupported.
func (s *Supervisor) Snapshot() ([]ProcessSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Runner != nil {
		if _, ok := s.Runner.(execRunner); !ok {
			return nil, errors.New("daemon snapshot unavailable")
		}
	}
	result := make([]ProcessSnapshot, 0, len(s.items))
	for name, entry := range s.items {
		if entry.stopDone != nil || entry.waitErr != nil || entry.launchWaitErr != nil {
			return nil, errors.New("daemon snapshot unavailable during unconfirmed stop")
		}
		item := ProcessSnapshot{Name: name}
		if entry.process != nil {
			process, ok := entry.process.(*execProcess)
			if !ok || process.cmd == nil || process.cmd.Process == nil {
				return nil, errors.New("daemon snapshot unavailable")
			}
			item.PID = process.cmd.Process.Pid
			process.observationMu.Lock()
			if process.reaped || process.procDir == nil {
				process.observationMu.Unlock()
				return nil, errors.New("daemon snapshot unavailable")
			}
			ticks, status, err := processStat(process.procDir)
			process.observationMu.Unlock()
			if err != nil || process.startTicks == 0 || ticks != process.startTicks {
				return nil, errors.New("daemon snapshot unavailable")
			}
			item.StartTicks = ticks
			switch status {
			case "R", "S", "D", "I":
				item.Running = true
			case "Z", "X", "x":
				item.Running = false
			default:
				return nil, errors.New("daemon snapshot unavailable")
			}
		}
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

// processStat reads identity before the child is reaped and during observation.
func processStat(dir *os.File) (uint64, string, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/self/fd/%d/stat", dir.Fd()))
	if err != nil {
		return 0, "", err
	}
	// The parenthesized comm field may contain spaces and closing parentheses.
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return 0, "", errors.New("invalid process stat")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 20 {
		return 0, "", errors.New("invalid process stat")
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || ticks == 0 {
		return 0, "", errors.New("invalid process identity")
	}
	return ticks, fields[0], nil
}

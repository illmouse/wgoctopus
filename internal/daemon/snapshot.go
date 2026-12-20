package daemon

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ProcessSnapshot identifies a managed process; Running does not imply readiness.
type ProcessSnapshot struct {
	Name       string
	Running    bool
	PID        int
	StartTicks uint64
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
		item := ProcessSnapshot{Name: name}
		if entry.process != nil {
			process, ok := entry.process.(*execProcess)
			if !ok || process.cmd == nil || process.cmd.Process == nil {
				return nil, errors.New("daemon snapshot unavailable")
			}
			item.PID = process.cmd.Process.Pid
			data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", item.PID))
			if err != nil {
				return nil, errors.New("daemon snapshot unavailable")
			}
			// The parenthesized comm field may contain spaces and closing parentheses.
			end := strings.LastIndexByte(string(data), ')')
			if end < 0 {
				return nil, errors.New("daemon snapshot unavailable")
			}
			fields := strings.Fields(string(data[end+1:]))
			if len(fields) < 20 {
				return nil, errors.New("daemon snapshot unavailable")
			}
			item.StartTicks, err = strconv.ParseUint(fields[19], 10, 64)
			if err != nil || item.StartTicks == 0 {
				return nil, errors.New("daemon snapshot unavailable")
			}
			item.Running = fields[0] != "Z" && fields[0] != "X" && fields[0] != "x"
		}
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

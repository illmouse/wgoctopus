//go:build linux

package hop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// iptables -S emits source/destination selectors before interface/protocol
// selectors, adds -m udp, and renders IPv4 host addresses with /32.
func observedHopSpec(spec []string, ordinary bool) []string {
	if !ordinary {
		return spec
	}
	s := normalizePlanSpec(spec)
	if len(s) < 4 {
		return s
	}
	switch {
	case s[0] == "-d" && s[2] == "-p" && len(s) > 4 && s[4] == "--dport":
		return append(append(slices.Clone(s[2:4]), s[:2]...), s[4:]...)
	case (s[0] == "-d" || s[0] == "-s") && len(s) > 8 && s[2] == "-i" && s[4] == "-o" && s[6] == "-p":
		return append(append(slices.Clone(s[2:8]), s[:2]...), s[8:]...)
	case s[0] == "-d" && s[2] == "-i":
		return append(append(slices.Clone(s[2:4]), s[:2]...), s[4:]...)
	}
	return s
}

const cleanupName = ".hop-conntrack.json"

// A destination-only legacy intent does not establish flow ownership.
func (f *Forwarder) checkLegacyCleanup() error {
	if f.deps.StateDir == "" {
		return nil
	}
	_, err := os.Lstat(filepath.Join(f.deps.StateDir, cleanupName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect legacy hop cleanup: %w", err)
	}
	return errors.New("legacy hop cleanup cannot prove conntrack ownership; operator review required")
}

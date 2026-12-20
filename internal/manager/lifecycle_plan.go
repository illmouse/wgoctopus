package manager

import (
	"crypto/sha256"
	"encoding/json"
	"github.com/illmouse/wgoctopus/internal/daemon"
	"github.com/illmouse/wgoctopus/internal/state"
	"os"
	"path/filepath"
	"sort"
)

// Effects are conditional observations, not executable instructions.
type daemonEffect struct {
	name          string
	ensure        bool
	startNeeded   bool
	stopCandidate bool
	managedEntry  bool
	observed      daemon.ProcessSnapshot
}

type storeEffect struct {
	path           string
	existed        bool
	version        [sha256.Size]byte
	content        []byte
	contentChanged bool
	directoryMode  os.FileMode
	fileMode       os.FileMode
}

func (daemonEffect) String() string   { return "[redacted]" }
func (daemonEffect) GoString() string { return "[redacted]" }
func (storeEffect) String() string    { return "[redacted]" }
func (storeEffect) GoString() string  { return "[redacted]" }

func planDaemonEffects(v state.State, processes []daemon.ProcessSnapshot) []daemonEffect {
	observed := make(map[string]daemon.ProcessSnapshot, len(processes))
	wanted := make(map[string]bool, len(v.Interfaces))
	for _, process := range processes {
		observed[process.Name] = process
	}
	effects := make([]daemonEffect, 0, len(v.Interfaces)+len(processes))
	for _, in := range v.Interfaces {
		process, exists := observed[in.Name]
		wanted[in.Name] = true
		effects = append(effects, daemonEffect{name: in.Name, ensure: true, startNeeded: !exists, managedEntry: exists, observed: process})
	}
	for _, process := range processes {
		if !wanted[process.Name] {
			effects = append(effects, daemonEffect{name: process.Name, stopCandidate: true, managedEntry: true, observed: process})
		}
	}
	sort.Slice(effects, func(i, j int) bool { return effects[i].name < effects[j].name })
	return effects
}

// Save always replaces the file even when its serialized bytes are unchanged.
func planStoreEffect(v state.State, persisted persistedSnapshot, dir string) (storeEffect, error) {
	content, err := json.Marshal(v)
	if err != nil {
		return storeEffect{}, err
	}
	return storeEffect{path: filepath.Join(dir, "state.json"), existed: persisted.exists, version: persisted.version,
		content: content, contentChanged: !persisted.exists || sha256.Sum256(content) != persisted.version,
		directoryMode: 0700, fileMode: 0600}, nil
}

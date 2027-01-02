package manager

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/illmouse/wgoctopus/internal/daemon"
	"sort"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/reconcile"
	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/uapi"
)

// DevicePreview describes UAPI changes only. It is not a complete apply plan.
type DevicePreview struct {
	Interface string                 `json:"interface"`
	Link      *netsetup.LinkSnapshot `json:"link,omitempty"`
	Fields    map[string]string      `json:"fields"`
	Peers     []PeerPreview          `json:"peers"`
	Dangerous []string               `json:"dangerous"`
}

type PeerPreview struct {
	PublicKey           string   `json:"public_key"`
	Remove              bool     `json:"remove"`
	UpdateOnly          bool     `json:"update_only"`
	PresharedKeyChanged bool     `json:"preshared_key_changed"`
	Endpoint            *string  `json:"endpoint,omitempty"`
	PersistentKeepalive *uint16  `json:"persistent_keepalive,omitempty"`
	ReplaceAllowedIPs   bool     `json:"replace_allowed_ips"`
	AllowedIPs          []string `json:"allowed_ips"`
}

// PreviewDevices reads live devices without creating or changing them.
func (m *Manager) PreviewDevices(v state.State) ([]DevicePreview, error) {
	return m.PreviewDevicesContext(context.Background(), v)
}

func (m *Manager) PreviewDevicesContext(ctx context.Context, v state.State) ([]DevicePreview, error) {
	if err := lockContext(ctx, &m.mu); err != nil {
		return nil, err
	}
	defer m.mu.Unlock()
	envelope, err := m.collectPlanLocked(v)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return envelope.devices, nil
}

func (m *Manager) previewDevicesLocked(v state.State, processes []daemon.ProcessSnapshot, observations *[]deviceObservation) ([]DevicePreview, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	interfaces := append([]state.Interface(nil), v.Interfaces...)
	sort.Slice(interfaces, func(i, j int) bool { return interfaces[i].Name < interfaces[j].Name })
	out := make([]DevicePreview, 0, len(interfaces))
	for _, in := range interfaces {
		dev := uapi.Device(uapi.Client{Socket: filepath.Join(m.socketDir(), in.Name+".sock")})
		if m.Device != nil {
			dev = m.Device(in.Name)
		}
		live, err := dev.Get()
		absent := false
		if err != nil {
			reader, ok := m.Links.(interface {
				Observe(string) (netsetup.LinkSnapshot, bool, error)
			})
			if !ok || !deviceAuthoritativelyAbsent(in.Name, m.socketDir(), processes, reader.Observe, os.Stat, os.Lstat) {
				return nil, errors.New("live device unavailable")
			}
			live = uapi.Live{}
			absent = true
		}
		// Copy backend-owned maps and slices before retaining an observation.
		data, err := json.Marshal(live)
		if err != nil {
			return nil, errors.New("live device unavailable")
		}
		var frozen uapi.Live
		if err := json.Unmarshal(data, &frozen); err != nil {
			return nil, errors.New("live device unavailable")
		}
		live = frozen
		plan := reconcile.Plan(in, live)
		*observations = append(*observations, deviceObservation{name: in.Name, live: live, plan: plan, absent: absent})
		p := DevicePreview{Interface: in.Name, Fields: map[string]string{}, Peers: []PeerPreview{}, Dangerous: plan.Dangerous}
		if m.Links == nil {
			return nil, errors.New("link snapshot unavailable")
		}
		if !absent {
			reader, ok := m.Links.(interface {
				Snapshot(string) (netsetup.LinkSnapshot, error)
			})
			if !ok {
				return nil, errors.New("link snapshot unavailable")
			}
			link, err := reader.Snapshot(in.Name)
			if err != nil {
				return nil, errors.New("link snapshot unavailable")
			}
			p.Link = &link
		}
		for k, value := range plan.Ops.Fields {
			switch k {
			case "private_key", "header_protection_key", "i1", "i2", "i3", "i4", "i5":
				p.Fields[k] = "[redacted]"
			case "listen_port", "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "content_padding_addition", "rekey_after_time", "rekey_timeout", "reject_after_time", "keepalive_timeout", "max_handshake_attempts", "random_trailers", "disable_cookies":
				p.Fields[k] = value
			}
		}
		for _, peer := range plan.Ops.Peers {
			p.Peers = append(p.Peers, PeerPreview{PublicKey: peer.PublicKey, Remove: peer.Remove, UpdateOnly: peer.UpdateOnly, PresharedKeyChanged: peer.PresharedKey != nil, Endpoint: peer.Endpoint, PersistentKeepalive: peer.PersistentKeepalive, ReplaceAllowedIPs: peer.ReplaceAllowedIPs, AllowedIPs: peer.AllowedIPs})
		}
		out = append(out, p)
	}
	return out, nil
}

// Independent supervisor, kernel-link and filesystem evidence is required.
func deviceAuthoritativelyAbsent(name, socketDir string, processes []daemon.ProcessSnapshot,
	observe func(string) (netsetup.LinkSnapshot, bool, error),
	stat, lstat func(string) (os.FileInfo, error)) bool {
	for _, process := range processes {
		if process.Name == name {
			return false
		}
	}
	_, exists, err := observe(name)
	if err != nil || exists {
		return false
	}
	dir, err := stat(socketDir)
	if err != nil || !dir.IsDir() {
		return false
	}
	_, err = lstat(filepath.Join(socketDir, name+".sock"))
	return errors.Is(err, os.ErrNotExist)
}

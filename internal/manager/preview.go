package manager

import (
	"errors"
	"path/filepath"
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
	m.mu.Lock()
	defer m.mu.Unlock()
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
		if err != nil {
			return nil, errors.New("live device unavailable")
		}
		plan := reconcile.Plan(in, live)
		p := DevicePreview{Interface: in.Name, Fields: map[string]string{}, Peers: []PeerPreview{}, Dangerous: plan.Dangerous}
		if m.Links != nil {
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
			if k == "private_key" || k == "header_protection_key" || (len(k) == 2 && k[0] == 'i') {
				value = "[redacted]"
			}
			p.Fields[k] = value
		}
		for _, peer := range plan.Ops.Peers {
			p.Peers = append(p.Peers, PeerPreview{PublicKey: peer.PublicKey, Remove: peer.Remove, UpdateOnly: peer.UpdateOnly, PresharedKeyChanged: peer.PresharedKey != nil, Endpoint: peer.Endpoint, PersistentKeepalive: peer.PersistentKeepalive, ReplaceAllowedIPs: peer.ReplaceAllowedIPs, AllowedIPs: peer.AllowedIPs})
		}
		out = append(out, p)
	}
	return out, nil
}

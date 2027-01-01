//go:build linux

package hop

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
)

// Snapshot is an observational, non-executable snapshot of hop inputs.
// Reads are sequential and do not establish ownership or a stable view.
// Complete is always false and this cannot be used as an approval artifact.
// Apply does not itself mutate routing, link or sysctl state.
type Snapshot struct {
	Complete            bool
	IPv4Filter, IPv4NAT netsetup.FirewallTable
	IPv4Forward         string
	Interface           string
	InterfaceIndex      int
	Addresses           []string
	LastHopIP           string
	ConntrackEnabled    bool
}

// Snapshot reads full IPv4 tables, forwarding, interface addresses, the
// previous hop IP and conntrack backend availability. Conntrack membership is
// not enumerated; custom runner, sysctl and address dependencies are rejected.
func (f *Forwarder) Snapshot(ctx context.Context, h *state.Hop) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if err := f.checkLegacyCleanup(); err != nil {
		return Snapshot{}, err
	}
	if !f.standardPlanning {
		return Snapshot{}, fmt.Errorf("unsupported hop backend dependencies")
	}
	firewall, err := (netsetup.IPTables{Exec: f.deps.Runner}).FirewallSnapshot()
	if err != nil {
		return Snapshot{}, fmt.Errorf("read hop firewall: %w", err)
	}
	s := Snapshot{IPv4Filter: firewall.IPv4Filter, IPv4NAT: firewall.IPv4NAT, IPv4Forward: firewall.IPv4Forward, LastHopIP: f.lastHopIP}
	if h != nil {
		ip, err := netip.ParseAddr(h.HopIP)
		if err != nil || !ip.Is4() {
			return Snapshot{}, fmt.Errorf("invalid hop IPv4 address %q", h.HopIP)
		}
		iface, err := net.InterfaceByName(h.WANInterface)
		if err != nil {
			return Snapshot{}, fmt.Errorf("read hop interface: %w", err)
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return Snapshot{}, fmt.Errorf("read hop interface addresses: %w", err)
		}
		s.Interface, s.InterfaceIndex = iface.Name, iface.Index
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil {
				return Snapshot{}, fmt.Errorf("unreadable hop interface address %q: %w", addr.String(), err)
			}
			s.Addresses = append(s.Addresses, prefix.String())
		}
		sort.Strings(s.Addresses)
	}
	switch f.deps.Conntrack.(type) {
	case nil:
	case NetlinkConntrack, *NetlinkConntrack:
		s.ConntrackEnabled = true
	default:
		return Snapshot{}, fmt.Errorf("unsupported hop conntrack dependency")
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

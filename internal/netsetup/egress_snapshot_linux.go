//go:build linux

package netsetup

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// DefaultEgressEvidence records the lookup used by the production resolver.
type DefaultEgressEvidence struct {
	Destination string
	Interface   string
	LinkIndex   int
	Gateway     string
	Source      string
	Table       int
	Priority    int
}

// SnapshotDefaultEgress rejects ambiguous or unsupported route lookups.
func SnapshotDefaultEgress() (DefaultEgressEvidence, error) {
	const destination = "1.1.1.1"
	routes, err := netlink.RouteGet(net.ParseIP(destination))
	if err != nil {
		return DefaultEgressEvidence{}, fmt.Errorf("route lookup unavailable: %w", err)
	}
	if len(routes) != 1 {
		return DefaultEgressEvidence{}, fmt.Errorf("ambiguous route lookup")
	}
	r := routes[0]
	if r.LinkIndex <= 0 || len(r.MultiPath) != 0 || (r.Type != 0 && r.Type != unix.RTN_UNICAST) || r.ILinkIndex != 0 || r.Via != nil || r.NewDst != nil || r.Encap != nil || r.MPLSDst != nil {
		return DefaultEgressEvidence{}, fmt.Errorf("unsupported route lookup")
	}
	link, err := netlink.LinkByIndex(r.LinkIndex)
	if err != nil || link == nil || link.Attrs() == nil || link.Attrs().Index != r.LinkIndex {
		return DefaultEgressEvidence{}, fmt.Errorf("route link unavailable")
	}
	name := link.Attrs().Name
	if err := validateIface(name); err != nil {
		return DefaultEgressEvidence{}, fmt.Errorf("unsupported route interface")
	}
	e := DefaultEgressEvidence{Destination: destination, Interface: name, LinkIndex: r.LinkIndex, Table: r.Table, Priority: r.Priority}
	if r.Gw != nil {
		e.Gateway = r.Gw.String()
	}
	if r.Src != nil {
		e.Source = r.Src.String()
	}
	return e, nil
}

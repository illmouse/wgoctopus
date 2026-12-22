//go:build linux

package netsetup

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"

	"github.com/vishvananda/netlink"
)

// LinkEffect retains the exact address attributes supplied to AddrDel.
type LinkEffect struct {
	Kind    string
	Address netlink.Addr
	MTU     int
}

func cloneLinkAddress(a netlink.Addr) netlink.Addr {
	cloneNet := func(n *net.IPNet) *net.IPNet {
		if n == nil {
			return nil
		}
		return &net.IPNet{IP: append(net.IP(nil), n.IP...), Mask: append(net.IPMask(nil), n.Mask...)}
	}
	a.IPNet = cloneNet(a.IPNet)
	a.Peer = cloneNet(a.Peer)
	a.Broadcast = append(net.IP(nil), a.Broadcast...)
	return a
}

// PlanLinkEnsure mirrors EnsureUp against a frozen, ordered observation.
func PlanLinkEnsure(snapshot LinkSnapshot, address string, mtu int) ([]LinkEffect, error) {
	p, err := netip.ParsePrefix(address)
	if err != nil || !p.Addr().Is4() {
		return nil, fmt.Errorf("unsupported desired address")
	}
	if snapshot.Index <= 0 || snapshot.MTU <= 0 || snapshot.addresses == nil {
		return nil, fmt.Errorf("incomplete link observation")
	}
	desired := prefixIPNet(p)
	found := false
	for _, a := range snapshot.addresses {
		if a.IPNet == nil {
			return nil, fmt.Errorf("unsupported address")
		}
		if a.IPNet.String() == desired.String() {
			found = true
		}
	}
	var effects []LinkEffect
	if !found {
		effects = append(effects, LinkEffect{Kind: "add_address", Address: netlink.Addr{IPNet: desired}})
	}
	for _, a := range snapshot.addresses {
		if a.IP.To4() != nil && a.IPNet.String() != desired.String() {
			effects = append(effects, LinkEffect{Kind: "delete_address", Address: cloneLinkAddress(a)})
		}
	}
	if mtu > 0 && snapshot.MTU != mtu {
		effects = append(effects, LinkEffect{Kind: "set_mtu", MTU: mtu})
	}
	if !snapshot.Up {
		effects = append(effects, LinkEffect{Kind: "set_up"})
	}
	return effects, nil
}

// OwnedTUNBaseline models the supported AWG daemon's inherited-TUN state
// after initialization, apart from the launch-assigned index. The pinned daemon
// sets MTU 1420 before opening its UAPI socket.
func OwnedTUNBaseline(index int) LinkSnapshot {
	return LinkSnapshot{Index: index, MTU: 1420, IPv4Addresses: []string{}, addresses: []netlink.Addr{}}
}

func ValidateOwnedTUNBaseline(snapshot LinkSnapshot, index int) error {
	if index <= 0 || !reflect.DeepEqual(snapshot, OwnedTUNBaseline(index)) {
		return fmt.Errorf("owned TUN baseline mismatch")
	}
	return nil
}

func PlanOwnedTUNEnsure(address string, mtu int) ([]LinkEffect, error) {
	return PlanLinkEnsure(OwnedTUNBaseline(1), address, mtu)
}

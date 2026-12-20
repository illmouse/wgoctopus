//go:build linux

package netsetup

import (
	"fmt"
	"net"
	"net/netip"
	"sort"

	"github.com/vishvananda/netlink"
)

// Netlink implements Link using Linux netlink.
type Netlink struct{}

// LinkSnapshot captures properties that EnsureUp may modify.
type LinkSnapshot struct {
	Index         int      `json:"index"`
	MTU           int      `json:"mtu"`
	Up            bool     `json:"up"`
	IPv4Addresses []string `json:"ipv4_addresses"`
	addresses     []netlink.Addr
}

// Observe distinguishes a missing link from an unavailable observation.
func (n Netlink) Observe(name string) (LinkSnapshot, bool, error) {
	snapshot, err := n.Snapshot(name)
	if isLinkMissing(err) {
		return LinkSnapshot{}, false, nil
	}
	return snapshot, err == nil, err
}

// Snapshot reads a link without modifying it. Missing links return an error.
func (Netlink) Snapshot(name string) (LinkSnapshot, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return LinkSnapshot{}, err
	}
	addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL)
	if err != nil {
		return LinkSnapshot{}, err
	}
	result := LinkSnapshot{Index: l.Attrs().Index, MTU: l.Attrs().MTU, Up: l.Attrs().Flags&net.FlagUp != 0, IPv4Addresses: []string{}, addresses: []netlink.Addr{}}
	for _, addr := range addrs {
		if addr.IPNet == nil {
			return LinkSnapshot{}, fmt.Errorf("link %s has an unreadable address", name)
		}
		result.addresses = append(result.addresses, cloneLinkAddress(addr))
		if addr.IP.To4() != nil {
			result.IPv4Addresses = append(result.IPv4Addresses, addr.IPNet.String())
		}
	}
	sort.Strings(result.IPv4Addresses)
	return result, nil
}

// EnsureUp adds the address if absent, sets a requested MTU, and brings the link up.
func (Netlink) EnsureUp(name, addressCIDR string, mtu int) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	p, err := netip.ParsePrefix(addressCIDR)
	if err != nil {
		return err
	}
	addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	found := false
	for _, a := range addrs {
		if a.IPNet.String() == prefixIPNet(p).String() {
			found = true
			break
		}
	}
	if !found {
		if err = netlink.AddrAdd(l, &netlink.Addr{IPNet: prefixIPNet(p)}); err != nil {
			return err
		}
	}
	// A managed link owns one address. Remove obsolete addresses only after
	// adding the desired one; global isolation retains old subnet guards until
	// this operation and the full node apply have completed successfully.
	for _, a := range addrs {
		if a.IP.To4() != nil && a.IPNet.String() != prefixIPNet(p).String() {
			if err := netlink.AddrDel(l, &a); err != nil {
				return err
			}
		}
	}
	if mtu > 0 && l.Attrs().MTU != mtu {
		if err = netlink.LinkSetMTU(l, mtu); err != nil {
			return err
		}
	}
	if l.Attrs().Flags&net.FlagUp == 0 {
		return netlink.LinkSetUp(l)
	}
	return nil
}

func prefixIPNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// Delete removes a link; an absent link is already in the desired state.
func (Netlink) Delete(name string) error {
	l, err := netlink.LinkByName(name)
	if isLinkMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return netlink.LinkDel(l)
}

// Exists reports whether the named link exists.
func (Netlink) Exists(name string) (bool, error) {
	_, err := netlink.LinkByName(name)
	if isLinkMissing(err) {
		return false, nil
	}
	return err == nil, err
}

// DefaultRouteInterface returns the interface selected for an external IPv4 destination.
func (Netlink) DefaultRouteInterface() (string, error) {
	routes, err := netlink.RouteGet(net.ParseIP("1.1.1.1"))
	if err != nil {
		return "", err
	}
	if len(routes) == 0 {
		return "", fmt.Errorf("no default route")
	}
	l, err := netlink.LinkByIndex(routes[0].LinkIndex)
	if err != nil {
		return "", err
	}
	return l.Attrs().Name, nil
}

func isLinkMissing(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := err.(netlink.LinkNotFoundError); ok {
		return true
	}
	return false
}

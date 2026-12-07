//go:build linux

package netsetup

import (
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/vishvananda/netlink"
)

// NetlinkRoutes implements RouteOps using Linux netlink.
type NetlinkRoutes struct{}

func (NetlinkRoutes) Rules() ([]RouteRule, error) {
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	var out []RouteRule
	for _, r := range rules {
		if r.Src == nil {
			continue
		}
		p, ok := netip.AddrFromSlice(r.Src.IP)
		if !ok {
			continue
		}
		ones, _ := r.Src.Mask.Size()
		out = append(out, RouteRule{Priority: r.Priority, Src: netip.PrefixFrom(p.Unmap(), ones).String(), Table: r.Table, SuppressMain: r.SuppressPrefixlen == 0})
	}
	return out, nil
}

func nlRule(r RouteRule) (*netlink.Rule, error) {
	_, src, err := net.ParseCIDR(r.Src)
	if err != nil {
		return nil, err
	}
	n := netlink.NewRule()
	n.Priority, n.Table, n.Src = r.Priority, r.Table, src
	if r.SuppressMain {
		n.SuppressPrefixlen = 0
	}
	if src.IP.To4() == nil {
		n.Family = netlink.FAMILY_V6
	} else {
		n.Family = netlink.FAMILY_V4
	}
	return n, nil
}

func (NetlinkRoutes) AddRule(r RouteRule) error {
	n, err := nlRule(r)
	if err != nil {
		return err
	}
	if err = netlink.RuleAdd(n); err != nil && !errors.Is(err, syscall.EEXIST) {
		return err
	}
	return nil
}

func (NetlinkRoutes) DelRule(r RouteRule) error {
	n, err := nlRule(r)
	if err != nil {
		return err
	}
	if err = netlink.RuleDel(n); err != nil && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	return nil
}

// ReplaceDefault runs the equivalent of `ip route replace default via <gw> dev <iface> table <table>`.
func (NetlinkRoutes) ReplaceDefault(table int, gateway, iface string) error {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return err
	}
	gw := net.ParseIP(gateway)
	dst := &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
	if gw.To4() == nil {
		dst = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	}
	return netlink.RouteReplace(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: dst, Gw: gw, Table: table})
}

func (NetlinkRoutes) FlushTable(table int) error {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return err
	}
	for i := range routes {
		if err = netlink.RouteDel(&routes[i]); err != nil && !errors.Is(err, syscall.ESRCH) {
			return err
		}
	}
	return nil
}

func (NetlinkRoutes) DefaultGateway(iface string, ipv6 bool) (string, error) {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return "", err
	}
	family := netlink.FAMILY_V4
	if ipv6 {
		family = netlink.FAMILY_V6
	}
	routes, err := netlink.RouteListFiltered(family, &netlink.Route{LinkIndex: l.Attrs().Index, Table: mainTable}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
	if err != nil {
		return "", err
	}
	for _, r := range routes {
		if r.Gw != nil && (r.Dst == nil || func() bool { ones, _ := r.Dst.Mask.Size(); return ones == 0 }()) {
			return r.Gw.String(), nil
		}
	}
	return "", nil
}

// IsPrimary reports whether addr is the first non-secondary global address of its family on iface.
func (NetlinkRoutes) IsPrimary(iface, addr string) (bool, error) {
	l, err := netlink.LinkByName(iface)
	if err != nil {
		return false, err
	}
	want, err := netip.ParseAddr(addr)
	if err != nil {
		return false, err
	}
	family := netlink.FAMILY_V4
	if want.Is6() {
		family = netlink.FAMILY_V6
	}
	addrs, err := netlink.AddrList(l, family)
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		if a.Flags&0x01 != 0 || a.Scope != 0 { // IFA_F_SECONDARY, non-global scope
			continue
		}
		if got, ok := netip.AddrFromSlice(a.IP); ok {
			return got.Unmap() == want, nil
		}
	}
	return false, nil
}

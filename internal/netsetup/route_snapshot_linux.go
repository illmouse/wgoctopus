//go:build linux

package netsetup

import (
	"fmt"
	"net"
	"reflect"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// routingSnapshot captures the full netlink objects at the two affected
// priorities and in the affected table. Reads are sequential, not atomic;
// external writers can change state during or after observation. This scope
// alone is not a complete node snapshot or proof of table ownership. Complete
// means only that this read scope was collected, not that ownership is verified.
type routingSnapshot struct {
	Ensure      bool
	Spec        RouteSpec
	Name        string
	Table       int
	Rules       []netlink.Rule
	Routes      []netlink.Route
	Egress      string
	EgressIndex int
	Addresses   []netlink.Addr
	MainRoutes  []netlink.Route
	Gateway     string
	Complete    bool
}

// snapshotRouting performs no mutation. Egress resolution matches the
// existing Router's default lookup, but refuses multiple lookup results.
func snapshotRouting(spec RouteSpec, ensure bool) (routingSnapshot, error) {
	if err := validateIface(spec.Name); err != nil {
		return routingSnapshot{}, err
	}
	s := routingSnapshot{Spec: spec, Ensure: ensure, Name: spec.Name, Table: RouteTable(spec.Name)}
	sup, look := RoutePriorities(s.Table)
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return routingSnapshot{}, fmt.Errorf("read policy rules: %w", err)
	}
	for _, rule := range rules {
		if rule.Priority == sup || rule.Priority == look {
			s.Rules = append(s.Rules, rule)
		}
	}
	s.Routes, err = netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: s.Table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return routingSnapshot{}, fmt.Errorf("read routing table %d: %w", s.Table, err)
	}
	if !ensure || spec.SNATIP == "" {
		s.Complete = true
		return s, nil
	}
	if net.ParseIP(spec.SNATIP) == nil {
		return routingSnapshot{}, fmt.Errorf("invalid SNAT IP")
	}
	if _, _, err := net.ParseCIDR(spec.ClientSubnet); err != nil {
		return routingSnapshot{}, fmt.Errorf("invalid client subnet: %w", err)
	}
	s.Egress = spec.EgressIface
	if s.Egress == "" {
		probe := net.ParseIP("1.1.1.1")
		if net.ParseIP(spec.SNATIP).To4() == nil {
			probe = net.ParseIP("2606:4700:4700::1111")
		}
		routes, err := netlink.RouteGet(probe)
		if err != nil {
			return routingSnapshot{}, fmt.Errorf("resolve default egress: %w", err)
		}
		if len(routes) != 1 || routes[0].LinkIndex <= 0 || len(routes[0].MultiPath) != 0 {
			return routingSnapshot{}, fmt.Errorf("ambiguous default egress")
		}
		link, err := netlink.LinkByIndex(routes[0].LinkIndex)
		if err != nil {
			return routingSnapshot{}, err
		}
		s.Egress = link.Attrs().Name
	}
	if err := validateIface(s.Egress); err != nil {
		return routingSnapshot{}, err
	}
	link, err := netlink.LinkByName(s.Egress)
	if err != nil {
		return routingSnapshot{}, err
	}
	s.EgressIndex = link.Attrs().Index
	s.Addresses, err = netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return routingSnapshot{}, fmt.Errorf("read egress addresses: %w", err)
	}
	for _, address := range s.Addresses {
		if address.IPNet == nil || address.IP == nil {
			return routingSnapshot{}, fmt.Errorf("unreadable egress address")
		}
	}
	s.Gateway = spec.Gateway
	if s.Gateway == "" {
		family := netlink.FAMILY_V4
		if net.ParseIP(spec.SNATIP).To4() == nil {
			family = netlink.FAMILY_V6
		}
		s.MainRoutes, err = netlink.RouteListFiltered(family, &netlink.Route{Table: mainTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return routingSnapshot{}, fmt.Errorf("read main routes: %w", err)
		}
		for _, route := range s.MainRoutes {
			if route.Dst != nil {
				ones, bits := route.Dst.Mask.Size()
				if bits == 0 {
					return routingSnapshot{}, fmt.Errorf("invalid main route mask")
				}
				if ones != 0 {
					continue
				}
				if (bits != 32 && bits != 128) || (bits == 32) != (family == netlink.FAMILY_V4) || !route.Dst.IP.IsUnspecified() {
					return routingSnapshot{}, fmt.Errorf("unsupported default destination")
				}
			}
			shape := route
			shape.LinkIndex, shape.Table, shape.Family, shape.Type = 0, 0, 0, 0
			shape.Protocol, shape.Scope, shape.Priority = 0, 0, 0
			shape.Dst, shape.Gw = nil, nil
			if !reflect.DeepEqual(shape, netlink.Route{}) || len(route.MultiPath) != 0 || route.LinkIndex != s.EgressIndex || route.Gw == nil ||
				route.Type != unix.RTN_UNICAST || route.Via != nil || route.NewDst != nil || route.Encap != nil ||
				route.Gw.To16() == nil || (route.Gw.To4() != nil) != (family == netlink.FAMILY_V4) || s.Gateway != "" {
				return routingSnapshot{}, fmt.Errorf("unsupported or ambiguous default gateway")
			}
			s.Gateway = route.Gw.String()
		}
	}
	if s.Gateway != "" && net.ParseIP(s.Gateway) == nil {
		return routingSnapshot{}, fmt.Errorf("invalid gateway")
	}
	s.Complete = true
	return s, nil
}

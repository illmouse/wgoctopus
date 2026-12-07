package netsetup

import (
	"fmt"
	"hash/fnv"
	"net/netip"
)

// Policy-routing ids owned by wgoctopus.
//
// Table of interface N is 10000 + fnv32a(N) % 10000 (10000..19999).
// Its rule priorities are 20000 + 2*(table-10000) (suppress rule) and +1 (lookup rule), i.e. 20000..39999.
// shortcut: hash collisions between two interface names are not detected; use distinct names or extend with an ordinal.
const (
	routeTableBase = 10000
	routeTableSpan = 10000
	routePrioBase  = 20000
	mainTable      = 254
)

// RouteTable returns the routing table id owned for the interface name.
func RouteTable(name string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return routeTableBase + int(h.Sum32()%routeTableSpan)
}

// RoutePriorities returns the suppress and lookup rule priorities for a table id.
func RoutePriorities(table int) (suppress, lookup int) {
	p := routePrioBase + 2*(table-routeTableBase)
	return p, p + 1
}

// RouteRule is one `ip rule` entry from a source prefix. SuppressMain means `lookup main suppress_prefixlength 0`.
type RouteRule struct {
	Priority     int
	Src          string
	Table        int
	SuppressMain bool
}

// RouteOps is the host routing surface (netlink in production, fake in tests).
type RouteOps interface {
	Rules() ([]RouteRule, error)
	AddRule(RouteRule) error // an existing identical rule is not an error
	DelRule(RouteRule) error // a missing rule is not an error
	ReplaceDefault(table int, gateway, iface string) error
	FlushTable(table int) error
	DefaultGateway(iface string, ipv6 bool) (string, error) // "" when the main table has no default route via iface
	IsPrimary(iface, addr string) (bool, error)
}

// RouteSpec describes the source routing wanted for one interface.
type RouteSpec struct {
	Name, ClientSubnet, EgressIface, SNATIP, Gateway string
}

// Router reconciles the wgoctopus-owned policy routes of an interface.
type Router struct {
	Ops           RouteOps
	DefaultEgress func() (string, error)
}

// Ensure installs policy routing when SNATIP is a secondary address of the egress interface and
// removes it otherwise. A non-empty warning means routing was skipped without failing the apply.
func (r Router) Ensure(s RouteSpec) (warning string, err error) {
	if err = validateIface(s.Name); err != nil {
		return "", err
	}
	if s.SNATIP == "" {
		return "", r.Remove(s.Name)
	}
	snat, err := netip.ParseAddr(s.SNATIP)
	if err != nil {
		return "", fmt.Errorf("invalid SNAT IP: %w", err)
	}
	client, err := netip.ParsePrefix(s.ClientSubnet)
	if err != nil {
		return "", fmt.Errorf("invalid client subnet: %w", err)
	}
	egress := s.EgressIface
	if egress == "" {
		if r.DefaultEgress == nil {
			return "", fmt.Errorf("default egress interface is unavailable")
		}
		if egress, err = r.DefaultEgress(); err != nil {
			return "", err
		}
	}
	if err = validateIface(egress); err != nil {
		return "", err
	}
	primary, err := r.Ops.IsPrimary(egress, s.SNATIP)
	if err != nil {
		return "", err
	}
	if primary {
		return "", r.Remove(s.Name)
	}
	if snat.Is4() != client.Addr().Is4() {
		return fmt.Sprintf("%s: snat_ip %s and client subnet %s differ in family; source routing skipped", s.Name, s.SNATIP, s.ClientSubnet), r.Remove(s.Name)
	}
	gw := s.Gateway
	if gw == "" {
		if gw, err = r.Ops.DefaultGateway(egress, snat.Is6()); err != nil {
			return "", err
		}
	}
	if gw == "" {
		return fmt.Sprintf("%s: no gateway for snat_ip %s on %s (set egress_gateway); source routing skipped", s.Name, s.SNATIP, egress), r.Remove(s.Name)
	}
	table := RouteTable(s.Name)
	if err = r.Ops.ReplaceDefault(table, gw, egress); err != nil {
		return "", err
	}
	// Forwarded client traffic is routed before POSTROUTING SNAT, so match the client subnet;
	// the snat_ip rule covers locally generated and return traffic with that source.
	// The suppress rule keeps connected/specific routes in main; only its default route is bypassed.
	sup, look := RoutePriorities(table)
	var want []RouteRule
	for _, src := range []netip.Prefix{client.Masked(), netip.PrefixFrom(snat, snat.BitLen())} {
		want = append(want, RouteRule{sup, src.String(), mainTable, true}, RouteRule{look, src.String(), table, false})
	}
	return "", r.reconcileRules(sup, look, want)
}

// Remove deletes every route and rule owned for the interface name.
func (r Router) Remove(name string) error {
	if err := validateIface(name); err != nil {
		return err
	}
	table := RouteTable(name)
	sup, look := RoutePriorities(table)
	if err := r.reconcileRules(sup, look, nil); err != nil {
		return err
	}
	return r.Ops.FlushTable(table)
}

func (r Router) reconcileRules(sup, look int, want []RouteRule) error {
	have, err := r.Ops.Rules()
	if err != nil {
		return err
	}
	present := map[RouteRule]bool{}
	wanted := map[RouteRule]bool{}
	for _, w := range want {
		wanted[w] = true
	}
	for _, h := range have {
		if h.Priority != sup && h.Priority != look {
			continue
		}
		if wanted[h] {
			present[h] = true
		} else if err = r.Ops.DelRule(h); err != nil {
			return err
		}
	}
	for _, w := range want {
		if !present[w] {
			if err = r.Ops.AddRule(w); err != nil {
				return err
			}
		}
	}
	return nil
}

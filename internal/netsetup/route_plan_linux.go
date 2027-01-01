//go:build linux

package netsetup

import (
	"fmt"
	"net/netip"
	"reflect"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// routingChange contains only immutable scalar values, not netlink pointers.
type routingChange struct {
	Kind      string
	Rule      RouteRule
	Table     int
	Family    int
	Gateway   string
	LinkIndex int
}

type routingPlan struct {
	Scope    string
	Complete bool // Complete only within source-routing scope.
	Warning  string
	Changes  []routingChange
}

// verifiedRoutingInventory requires authoritative exclusive ownership evidence
// for the table and both priorities. No verified producer exists yet.
type verifiedRoutingInventory struct {
	provenance       string
	exclusive        bool
	name             string
	table            int
	suppressPriority int
	lookupPriority   int
}

// planRouting is pure and disconnected from apply.
func planRouting(s routingSnapshot, spec RouteSpec, ensure bool, inventory *verifiedRoutingInventory) (routingPlan, error) {
	if err := validateIface(spec.Name); err != nil {
		return routingPlan{}, err
	}
	if !s.Complete || s.Spec != spec || s.Ensure != ensure || s.Name != spec.Name || s.Table != RouteTable(spec.Name) {
		return routingPlan{}, fmt.Errorf("incomplete or mismatched routing snapshot")
	}
	sup, look := RoutePriorities(s.Table)
	if inventory == nil || inventory.provenance == "" || !inventory.exclusive || inventory.name != spec.Name || inventory.table != s.Table || inventory.suppressPriority != sup || inventory.lookupPriority != look {
		return routingPlan{}, fmt.Errorf("verified exclusive routing ownership not established")
	}
	have := map[RouteRule]bool{}
	var existing []RouteRule
	for _, r := range s.Rules {
		if r.Src == nil {
			return routingPlan{}, fmt.Errorf("unsupported source rule at priority %d", r.Priority)
		}
		prefix, err := netip.ParsePrefix(r.Src.String())
		if err != nil {
			return routingPlan{}, err
		}
		expected := netlink.NewRule()
		expected.Priority, expected.Table, expected.Src, expected.Family = r.Priority, r.Table, r.Src, r.Family
		if r.Priority == sup {
			expected.SuppressPrefixlen = 0
		}
		if (r.Priority != sup && r.Priority != look) || (r.Priority == sup && r.Table != mainTable) || (r.Priority == look && r.Table != s.Table) || (r.Family != unix.AF_INET && r.Family != unix.AF_INET6) || prefix.Addr().Is4() != (r.Family == unix.AF_INET) || !reflect.DeepEqual(r, *expected) {
			return routingPlan{}, fmt.Errorf("unsupported policy rule at priority %d", r.Priority)
		}
		rule := RouteRule{Priority: r.Priority, Src: prefix.Masked().String(), Table: r.Table, SuppressMain: r.Priority == sup}
		if have[rule] {
			return routingPlan{}, fmt.Errorf("duplicate policy rule")
		}
		have[rule] = true
		existing = append(existing, rule)
	}
	var routes []routingChange
	families := map[int]bool{}
	for _, r := range s.Routes {
		gateway, ok := netip.AddrFromSlice(r.Gw)
		if !ok {
			return routingPlan{}, fmt.Errorf("unsupported route in table %d", s.Table)
		}
		gateway = gateway.Unmap()
		if r.Dst != nil {
			ones, bits := r.Dst.Mask.Size()
			if ones != 0 || (bits != 32 && bits != 128) {
				return routingPlan{}, fmt.Errorf("non-default route in table %d", s.Table)
			}
		}
		expected := netlink.Route{LinkIndex: r.LinkIndex, Dst: r.Dst, Gw: r.Gw, Table: s.Table, Family: r.Family, Protocol: unix.RTPROT_BOOT, Type: unix.RTN_UNICAST}
		// Linux assigns the default IPv6 route metric when none is specified.
		if r.Family == unix.AF_INET6 && r.Priority == 1024 {
			expected.Priority = 1024
		}
		if r.LinkIndex <= 0 || (r.Family != unix.AF_INET && r.Family != unix.AF_INET6) || gateway.Is4() != (r.Family == unix.AF_INET) || !reflect.DeepEqual(r, expected) || families[r.Family] {
			return routingPlan{}, fmt.Errorf("unsupported or ambiguous route in table %d", s.Table)
		}
		families[r.Family] = true
		routes = append(routes, routingChange{Table: s.Table, Family: r.Family, Gateway: gateway.String(), LinkIndex: r.LinkIndex})
	}
	plan := routingPlan{Scope: "source_routing_only", Complete: true}
	var wanted []RouteRule
	var desired *routingChange
	if ensure && spec.SNATIP != "" {
		snat, err := netip.ParseAddr(spec.SNATIP)
		if err != nil {
			return routingPlan{}, err
		}
		client, err := netip.ParsePrefix(spec.ClientSubnet)
		if err != nil {
			return routingPlan{}, err
		}
		if s.Egress == "" || s.EgressIndex <= 0 || (spec.EgressIface != "" && spec.EgressIface != s.Egress) || (spec.Gateway != "" && spec.Gateway != s.Gateway) {
			return routingPlan{}, fmt.Errorf("unresolved egress or gateway")
		}
		primary := false
		for _, address := range s.Addresses {
			if address.IPNet == nil {
				return routingPlan{}, fmt.Errorf("unreadable egress address")
			}
			ip, ok := netip.AddrFromSlice(address.IP)
			if !ok {
				return routingPlan{}, fmt.Errorf("unreadable egress address")
			}
			ip = ip.Unmap()
			if ip.Is4() != snat.Is4() || address.Flags&1 != 0 || address.Scope != 0 {
				continue
			}
			primary = ip == snat
			break
		}
		if !primary && snat.Is4() != client.Addr().Is4() {
			plan.Warning = fmt.Sprintf("%s: snat_ip %s and client subnet %s differ in family; source routing skipped", spec.Name, spec.SNATIP, spec.ClientSubnet)
		} else if !primary && s.Gateway == "" {
			plan.Warning = fmt.Sprintf("%s: no gateway for snat_ip %s on %s (set egress_gateway); source routing skipped", spec.Name, spec.SNATIP, s.Egress)
		} else if !primary {
			gateway, err := netip.ParseAddr(s.Gateway)
			if err != nil || gateway.Is4() != snat.Is4() {
				return routingPlan{}, fmt.Errorf("invalid gateway family")
			}
			family := unix.AF_INET
			if snat.Is6() {
				family = unix.AF_INET6
			}
			desired = &routingChange{Kind: "replace_default", Table: s.Table, Family: family, Gateway: gateway.String(), LinkIndex: s.EgressIndex}
			seen := map[RouteRule]bool{}
			for _, src := range []netip.Prefix{client.Masked(), netip.PrefixFrom(snat, snat.BitLen())} {
				for _, rule := range []RouteRule{{sup, src.String(), mainTable, true}, {look, src.String(), s.Table, false}} {
					if !seen[rule] {
						wanted = append(wanted, rule)
						seen[rule] = true
					}
				}
			}
		}
	}
	if desired != nil {
		present := false
		for _, route := range routes {
			if route.Family == desired.Family && route.Gateway == desired.Gateway && route.LinkIndex == desired.LinkIndex {
				present = true
			}
		}
		if !present {
			plan.Changes = append(plan.Changes, *desired)
		}
	}
	want := map[RouteRule]bool{}
	for _, rule := range wanted {
		want[rule] = true
	}
	for _, rule := range existing {
		if !want[rule] {
			plan.Changes = append(plan.Changes, routingChange{Kind: "delete_rule", Rule: rule})
		}
	}
	for _, rule := range wanted {
		if !have[rule] {
			plan.Changes = append(plan.Changes, routingChange{Kind: "add_rule", Rule: rule})
		}
	}
	for _, route := range routes {
		if desired == nil || route.Family != desired.Family {
			route.Kind = "delete_route"
			plan.Changes = append(plan.Changes, route)
		}
	}
	return plan, nil
}

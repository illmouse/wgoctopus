//go:build linux

package hop

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
)

// Plan is observational and cannot authorize execution.
type Plan struct {
	Complete  bool
	IPTables  [][]string
	Conntrack []ConntrackIntent
}

// Membership is dynamic; this is a nonexecutable deletion predicate.
type ConntrackIntent struct {
	Executable              bool
	Protocol                string
	OriginalDestination     string
	OriginalDestinationPort int
}

type planChain struct{ table, name, hook string }

var planChains = []planChain{{"nat", dnatChain, "PREROUTING"}, {"nat", snatChain, "POSTROUTING"}, {"filter", fwdChain, "FORWARD"}}

func PlanSnapshot(s Snapshot, h *state.Hop) (Plan, error) {
	return planSnapshot(s, h, nil)
}

func planSnapshot(s Snapshot, h *state.Hop, result *Result) (Plan, error) {
	ordinary := result != nil
	var plan Plan
	tables := map[string]netsetup.FirewallTable{"nat": s.IPv4NAT, "filter": s.IPv4Filter}
	if h != nil {
		ip, err := netip.ParseAddr(h.HopIP)
		if err != nil || !ip.Is4() || h.WANInterface == "" || s.Interface != h.WANInterface || s.InterfaceIndex <= 0 || s.IPv4Forward != "1" {
			return plan, fmt.Errorf("invalid hop or unavailable forwarding/interface snapshot")
		}
		assigned := false
		for _, a := range s.Addresses {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				return plan, fmt.Errorf("invalid interface address %q", a)
			}
			if p.Addr() == ip {
				assigned = true
			}
		}
		if !assigned {
			return plan, fmt.Errorf("hop address is not assigned to interface")
		}
	}
	wanted := map[int][]rule{}
	if h != nil {
		for _, r := range h.Routes {
			ip, err := netip.ParseAddr(r.BackendIP)
			if err != nil || !ip.Is4() || r.ListenPort < 1 || r.ListenPort > 65535 || r.BackendPort < 1 || r.BackendPort > 65535 || wanted[r.ListenPort] != nil {
				return plan, fmt.Errorf("invalid or duplicate hop route")
			}
			wanted[r.ListenPort] = routeRules(h, r)
		}
	}
	old := map[int][]rule{}
	hooks := map[string][][]string{}
	for _, c := range planChains {
		t := tables[c.table]
		if t.Chains == nil || t.Policies[c.hook] == "" {
			return Plan{}, fmt.Errorf("missing %s table or %s hook", c.table, c.hook)
		}
		if _, ok := t.Chains[c.hook]; !ok {
			return Plan{}, fmt.Errorf("missing hook chain %s", c.hook)
		}
		if _, ok := t.Policies[c.name]; ok {
			return Plan{}, fmt.Errorf("owned chain %s is a builtin", c.name)
		}
		for chain, rules := range t.Chains {
			for _, fields := range rules {
				if len(fields) < 3 || fields[0] != "-A" || fields[1] != chain {
					return Plan{}, fmt.Errorf("malformed rule in %s", chain)
				}
				for i := 2; i < len(fields); i++ {
					if fields[i] == c.name {
						if chain != c.hook || i != len(fields)-1 || i < 3 || fields[i-1] != "-j" || !knownPlanJump(c, observedHopSpec(fields[2:], ordinary)) {
							return Plan{}, fmt.Errorf("ambiguous reference to %s", c.name)
						}
						hooks[c.name] = append(hooks[c.name], append([]string(nil), fields[2:]...))
					}
				}
			}
		}
		for _, fields := range t.Chains[c.name] {
			spec := append([]string(nil), fields[2:]...)
			port, ok := ownedPlanRule(c, observedHopSpec(spec, ordinary))
			if !ok {
				return Plan{}, fmt.Errorf("unsupported rule in %s", c.name)
			}
			old[port] = append(old[port], rule{c.table, c.name, spec})
		}
	}
	emit := func(args ...string) { plan.IPTables = append(plan.IPTables, append([]string{"-w"}, args...)) }
	if h != nil {
		for _, c := range planChains {
			if _, ok := tables[c.table].Chains[c.name]; !ok {
				emit("-t", c.table, "-N", c.name)
			}
		}
	}
	var missingHooks []rule
	for _, c := range planChains {
		var desired []string
		if h != nil {
			for _, j := range jumpRules(h) {
				if j.chain == c.hook && j.table == c.table {
					desired = j.spec
				}
			}
		}
		seen := false
		for _, spec := range hooks[c.name] {
			if desired != nil && equalPlanSpec(observedHopSpec(spec, ordinary), desired) {
				if !seen {
					seen = true
					continue
				}
			}
			emit(append([]string{"-t", c.table, "-D", c.hook}, spec...)...)
		}
		if desired != nil && !seen {
			missingHooks = append(missingHooks, rule{c.table, c.hook, desired})
		}
	}
	ports := map[int]bool{}
	for p := range old {
		ports[p] = true
	}
	for p := range wanted {
		ports[p] = true
	}
	ordered := make([]int, 0, len(ports))
	for p := range ports {
		ordered = append(ordered, p)
	}
	sort.Ints(ordered)
	for _, p := range ordered {
		if h == nil {
			if ordinary {
				result.RemovedRoutes = append(result.RemovedRoutes, p)
			}
			for _, r := range old[p] {
				emit(r.del()...)
			}
			continue
		}
		compare := old[p]
		if ordinary {
			compare = make([]rule, 0, len(old[p]))
			for _, r := range old[p] {
				compare = append(compare, rule{r.table, r.chain, observedHopSpec(r.spec, true)})
			}
		}
		if equalPlanRules(compare, wanted[p]) {
			continue
		}
		if ordinary {
			switch {
			case len(old[p]) == 0:
				result.AddedRoutes = append(result.AddedRoutes, p)
			case len(wanted[p]) == 0:
				result.RemovedRoutes = append(result.RemovedRoutes, p)
			default:
				result.ChangedRoutes = append(result.ChangedRoutes, p)
			}
		}
		for _, r := range wanted[p] {
			emit(r.add()...)
		}
		for _, r := range old[p] {
			emit(r.del()...)
		}
		if s.ConntrackEnabled {
			ip := s.LastHopIP
			if h != nil {
				ip = h.HopIP
			}
			if ip != "" {
				parsed, err := netip.ParseAddr(ip)
				if err != nil || !parsed.Is4() {
					return Plan{}, fmt.Errorf("invalid previous hop address")
				}
				plan.Conntrack = append(plan.Conntrack, ConntrackIntent{Protocol: "udp", OriginalDestination: ip, OriginalDestinationPort: p})
			}
		}
	}
	for _, j := range missingHooks {
		emit(append([]string{"-t", j.table, "-I", j.chain, "1"}, j.spec...)...)
	}
	if h == nil {
		for _, c := range planChains {
			if _, ok := tables[c.table].Chains[c.name]; ok {
				// Delete only an empty, unreferenced chain.
				emit("-t", c.table, "-X", c.name)
			}
		}
		if s.ConntrackEnabled && s.LastHopIP != "" {
			for _, p := range ordered {
				plan.Conntrack = append(plan.Conntrack, ConntrackIntent{Protocol: "udp", OriginalDestination: s.LastHopIP, OriginalDestinationPort: p})
			}
		}
	}
	return plan, nil
}

func normalizePlanSpec(spec []string) []string {
	out := make([]string, 0, len(spec))
	for i := 0; i < len(spec); i++ {
		if spec[i] == "-m" && i+1 < len(spec) && spec[i+1] == "udp" {
			i++
			continue
		}
		v := spec[i]
		if strings.HasSuffix(v, "/32") {
			if p, err := netip.ParsePrefix(v); err == nil && p.Addr().Is4() {
				v = p.Addr().String()
			}
		}
		out = append(out, v)
	}
	return out
}
func equalPlanSpec(a, b []string) bool {
	return strings.Join(a, " ") == strings.Join(b, " ")
}
func equalPlanRules(a, b []rule) bool {
	if len(a) != len(b) {
		return false
	}
	used := make([]bool, len(b))
	for _, x := range a {
		found := false
		for i, y := range b {
			if !used[i] && x.table == y.table && x.chain == y.chain && equalPlanSpec(x.spec, y.spec) {
				used[i] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func knownPlanJump(c planChain, spec []string) bool {
	s := normalizePlanSpec(spec)
	switch c.name {
	case dnatChain:
		return matchPlanShape(s, []string{"-i", "*", "-d", "ip", "-p", "udp", "-j", dnatChain}) || matchPlanShape(s, []string{"-d", "ip", "-i", "*", "-p", "udp", "-j", dnatChain})
	case snatChain:
		return matchPlanShape(s, []string{"-o", "*", "-p", "udp", "-j", snatChain})
	case fwdChain:
		return matchPlanShape(s, []string{"-i", "*", "-o", "*", "-p", "udp", "-j", fwdChain}) && s[1] == s[3]
	}
	return false
}
func ownedPlanRule(c planChain, spec []string) (int, bool) {
	s := normalizePlanSpec(spec)
	tag := comment(s)
	if !strings.HasPrefix(tag, "wgoct:hop:") {
		return 0, false
	}
	port, err := strconv.Atoi(strings.TrimPrefix(tag, "wgoct:hop:"))
	if err != nil || port < 1 || port > 65535 || tag != fmt.Sprintf("wgoct:hop:%d", port) {
		return 0, false
	}
	var shapes [][]string
	switch c.name {
	case dnatChain:
		shapes = [][]string{{"-p", "udp", "--dport", "port", "-m", "comment", "--comment", tag, "-j", "DNAT", "--to-destination", "*"}}
	case snatChain:
		shapes = [][]string{{"-p", "udp", "-d", "ip", "--dport", "port", "-m", "conntrack", "--ctstate", "DNAT", "--ctorigdst", "ip", "--ctorigdstport", "port", "-m", "comment", "--comment", tag, "-j", "MASQUERADE"}}
	case fwdChain:
		shapes = [][]string{{"-i", "*", "-o", "*", "-p", "udp", "-d", "ip", "--dport", "port", "-m", "conntrack", "--ctstate", "DNAT", "--ctorigdst", "ip", "--ctorigdstport", "port", "-m", "comment", "--comment", tag, "-j", "ACCEPT"}, {"-i", "*", "-o", "*", "-p", "udp", "-s", "ip", "--sport", "port", "-m", "conntrack", "--ctstate", "ESTABLISHED", "-m", "comment", "--comment", tag, "-j", "ACCEPT"}}
	}
	for _, shape := range shapes {
		if !matchPlanShape(s, shape) {
			continue
		}
		if c.name == dnatChain {
			if s[3] != strconv.Itoa(port) {
				continue
			}
			dest := strings.Split(s[len(s)-1], ":")
			if !matchPlanShape(dest, []string{"ip", "port"}) {
				continue
			}
		}
		if c.name == snatChain && s[13] != strconv.Itoa(port) {
			continue
		}
		if c.name == fwdChain && (s[1] != s[3] || (s[13] == "DNAT" && s[17] != strconv.Itoa(port))) {
			continue
		}
		return port, true
	}
	return 0, false
}
func matchPlanShape(s, shape []string) bool {
	if len(s) != len(shape) {
		return false
	}
	for i, v := range shape {
		switch v {
		case "*":
			if s[i] == "" || strings.HasPrefix(s[i], "-") {
				return false
			}
		case "ip":
			ip, err := netip.ParseAddr(s[i])
			if err != nil || !ip.Is4() {
				return false
			}
		case "port":
			p, err := strconv.Atoi(s[i])
			if err != nil || p < 1 || p > 65535 {
				return false
			}
		default:
			if s[i] != v {
				return false
			}
		}
	}
	return true
}

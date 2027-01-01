package hop

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/illmouse/wgoctopus/internal/netsetup"
	"github.com/illmouse/wgoctopus/internal/state"
)

const (
	dnatChain = "WGOCT_HOP_DNAT"
	snatChain = "WGOCT_HOP_SNAT"
	fwdChain  = "WGOCT_HOP_FWD"
)

type Deps struct {
	Runner          netsetup.Executor
	Path            string
	IPForwardReader func() (bool, error)
	AddrChecker     func(iface, ip string) (bool, error)
	Conntrack       Conntrack
	StateDir        string
}

type Forwarder struct {
	deps                                                     Deps
	standardPlanning                                         bool
	mu                                                       sync.Mutex
	lastHopIP                                                string
	lastRoutes                                               map[int]bool
	flushedTotal, flushErrorsTotal, applyErrorsTotal, routes atomic.Int64
}
type Result struct {
	Changed                                   bool
	AddedRoutes, RemovedRoutes, ChangedRoutes []int
	Warnings                                  []string
	Flushed                                   int
}

type Stats struct{ FlushedTotal, FlushErrorsTotal, ApplyErrorsTotal, Routes int64 }

func New(deps Deps) *Forwarder {
	standardPlanning := deps.Runner == nil && (deps.Path == "" || deps.Path == "iptables") && deps.IPForwardReader == nil && deps.AddrChecker == nil
	if deps.Runner == nil {
		deps.Runner = netsetup.NewCommandExecutor(deps.Path)
	}
	if deps.IPForwardReader == nil {
		deps.IPForwardReader = readIPForward
	}
	if deps.AddrChecker == nil {
		deps.AddrChecker = hasAddress
	}
	return &Forwarder{deps: deps, standardPlanning: standardPlanning}
}

func readIPForward() (bool, error) {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return false, err
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(b)))
	return v == 1, err
}

func hasAddress(iface, ip string) (bool, error) {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return false, err
	}
	addrs, err := i.Addrs()
	if err != nil {
		return false, err
	}
	want, err := netip.ParseAddr(ip)
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		p, e := netip.ParsePrefix(a.String())
		if e == nil && p.Addr() == want {
			return true, nil
		}
	}
	return false, nil
}

func (f *Forwarder) run(args ...string) (string, int, error) {
	return f.deps.Runner.Run(append([]string{"-w"}, args...))
}

func (f *Forwarder) checked(args ...string) (string, error) {
	out, code, err := f.run(args...)
	if err == nil && code != 0 {
		err = fmt.Errorf("iptables %s exited %d: %s", strings.Join(args, " "), code, strings.TrimSpace(out))
	}
	return out, err
}

type rule struct {
	table, chain string
	spec         []string
}

func (r rule) add() []string {
	a := []string{}
	if r.table != "" {
		a = append(a, "-t", r.table)
	}
	return append(append(a, "-A", r.chain), r.spec...)
}
func (r rule) del() []string {
	a := []string{}
	if r.table != "" {
		a = append(a, "-t", r.table)
	}
	return append(append(a, "-D", r.chain), r.spec...)
}

func routeRules(h *state.Hop, r state.HopRoute) []rule {
	tag := []string{"-m", "comment", "--comment", fmt.Sprintf("wgoct:hop:%d", r.ListenPort)}
	return []rule{
		{"nat", dnatChain, append(append([]string{"-p", "udp", "--dport", strconv.Itoa(r.ListenPort)}, tag...), "-j", "DNAT", "--to-destination", net.JoinHostPort(r.BackendIP, strconv.Itoa(r.BackendPort)))},
		{"nat", snatChain, append(append([]string{"-p", "udp", "-d", r.BackendIP, "--dport", strconv.Itoa(r.BackendPort), "-m", "conntrack", "--ctstate", "DNAT", "--ctorigdst", h.HopIP, "--ctorigdstport", strconv.Itoa(r.ListenPort)}, tag...), "-j", "MASQUERADE")},
		{"filter", fwdChain, append(append([]string{"-i", h.WANInterface, "-o", h.WANInterface, "-p", "udp", "-d", r.BackendIP, "--dport", strconv.Itoa(r.BackendPort), "-m", "conntrack", "--ctstate", "DNAT", "--ctorigdst", h.HopIP, "--ctorigdstport", strconv.Itoa(r.ListenPort)}, tag...), "-j", "ACCEPT")},
		{"filter", fwdChain, append(append([]string{"-i", h.WANInterface, "-o", h.WANInterface, "-p", "udp", "-s", r.BackendIP, "--sport", strconv.Itoa(r.BackendPort), "-m", "conntrack", "--ctstate", "ESTABLISHED"}, tag...), "-j", "ACCEPT")},
	}
}

func (f *Forwarder) Apply(ctx context.Context, h *state.Hop) (result Result, retErr error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer func() {
		if retErr != nil {
			f.applyErrorsTotal.Add(1)
		}
	}()
	select {
	case <-ctx.Done():
		return Result{}, ctx.Err()
	default:
	}
	if h != nil {
		on, err := f.deps.IPForwardReader()
		if err != nil {
			return Result{}, err
		}
		if !on {
			return Result{}, fmt.Errorf("ipv4 forwarding disabled")
		}
		ok, err := f.deps.AddrChecker(h.WANInterface, h.HopIP)
		if err != nil {
			return Result{}, err
		}
		if !ok {
			return Result{}, fmt.Errorf("hop ip %s is not assigned to interface %s", h.HopIP, h.WANInterface)
		}
	}
	fw := netsetup.IPTables{Exec: f.deps.Runner}
	nat, err := fw.ReadFirewallTable("nat")
	if err != nil {
		return result, err
	}
	filter, err := fw.ReadFirewallTable("filter")
	if err != nil {
		return result, err
	}
	snapshot := Snapshot{IPv4NAT: nat, IPv4Filter: filter}
	if h != nil {
		snapshot.IPv4Forward, snapshot.Interface, snapshot.InterfaceIndex = "1", h.WANInterface, 1
		snapshot.Addresses = []string{h.HopIP + "/32"}
	}
	plan, err := planSnapshot(snapshot, h, &result)
	if err != nil {
		return result, err
	}
	// Legacy destination-only cleanup is never replayed by ordinary apply.
	for _, argv := range plan.IPTables {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if _, err := f.checked(argv[1:]...); err != nil {
			return result, err
		}
		result.Changed = true
	}
	// Live rules identify the route, not who created a conntrack entry.
	f.lastHopIP = ""
	var routes int
	if h != nil {
		f.lastHopIP, routes = h.HopIP, len(h.Routes)
	}
	f.routes.Store(int64(routes))
	return result, nil
}

func (f *Forwarder) Stats() Stats {
	return Stats{f.flushedTotal.Load(), f.flushErrorsTotal.Load(), f.applyErrorsTotal.Load(), f.routes.Load()}
}

func comment(fields []string) string {
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "--comment" {
			return fields[i+1]
		}
	}
	return ""
}
func jumpRules(h *state.Hop) []rule {
	if h == nil {
		return nil
	}
	return []rule{{"nat", "PREROUTING", []string{"-i", h.WANInterface, "-d", h.HopIP, "-p", "udp", "-j", dnatChain}}, {"nat", "POSTROUTING", []string{"-o", h.WANInterface, "-p", "udp", "-j", snatChain}}, {"filter", "FORWARD", []string{"-i", h.WANInterface, "-o", h.WANInterface, "-p", "udp", "-j", fwdChain}}}
}

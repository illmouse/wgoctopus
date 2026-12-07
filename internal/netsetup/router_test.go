package netsetup

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type fakeRoutes struct {
	log      []string
	rules    []RouteRule
	routes   map[int]string
	gateway  string
	primary  bool
	gwLookup int
}

func (f *fakeRoutes) Rules() ([]RouteRule, error) { return append([]RouteRule(nil), f.rules...), nil }
func (f *fakeRoutes) AddRule(r RouteRule) error {
	f.log = append(f.log, fmt.Sprintf("rule add %+v", r))
	f.rules = append(f.rules, r)
	return nil
}
func (f *fakeRoutes) DelRule(r RouteRule) error {
	f.log = append(f.log, fmt.Sprintf("rule del %+v", r))
	for i, h := range f.rules {
		if h == r {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			break
		}
	}
	return nil
}
func (f *fakeRoutes) ReplaceDefault(table int, gw, iface string) error {
	f.log = append(f.log, fmt.Sprintf("route replace default via %s dev %s table %d", gw, iface, table))
	f.routes[table] = gw
	return nil
}
func (f *fakeRoutes) FlushTable(table int) error {
	if _, ok := f.routes[table]; ok {
		f.log = append(f.log, fmt.Sprintf("route flush table %d", table))
		delete(f.routes, table)
	}
	return nil
}
func (f *fakeRoutes) DefaultGateway(string, bool) (string, error) { f.gwLookup++; return f.gateway, nil }
func (f *fakeRoutes) IsPrimary(string, string) (bool, error)      { return f.primary, nil }

func newRouter(gw string) (Router, *fakeRoutes) {
	f := &fakeRoutes{routes: map[int]string{}, gateway: gw}
	return Router{Ops: f}, f
}

var spec = RouteSpec{Name: "awg0", ClientSubnet: "10.8.0.0/24", EgressIface: "eth0", SNATIP: "192.0.2.5"}

func wantRules() []RouteRule {
	table := RouteTable("awg0")
	sup, look := RoutePriorities(table)
	return []RouteRule{
		{sup, "10.8.0.0/24", 254, true}, {look, "10.8.0.0/24", table, false},
		{sup, "192.0.2.5/32", 254, true}, {look, "192.0.2.5/32", table, false},
	}
}

func TestRouteIDsInRange(t *testing.T) {
	for _, n := range []string{"awg0", "wgp1", "a"} {
		tb := RouteTable(n)
		s, l := RoutePriorities(tb)
		if tb < 10000 || tb > 19999 || s < 20000 || l > 39999 || RouteTable(n) != tb {
			t.Fatalf("%s: table %d prio %d/%d", n, tb, s, l)
		}
	}
}

func TestSecondaryIPAutoGateway(t *testing.T) {
	r, f := newRouter("192.0.2.1")
	if w, err := r.Ensure(spec); err != nil || w != "" {
		t.Fatal(w, err)
	}
	if got := f.routes[RouteTable("awg0")]; got != "192.0.2.1" || f.gwLookup != 1 {
		t.Fatalf("route %q lookups %d", got, f.gwLookup)
	}
	if !reflect.DeepEqual(f.rules, wantRules()) {
		t.Fatalf("rules %+v", f.rules)
	}
}

func TestExplicitGatewaySkipsDetection(t *testing.T) {
	r, f := newRouter("")
	s := spec
	s.Gateway = "192.0.2.254"
	if _, err := r.Ensure(s); err != nil {
		t.Fatal(err)
	}
	if f.routes[RouteTable("awg0")] != "192.0.2.254" || f.gwLookup != 0 || len(f.rules) != 4 {
		t.Fatalf("%v %d %v", f.routes, f.gwLookup, f.rules)
	}
}

func TestNoGatewayWarnsAndInstallsNothing(t *testing.T) {
	r, f := newRouter("")
	w, err := r.Ensure(spec)
	if err != nil || !strings.Contains(w, "no gateway") || len(f.rules) != 0 || len(f.routes) != 0 {
		t.Fatal(w, err, f.rules, f.routes)
	}
}

func TestPrimaryAddressNeedsNoPolicyRouting(t *testing.T) {
	r, f := newRouter("192.0.2.1")
	f.primary = true
	if _, err := r.Ensure(spec); err != nil || len(f.log) != 0 {
		t.Fatal(err, f.log)
	}
}

func TestCleanupWhenSNATIPCleared(t *testing.T) {
	r, f := newRouter("192.0.2.1")
	_, _ = r.Ensure(spec)
	f.rules = append(f.rules, RouteRule{100, "10.0.0.0/8", 5, false}) // foreign rule stays
	s := spec
	s.SNATIP = ""
	if _, err := r.Ensure(s); err != nil {
		t.Fatal(err)
	}
	if len(f.routes) != 0 || len(f.rules) != 1 || f.rules[0].Priority != 100 {
		t.Fatalf("%v %v", f.routes, f.rules)
	}
}

func TestSNATIPChangeReplacesStaleRules(t *testing.T) {
	r, f := newRouter("192.0.2.1")
	_, _ = r.Ensure(spec)
	s := spec
	s.SNATIP = "192.0.2.6"
	if _, err := r.Ensure(s); err != nil {
		t.Fatal(err)
	}
	for _, h := range f.rules {
		if h.Src == "192.0.2.5/32" {
			t.Fatalf("stale rule %+v", h)
		}
	}
	if len(f.rules) != 4 {
		t.Fatalf("%v", f.rules)
	}
}

func TestSecondApplyIsIdempotent(t *testing.T) {
	r, f := newRouter("192.0.2.1")
	_, _ = r.Ensure(spec)
	f.log = nil
	if _, err := r.Ensure(spec); err != nil {
		t.Fatal(err)
	}
	for _, l := range f.log {
		if strings.HasPrefix(l, "rule") {
			t.Fatalf("rule churn: %v", f.log)
		}
	}
	if len(f.rules) != 4 {
		t.Fatalf("%v", f.rules)
	}
}

//go:build linux

package manager

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/netsetup"
)

func TestReviewedNonemptyRoutingIsolated(t *testing.T) {
	if os.Getenv("WGOCTOPUS_TEST_BOUND_TUN") != "1" {
		t.Skip("requires disposable user, network and mount namespaces")
	}
	for _, kind := range []string{"user", "net", "mnt"} {
		host := os.Getenv("WGOCTOPUS_HOST_" + strings.ToUpper(kind) + "NS")
		current, err := os.Readlink("/proc/self/ns/" + kind)
		if err != nil || host == "" || current == host {
			t.Fatalf("%s namespace not distinct", kind)
		}
	}
	for _, args := range [][]string{{"link", "add", "uplink0", "type", "dummy"}, {"link", "set", "uplink0", "up"}, {"addr", "add", "198.51.100.1/24", "dev", "uplink0"}} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s: %v", args, out, err)
		}
	}
	spec := netsetup.RouteSpec{Name: "wgotest0", ClientSubnet: "192.0.2.0/24", EgressIface: "uplink0", SNATIP: "198.51.100.2", Gateway: "198.51.100.254"}
	observation, err := netsetup.ObserveRouting(spec, true)
	if err != nil {
		t.Fatal(err)
	}
	var reservations netsetup.RoutingReservations
	route, err := reservations.Compile(observation, spec, true)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := json.Marshal(route.Operations())
	if err != nil {
		t.Fatal(err)
	}
	if string(expected) == "null" || string(expected) == "[]" {
		t.Fatal("routing fixture is empty")
	}
	data, err := json.Marshal(reviewedOperations(planEnvelope{sequence: []frozenOperation{{kind: frozenRouting, target: spec.Name, routing: &route}}}))
	if err != nil {
		t.Fatal(err)
	}
	var preview []struct {
		Routing json.RawMessage `json:"routing"`
		Noop    bool            `json:"noop"`
	}
	if err := json.Unmarshal(data, &preview); err != nil {
		t.Fatal(err)
	}
	if preview[0].Noop || string(preview[0].Routing) != string(expected) {
		t.Fatalf("retained=%s preview=%s", expected, preview[0].Routing)
	}
	t.Logf("compared retained nonempty routing operations: %s", expected)
}

//go:build linux

package netsetup

import (
	"github.com/vishvananda/netlink"
	"testing"
)

func TestOwnedTUNFrozenBaseline(t *testing.T) {
	baseline := OwnedTUNBaseline(17)
	if baseline.MTU != 1420 {
		t.Fatalf("unexpected AWG launch MTU: %d", baseline.MTU)
	}
	if err := ValidateOwnedTUNBaseline(baseline, 17); err != nil {
		t.Fatal(err)
	}
	if err := ValidateOwnedTUNBaseline(baseline, 18); err == nil {
		t.Fatal("accepted incorrect identity")
	}
	changed := baseline
	changed.MTU = 1400
	if err := ValidateOwnedTUNBaseline(changed, 17); err == nil {
		t.Fatal("accepted incompatible MTU")
	}
	changed = baseline
	changed.addresses = []netlink.Addr{{}}
	if err := ValidateOwnedTUNBaseline(changed, 17); err == nil {
		t.Fatal("accepted ambiguous address")
	}
	effects, err := PlanOwnedTUNEnsure("10.4.0.1/24", 1400)
	if err != nil {
		t.Fatal(err)
	}
	if len(effects) != 3 || effects[0].Kind != "add_address" || effects[0].Address.IPNet.String() != "10.4.0.1/24" || effects[1].Kind != "set_mtu" || effects[1].MTU != 1400 || effects[2].Kind != "set_up" {
		t.Fatalf("unexpected effects: %+v", effects)
	}
}

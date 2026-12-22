package netsetup

import "testing"

func TestFrozenNumberedHookDeletion(t *testing.T) {
	before := FirewallSnapshot{IPv4Filter: FirewallTable{Chains: map[string][][]string{"FORWARD": {{"-A", "FORWARD", "-j", "WGOCT_ISO_FWD"}, {"-A", "FORWARD", "-j", "ACCEPT"}}}}}
	if _, err := ValidateFrozenFirewall(before, []FirewallChange{{Args: []string{"-D", "FORWARD", "1"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateFrozenFirewall(before, []FirewallChange{{Args: []string{"-D", "FORWARD", "2"}}}); err == nil {
		t.Fatal("foreign rule deletion accepted")
	}
}

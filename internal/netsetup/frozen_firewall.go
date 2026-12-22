package netsetup

import (
	"errors"
	"reflect"
	"strconv"
)

// ValidateFrozenFirewall rejects changes outside application chains and hooks.
func ValidateFrozenFirewall(before FirewallSnapshot, changes []FirewallChange) (FirewallSnapshot, error) {
	current := before
	for _, change := range changes {
		args := change.Args
		if len(args) >= 2 && args[0] == "-t" {
			args = args[2:]
		}
		if len(args) < 2 {
			return FirewallSnapshot{}, errors.New("invalid firewall payload")
		}
		switch args[1] {
		case "WGOCT_FWD", "WGOCT_NAT", "WGOCT_ISO_FWD", "WGOCT_ISO_IN":
		default:
			if !frozenHook(args) && !frozenNumberedHook(current, change, args) {
				return FirewallSnapshot{}, errors.New("unsupported firewall target")
			}
		}
		var err error
		current, err = SimulateFirewallChanges(current, []FirewallChange{change}, false)
		if err != nil {
			return FirewallSnapshot{}, err
		}
	}
	return current, nil
}

func frozenNumberedHook(snapshot FirewallSnapshot, change FirewallChange, args []string) bool {
	if len(args) != 3 || args[0] != "-D" {
		return false
	}
	index, err := strconv.Atoi(args[2])
	if err != nil || index < 1 || strconv.Itoa(index) != args[2] {
		return false
	}
	table := snapshot.IPv4Filter
	if change.IPv6 {
		table = snapshot.IPv6Filter
	}
	if len(change.Args) >= 2 && change.Args[0] == "-t" {
		if change.Args[1] != "nat" || change.IPv6 {
			return false
		}
		table = snapshot.IPv4NAT
	}
	rules := table.Chains[args[1]]
	if index > len(rules) {
		return false
	}
	rule := rules[index-1]
	return len(rule) == 4 && rule[0] == "-A" && rule[1] == args[1] && frozenHook(rule)
}

func frozenHook(args []string) bool {
	switch args[1] {
	case "INPUT", "FORWARD", "POSTROUTING":
	default:
		return false
	}
	rest := args[2:]
	if args[0] == "-I" && len(rest) > 0 {
		rest = rest[1:]
	}
	if len(rest) != 2 || rest[0] != "-j" {
		return false
	}
	switch rest[1] {
	case "WGOCT_FWD", "WGOCT_NAT", "WGOCT_ISO_FWD", "WGOCT_ISO_IN":
		return true
	}
	return false
}

// ApplyFrozenFirewall executes exact argv after checking the observed tables.
// Any error may follow a partial mutation; callers must retain that uncertainty.
func (f IPTables) ApplyFrozenFirewall(before FirewallSnapshot, changes []FirewallChange) error {
	if f.Exec != nil || f.Exec6 != nil {
		return errors.New("unsupported firewall executor")
	}
	if _, err := ValidateFrozenFirewall(before, changes); err != nil {
		return err
	}
	expected := before
	for _, change := range changes {
		live, err := f.FirewallSnapshot()
		if err != nil || !reflect.DeepEqual(live, expected) {
			return errors.New("stale firewall state")
		}
		next, err := SimulateFirewallChanges(expected, []FirewallChange{change}, false)
		if err != nil {
			return err
		}
		backend := f
		if change.IPv6 {
			backend.Path = f.IPv6Path
			if backend.Path == "" {
				backend.Path = "ip6tables"
			}
		}
		_, code, err := backend.run(change.Args...)
		if err != nil || code != 0 {
			return errors.New("frozen firewall operation failed")
		}
		expected = next
	}
	live, err := f.FirewallSnapshot()
	if err != nil || !reflect.DeepEqual(live, expected) {
		return errors.New("firewall postcondition changed")
	}
	return nil
}

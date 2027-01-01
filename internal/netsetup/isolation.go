package netsetup

import (
	"fmt"
	"net/netip"
	"strings"
)

// Isolation owns node-wide drop rules independently of per-interface accepts.
type Isolation interface {
	Prepare([]FirewallSpec) error
	Finish([]FirewallSpec) error
}

// OwnedInterfaces includes legacy firewall ownership across agent restarts.
func (f IPTables) OwnedInterfaces() ([]string, error) {
	specs, err := f.ownedSpecs()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, s := range specs {
		names = append(names, s.Name)
	}
	out, code, err := f.run("-t", "filter", "-S")
	if err != nil {
		return nil, fmt.Errorf("filter inventory: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("filter inventory failed (%d): %s", code, out)
	}
	for _, line := range strings.Split(out, "\n") {
		rule, err := splitRule(line)
		if err != nil {
			return nil, fmt.Errorf("filter inventory: %w", err)
		}
		if len(rule) < 2 || rule[0] != "-A" || rule[1] != "WGOCT_FWD" {
			continue
		}
		for i := 2; i+1 < len(rule); i++ {
			if rule[i] != "--comment" || !strings.HasPrefix(rule[i+1], "wgoct:") {
				continue
			}
			name := strings.TrimPrefix(rule[i+1], "wgoct:")
			if err := validateIface(name); err != nil {
				return nil, fmt.Errorf("filter inventory: %w", err)
			}
			names = append(names, name)
		}
	}
	return names, nil
}

func (f IPTables) ownedSpecs() ([]FirewallSpec, error) {
	var specs []FirewallSpec
	for _, table := range []struct {
		args  []string
		chain string
	}{{[]string{"-t", "nat"}, "WGOCT_NAT"}, {nil, "WGOCT_ISO_IN"}} {
		out, code, err := f.run(append(table.args, "-S", table.chain)...)
		if err != nil {
			return nil, err
		}
		if code != 0 {
			listing, listCode, listErr := f.run(append(append([]string(nil), table.args...), "-S")...)
			if listErr != nil {
				return nil, fmt.Errorf("listing table for %s: %w", table.chain, listErr)
			}
			if listCode != 0 {
				return nil, fmt.Errorf("listing table for %s failed (%d): %s", table.chain, listCode, listing)
			}
			for _, line := range strings.Split(listing, "\n") {
				fields, parseErr := splitRule(line)
				if parseErr != nil {
					return nil, parseErr
				}
				if len(fields) >= 2 && (fields[0] == "-N" || fields[0] == "-P" || fields[0] == "-A") && fields[1] == table.chain {
					return nil, fmt.Errorf("listing chain %s failed (%d): %s", table.chain, code, out)
				}
			}
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			rule, err := splitRule(line)
			if err != nil {
				return nil, err
			}
			var name, subnet string
			for i := 0; i+1 < len(rule); i++ {
				if rule[i] == "--comment" && strings.HasPrefix(rule[i+1], "wgoct:") {
					name = strings.TrimPrefix(rule[i+1], "wgoct:")
				}
				if rule[i] == "-s" {
					subnet = rule[i+1]
				}
			}
			if name != "" && subnet != "" {
				if err := validateSpec(FirewallSpec{Name: name, ClientSubnet: subnet}); err != nil {
					return nil, err
				}
				specs = append(specs, FirewallSpec{Name: name, ClientSubnet: subnet})
			}
		}
	}
	return specs, nil
}

func (f IPTables) Prepare(specs []FirewallSpec) error {
	owned, err := f.ownedSpecs()
	if err != nil {
		return err
	}
	return f.isolate(append(specs, owned...), false)
}
func (f IPTables) Finish(specs []FirewallSpec) error { return f.isolate(specs, true) }

func (f IPTables) checked(args ...string) error {
	out, code, err := f.run(args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("firewall command %v failed (%d): %s", args, code, out)
	}
	return nil
}

func (f IPTables) isolate(specs []FirewallSpec, prune bool) error {
	normalized := append([]FirewallSpec(nil), specs...)
	for i := range normalized {
		if err := validateSpec(normalized[i]); err != nil {
			return err
		}
		normalized[i].ClientSubnet = netip.MustParsePrefix(normalized[i].ClientSubnet).Masked().String()
	}
	specs = normalized
	unique := make([]FirewallSpec, 0, len(specs))
	seen := map[string]bool{}
	for _, s := range specs {
		key := s.Name + "/" + s.ClientSubnet
		if !seen[key] {
			unique = append(unique, s)
			seen[key] = true
		}
	}
	specs = unique
	for _, s := range specs {
		if err := validateSpec(s); err != nil {
			return err
		}
	}
	// Server tunnels are IPv4-only. Block IPv6 payloads, including link-local,
	// independently of any legacy UAPI configuration. Outer UDP is unaffected.
	v6 := f
	v6.Exec = f.Exec6
	v6.Path = f.IPv6Path
	if v6.Path == "" {
		v6.Path = "ip6tables"
	}
	for _, family := range []struct {
		fw   IPTables
		ipv6 bool
	}{{v6, true}, {f, false}} {
		for _, hook := range []struct{ parent, chain string }{{"FORWARD", "WGOCT_ISO_FWD"}, {"INPUT", "WGOCT_ISO_IN"}} {
			fw := family.fw
			if _, code, err := fw.run("-S", hook.chain); err != nil {
				return err
			} else if code != 0 {
				if err := fw.checked("-N", hook.chain); err != nil {
					return err
				}
			}
			var want [][]string
			for _, a := range specs {
				if !family.ipv6 && hook.parent == "INPUT" {
					// Non-terminating counter rule journals ownership before link creation,
					// so retry cleanup also finds interfaces whose NAT setup never ran.
					want = append(want, []string{"-A", hook.chain, "-s", a.ClientSubnet, "-i", a.Name, "-m", "comment", "--comment", "wgoct:" + a.Name})
				}
				if family.ipv6 {
					want = append(want, []string{"-A", hook.chain, "-i", a.Name, "-j", "DROP"})
					if hook.parent == "FORWARD" {
						want = append(want, []string{"-A", hook.chain, "-o", a.Name, "-j", "DROP"})
					}
					continue
				}
				for _, b := range specs {
					if a.Name == b.Name {
						continue
					}
					want = append(want, []string{"-A", hook.chain, "-d", b.ClientSubnet, "-i", a.Name, "-j", "DROP"})
					if hook.parent == "FORWARD" {
						want = append(want, []string{"-A", hook.chain, "-i", a.Name, "-o", b.Name, "-j", "DROP"})
					}
				}
			}
			// Add before deleting: failed reconciliations retain previous guards.
			for _, rule := range want {
				check := append([]string{"-C"}, rule[1:]...)
				if _, code, err := fw.run(check...); err != nil {
					return err
				} else if code != 0 {
					if err := fw.checked(rule...); err != nil {
						return err
					}
				}
			}
			// Insert before removing duplicate hooks. Existing ESTABLISHED accepts
			// must never bypass isolation, even during reconciliation.
			if err := fw.checked("-I", hook.parent, "1", "-j", hook.chain); err != nil {
				return err
			}
			out, code, err := fw.run("-S", hook.parent)
			if err != nil {
				return err
			}
			if code != 0 {
				return fmt.Errorf("cannot list %s", hook.parent)
			}
			position := 0
			var duplicates []int
			for _, line := range strings.Split(out, "\n") {
				rule, err := splitRule(line)
				if err != nil {
					return err
				}
				if len(rule) == 0 || rule[0] != "-A" {
					continue
				}
				position++
				if position > 1 && sameRuleLists([][]string{rule}, [][]string{{"-A", hook.parent, "-j", hook.chain}}) {
					duplicates = append(duplicates, position)
				}
			}
			for i := len(duplicates) - 1; i >= 0; i-- {
				if err := fw.checked("-D", hook.parent, fmt.Sprint(duplicates[i])); err != nil {
					return err
				}
			}
			if prune {
				out, code, err := fw.run("-S", hook.chain)
				if err != nil {
					return err
				}
				if code != 0 {
					return fmt.Errorf("cannot list %s", hook.chain)
				}
				for _, line := range strings.Split(out, "\n") {
					rule, err := splitRule(line)
					if err != nil {
						return err
					}
					if len(rule) == 0 || rule[0] != "-A" {
						continue
					}
					keep := false
					for _, desired := range want {
						if sameRuleLists([][]string{rule}, [][]string{desired}) {
							keep = true
							break
						}
					}
					if !keep {
						rule[0] = "-D"
						if err := fw.checked(rule...); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return nil
}

//go:build linux

package netsetup

import (
	"fmt"

	"github.com/vishvananda/netlink"
)

// ApplyFrozenLink executes only the supplied effect against the observed index.
func (Netlink) ApplyFrozenLink(name string, index int, effect LinkEffect) error {
	l, err := netlink.LinkByIndex(index)
	if err != nil {
		return err
	}
	if l.Attrs() == nil || l.Attrs().Index != index || l.Attrs().Name != name {
		return fmt.Errorf("link identity changed")
	}
	switch effect.Kind {
	case "add_address":
		return netlink.AddrAdd(l, &effect.Address)
	case "delete_address":
		return netlink.AddrDel(l, &effect.Address)
	case "set_mtu":
		return netlink.LinkSetMTU(l, effect.MTU)
	case "set_up":
		return netlink.LinkSetUp(l)
	case "delete_link":
		return netlink.LinkDel(l)
	default:
		return fmt.Errorf("unsupported link effect")
	}
}

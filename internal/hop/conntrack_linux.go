//go:build linux

package hop

// NetlinkConntrack enables the reviewed Linux conntrack backend.
type NetlinkConntrack struct{}

func (NetlinkConntrack) reviewedConntrack() {}

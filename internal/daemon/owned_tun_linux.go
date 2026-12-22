//go:build linux

package daemon

import (
	"errors"
	"net"
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

// An owned launch exclusively creates a non-persistent TUN. Keeping its file
// description alive binds ownership to this launch, not merely a reused name.
func prepareOwnedTUN(c *exec.Cmd, name string) (*os.File, int, error) {
	if !validName(name) {
		return nil, 0, errors.New("invalid owned TUN name")
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, err
	}
	file := os.NewFile(uintptr(fd), "owned-tun")
	fail := func(err error) (*os.File, int, error) { file.Close(); return nil, 0, err }
	req, err := unix.NewIfreq(name)
	if err != nil {
		return fail(err)
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR | unix.IFF_TUN_EXCL)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return fail(err)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return fail(err)
	}
	c.ExtraFiles = []*os.File{file}
	c.Env = append(c.Env, "WG_TUN_FD=3")
	return file, iface.Index, nil
}

func (s *Supervisor) OwnsLink(name string, index int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.items[name]
	if e == nil {
		return false
	}
	p, ok := e.process.(*execProcess)
	if !ok {
		return false
	}
	p.observationMu.Lock()
	defer p.observationMu.Unlock()
	if p.reaped || p.ownedTUN == nil || p.ownedIndex != index || p.procDir == nil {
		return false
	}
	req, err := unix.NewIfreq("")
	if err != nil || unix.IoctlIfreq(int(p.ownedTUN.Fd()), unix.TUNGETIFF, req) != nil || req.Name() != name {
		return false
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Index != index {
		return false
	}
	ticks, status, err := processStat(p.procDir)
	return err == nil && ticks == p.startTicks && (status == "R" || status == "S" || status == "D" || status == "I")
}

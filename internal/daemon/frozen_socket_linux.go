//go:build linux

package daemon

import (
	"errors"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// observeLaunchSocket binds a socket inode to the expected child process.
func observeLaunchSocket(path string, pid int) (os.FileInfo, error) {
	if pid <= 0 {
		return nil, errors.New("invalid process identity")
	}
	before, err := os.Lstat(path)
	if err != nil || before.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("launch socket unavailable")
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, errors.New("unexpected socket type")
	}
	if err := validateLaunchSocketConn(path, pid, before, unixConn); err != nil {
		return nil, err
	}
	return before, nil
}

func validateLaunchSocketConn(path string, pid int, expected os.FileInfo, unixConn *net.UnixConn) error {
	if pid <= 0 || expected == nil || unixConn == nil {
		return errors.New("invalid socket identity")
	}
	before, err := os.Lstat(path)
	if err != nil || before.Mode()&os.ModeSocket == 0 || !os.SameFile(expected, before) {
		return errors.New("launch socket replaced")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return err
	}
	var credential *unix.Ucred
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		credential, socketErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if socketErr != nil || credential == nil || int(credential.Pid) != pid {
		return errors.New("launch socket peer mismatch")
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		return errors.New("launch socket replaced")
	}
	return nil
}

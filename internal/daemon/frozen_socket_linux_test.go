//go:build linux

package daemon

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestObserveLaunchSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if _, err := observeLaunchSocket(path, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	if _, err := observeLaunchSocket(path, os.Getpid()+1); err == nil {
		t.Fatal("accepted wrong peer")
	}
	if _, err := observeLaunchSocket(path, 0); err == nil {
		t.Fatal("accepted invalid process")
	}
	if _, err := observeLaunchSocket(path+"-missing", os.Getpid()); err == nil {
		t.Fatal("accepted missing socket")
	}
}

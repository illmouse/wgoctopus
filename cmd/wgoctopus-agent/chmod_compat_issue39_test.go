package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestChmodCompatibilityIssue39(t *testing.T) {
	if os.Getenv("WGOCTOPUS_CHMOD_CHILD") == "1" {
		restricted := os.Getenv("WGOCTOPUS_CHMOD_RESTRICTED") == "1"
		for _, injected := range []error{unix.ENOSYS, unix.EPERM} {
			state := filepath.Join(os.Getenv("WGOCTOPUS_CHMOD_PARENT"), injected.Error())
			calls := 0
			chmod := func(fd int, path string, mode uint32, flags int) error {
				calls++
				return injected
			}
			fd, err := acquireRuntimeLockWithChmod(state, chmod)
			if !restricted {
				if err != nil {
					t.Fatalf("normal umask: %v", err)
				}
				unix.Close(fd)
				if calls != 0 {
					t.Fatalf("unexpected chmod calls: %d", calls)
				}
				fd, err = acquireRuntimeLockWithChmod(state, chmod)
				if err != nil {
					t.Fatalf("normal restart: %v", err)
				}
				unix.Close(fd)
				if calls != 0 {
					t.Fatalf("unexpected restart chmod calls: %d", calls)
				}
				continue
			}
			if !errors.Is(err, injected) || calls != 1 {
				t.Fatalf("first start: err=%v calls=%d", err, calls)
			}
			info, err := os.Stat(state)
			if err != nil || info.Mode().Perm() != 0 {
				t.Fatalf("state after failure: %v %v", info, err)
			}
			fd, err = acquireRuntimeLockWithChmod(state, chmod)
			if err == nil {
				unix.Close(fd)
				t.Fatal("unsafe restart succeeded")
			}
			if calls != 1 {
				t.Fatalf("existing directory repaired: %d", calls)
			}
			if err := os.Chmod(state, 0700); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(filepath.Join(state, ".wgoctopus-agent.update.lock")); !os.IsNotExist(err) {
				t.Fatalf("unexpected lock: %v", err)
			}
			fd, err = acquireRuntimeLockWithChmod(state, chmod)
			if err != nil {
				t.Fatalf("restart after manual recovery: %v", err)
			}
			unix.Close(fd)
			if calls != 1 {
				t.Fatalf("unexpected recovery chmod calls: %d", calls)
			}
		}
		return
	}
	for _, tc := range []struct{ name, mask, restricted string }{{"normal", "0022", "0"}, {"restricted", "0777", "1"}} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("sh", "-c", "umask "+tc.mask+"; exec \"$1\" -test.run=^TestChmodCompatibilityIssue39$", "sh", os.Args[0])
			cmd.Env = append(os.Environ(), "WGOCTOPUS_CHMOD_CHILD=1", "WGOCTOPUS_CHMOD_RESTRICTED="+tc.restricted, "WGOCTOPUS_CHMOD_PARENT="+t.TempDir())
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("child: %v %s", err, out)
			}
		})
	}
}

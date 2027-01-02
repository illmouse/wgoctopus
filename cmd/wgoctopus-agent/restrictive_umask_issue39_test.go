package main

import (
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRestrictiveUmaskFirstRunIssue39(t *testing.T) {
	if os.Getenv("WGOCTOPUS_TEST_UMASK_CHILD") == "1" {
		state := filepath.Join(os.Getenv("WGOCTOPUS_TEST_PARENT"), "state")
		for i := 0; i < 2; i++ {
			fd, err := acquireRuntimeLock(state)
			if err != nil {
				t.Fatal(err)
			}
			if err = unix.Close(fd); err != nil {
				t.Fatal(err)
			}
		}
		for name, mode := range map[string]os.FileMode{state: 0700, filepath.Join(state, ".wgoctopus-agent.update.lock"): 0600} {
			info, err := os.Stat(name)
			if err != nil || info.Mode().Perm() != mode {
				t.Fatalf("%s: %v %v", name, info, err)
			}
		}
		unsafe := filepath.Join(os.Getenv("WGOCTOPUS_TEST_PARENT"), "unsafe")
		if err := os.Mkdir(unsafe, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unsafe, 0755); err != nil {
			t.Fatal(err)
		}
		if fd, err := acquireRuntimeLock(unsafe); err == nil {
			unix.Close(fd)
			t.Fatal("unsafe directory accepted")
		}
		info, err := os.Stat(unsafe)
		if err != nil || info.Mode().Perm() != 0755 {
			t.Fatalf("unsafe directory modified: %v %v", info, err)
		}
		return
	}
	parent := t.TempDir()
	cmd := exec.Command("sh", "-c", "umask 0777; exec \"$1\" -test.run ^TestRestrictiveUmaskFirstRunIssue39$", "sh", os.Args[0])
	cmd.Env = append(os.Environ(), "WGOCTOPUS_TEST_UMASK_CHILD=1", "WGOCTOPUS_TEST_PARENT="+parent)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v %s", err, out)
	}
}

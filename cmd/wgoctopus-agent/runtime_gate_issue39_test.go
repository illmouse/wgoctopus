package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestGateIssue39(t *testing.T) {
	root := filepath.Join(t.TempDir(), "absent")
	state := t.TempDir()
	managed, err := validateManagedLayoutAt(root, state, "", false, false, -1)
	if err != nil || managed {
		t.Fatalf("managed=%v err=%v", managed, err)
	}
	if err := requireNoPendingMarker(state); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(state, ".wgoctopus-agent.pending")
	if err := os.Symlink("missing", marker); err != nil {
		t.Fatal(err)
	}
	if err := requireNoPendingMarker(state); err == nil {
		t.Fatal("dangling marker accepted")
	}
	if err := requireNoPendingMarker(filepath.Join(state, "missing")); err == nil {
		t.Fatal("missing directory accepted")
	}
}

func TestUmaskIssue39(t *testing.T) {
	if os.Getenv("UMASK_TEST_CHILD") == "1" {
		_, err := acquireRuntimeLock(os.Getenv("UMASK_TEST_DIR"))
		if err != nil {
			t.Fatalf("error: %v", err)
		}
		return
	}
	dir := t.TempDir()
	cmd := exec.Command("sh", "-c", "umask 777; exec \"$1\" -test.run=^TestUmaskIssue39$", "sh", os.Args[0])
	cmd.Env = append(os.Environ(), "UMASK_TEST_CHILD=1", "UMASK_TEST_DIR="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v %s", err, out)
	}
	if st, err := os.Lstat(filepath.Join(dir, ".wgoctopus-agent.update.lock")); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("lock permissions: %v %v", st, err)
	}
	fd, err := acquireRuntimeLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)
}

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestManagedLockSubprocess(t *testing.T) {
	if os.Getenv("LOCK_TEST_CHILD") == "1" {
		fd, err := inheritedLock()
		if err != nil {
			t.Fatal(err)
		}
		dir, err := inheritedLockDir(fd, os.Getenv("LOCK_TEST_STATE"))
		if err != nil {
			t.Fatal(err)
		}
		if err := validateInheritedLock(fd, dir); err != nil {
			t.Fatal(err)
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("missing CLOEXEC")
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned lock directory")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ".wgoctopus-agent.update.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	run := func(state, lockDir string, want bool) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestManagedLockSubprocess$")
		cmd.ExtraFiles = []*os.File{f}
		cmd.Env = append(os.Environ(), "LOCK_TEST_CHILD=1", "LOCK_TEST_STATE="+state, lockFDEnv+"=3")
		if lockDir != "" {
			cmd.Env = append(cmd.Env, lockDirEnv+"="+lockDir)
		}
		out, err := cmd.CombinedOutput()
		if (err == nil) != want {
			t.Fatalf("child: %v: %s", err, out)
		}
	}
	run(filepath.Join(dir, "generation-a"), dir, true)
	run(filepath.Join(dir, "generation-b"), dir, true)
	run(dir, "", true)
	run(filepath.Join(dir, "generation-a"), "", false)
	other, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
		t.Fatal("second generation acquired lock")
	}
	if err := os.Link(path, filepath.Join(dir, "hardlink")); err != nil {
		t.Fatal(err)
	}
	run(dir, dir, false)
}

func TestIncompleteManagedLock(t *testing.T) {
	t.Setenv(lockDirEnv, "/somewhere")
	if _, err := inheritedLockDir(-1, "state"); err == nil {
		t.Fatal("missing fd accepted")
	}
	t.Setenv(lockDirEnv, "")
	if _, err := inheritedLockDir(3, "state"); err == nil {
		t.Fatal("empty lock dir accepted")
	}
}

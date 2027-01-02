package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestInheritedLockValidation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned test directory")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ".wgoctopus-agent.update.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd := int(f.Fd())
	if err := validateInheritedLock(fd, dir); err == nil {
		t.Fatal("unlocked fd accepted")
	}
	if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := validateInheritedLock(fd, dir); err == nil {
		t.Fatal("shared lock accepted")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := validateInheritedLock(fd, dir); err != nil {
		t.Fatal(err)
	}
	other, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := validateInheritedLock(int(other.Fd()), dir); err == nil {
		t.Fatal("different unlocked open description accepted")
	}
	t.Setenv(lockFDEnv, strconv.Itoa(fd))
	got, err := inheritedLock()
	if err != nil || got != fd {
		t.Fatalf("inheritedLock: %d %v", got, err)
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("missing CLOEXEC: %d %v", flags, err)
	}
	if _, ok := os.LookupEnv(lockFDEnv); ok {
		t.Fatal("lock fd leaked through environment")
	}
	child := exec.Command("/bin/sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		err = unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("child retained lock: %v", err)
		}
		time.Sleep(time.Millisecond * 10)
	}
}

func TestInvalidInheritedLockValues(t *testing.T) {
	for _, value := range []string{"", "0", "-1", "03", "999999", "x"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv(lockFDEnv, value)
			if _, err := inheritedLock(); err == nil {
				t.Fatal("invalid fd accepted")
			}
		})
	}
}

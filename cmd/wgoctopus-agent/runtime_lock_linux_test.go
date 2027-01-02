package main

import (
	"bufio"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRuntimeLockProcess(t *testing.T) {
	if os.Getenv("RUNTIME_LOCK_CHILD") == "1" {
		_, err := acquireRuntimeLock(os.Getenv("RUNTIME_LOCK_DIR"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("ready")
		_, _ = bufio.NewReader(os.Stdin).ReadString(10)
		return
	}
	dir := filepath.Join(t.TempDir(), "state")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRuntimeLockProcess$")
	cmd.Env = append(os.Environ(), "RUNTIME_LOCK_CHILD=1", "RUNTIME_LOCK_DIR="+dir)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := false
	defer func() {
		if !done {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString(10)
	if err != nil || line != "ready\n" {
		t.Fatalf("child: %q %v", line, err)
	}
	if fd, err := acquireRuntimeLock(dir); err == nil {
		unix.Close(fd)
		t.Fatal("competing lock acquired")
	}
	if _, err := stdin.Write([]byte("exit\n")); err != nil {
		t.Fatal(err)
	}
	_ = stdin.Close()
	err = cmd.Wait()
	done = true
	if err != nil {
		t.Fatal(err)
	}
	fd, err := acquireRuntimeLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("CLOEXEC: %d %v", flags, err)
	}
}

func TestRuntimeLockUnsafe(t *testing.T) {
	for _, kind := range []string{"directory mode", "file mode", "symlink", "hardlink", "directory symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, ".wgoctopus-agent.update.lock")
			switch kind {
			case "directory mode":
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			case "file mode":
				if err := os.WriteFile(path, nil, 0644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("target", path); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(path, filepath.Join(dir, "other")); err != nil {
					t.Fatal(err)
				}
			case "directory symlink":
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(dir, link); err != nil {
					t.Fatal(err)
				}
				dir = link + "/"
			}
			fd, err := acquireRuntimeLock(dir)
			if err == nil {
				unix.Close(fd)
				t.Fatal("unsafe lock accepted")
			}
		})
	}
}

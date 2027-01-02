package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestStandaloneFirstRunIssue39(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "managed")
	state := filepath.Join(parent, "state")
	managed, err := validateManagedLayoutAt(root, state, "", false, false, -1)
	if err != nil || managed {
		t.Fatalf("layout: managed=%v err=%v", managed, err)
	}
	if _, err := os.Lstat(state); !os.IsNotExist(err) {
		t.Fatalf("validation created state: %v", err)
	}
	fd, err := acquireRuntimeLock(state)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := requireNoPendingMarker(state); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(state)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("state: %v %v", info, err)
	}
}

func TestStandaloneFirstRunRejectsUnsafeIssue39(t *testing.T) {
	for _, kind := range []string{"unsafe parent", "parent symlink", "state symlink", "missing parent", "unclean"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			parent := filepath.Join(base, "parent")
			if err := os.Mkdir(parent, 0700); err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(parent, "state")
			switch kind {
			case "unsafe parent":
				if err := os.Chmod(parent, 0777); err != nil {
					t.Fatal(err)
				}
			case "parent symlink":
				link := filepath.Join(base, "link")
				if err := os.Symlink(parent, link); err != nil {
					t.Fatal(err)
				}
				state = filepath.Join(link, "state")
			case "state symlink":
				if err := os.Symlink(filepath.Join(base, "missing"), state); err != nil {
					t.Fatal(err)
				}
			case "missing parent":
				state = filepath.Join(parent, "missing", "state")
			case "unclean":
				state += "/../state"
			}
			fd, err := acquireRuntimeLock(state)
			if err == nil {
				unix.Close(fd)
				t.Fatal("unsafe state accepted")
			}
			if kind != "unsafe parent" {
				if _, err := validateManagedLayoutAt(filepath.Join(base, "managed"), state, "", false, false, -1); err == nil {
					t.Fatal("unsafe layout accepted")
				}
			}
			if _, err := os.Lstat(filepath.Join(parent, "state", ".wgoctopus-agent.update.lock")); !os.IsNotExist(err) {
				t.Fatalf("unexpected lock: %v", err)
			}
		})
	}
}

func TestMissingManagedGenerationFailsClosedIssue39(t *testing.T) {
	root := filepath.Join(t.TempDir(), "managed")
	if err := os.MkdirAll(filepath.Join(root, "generations"), 0700); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(root, "generations", "missing")
	for _, options := range []bool{false, true} {
		managed, err := validateManagedLayoutAt(root, state, root, options, options, 3)
		if err == nil || managed {
			t.Fatalf("options=%v managed=%v err=%v", options, managed, err)
		}
	}
	if _, err := os.Lstat(state); !os.IsNotExist(err) {
		t.Fatalf("generation created: %v", err)
	}
}

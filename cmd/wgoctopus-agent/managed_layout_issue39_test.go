package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestManagedLayoutIssue39(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	gen := filepath.Join(root, "generations", "a")
	if err := os.MkdirAll(filepath.Join(gen, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	link := filepath.Join(root, "link")
	if err := os.Symlink(gen, link); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, state, lock string
		lp, fp            bool
		fd                int
		managed, ok       bool
	}{
		{"managed", gen, root, true, true, 3, true, os.Geteuid() == 0},
		{"legacy root", root, "", false, false, -1, false, true},
		{"legacy outside", outside, "", false, false, -1, false, true},
		{"missing fd", gen, root, true, false, -1, false, false},
		{"missing both", gen, "", false, false, -1, false, false},
		{"missing dir", gen, "", false, true, 3, false, false},
		{"empty dir", gen, "", true, true, 3, false, false},
		{"invalid fd", gen, root, true, true, -1, false, false},
		{"wrong root", gen, outside, true, true, 3, false, false},
		{"wrong state", outside, root, true, true, 3, false, false},
		{"nested", filepath.Join(gen, "nested"), root, true, true, 3, false, false},
		{"namespace", filepath.Dir(gen), "", false, false, -1, false, false},
		{"symlink", link, root, true, true, 3, false, false},
		{"symlink legacy", link, "", false, false, -1, false, false},
		{"unclean", gen + "/../a", root, true, true, 3, false, false},
		{"relative", "relative", root, true, true, 3, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			managed, err := validateManagedLayoutAt(root, tc.state, tc.lock, tc.lp, tc.fp, tc.fd)
			if (err == nil) != tc.ok || (err == nil && managed != tc.managed) {
				t.Fatalf("managed=%v err=%v", managed, err)
			}
		})
	}
}

func TestManagedLayoutSubprocessIssue39(t *testing.T) {
	if os.Getenv("LAYOUT_CHILD") == "1" {
		root := os.Getenv("LAYOUT_ROOT")
		state := filepath.Join(root, "generations", "a")
		if _, err := validateManagedLayoutAt(root, state, "", false, false, -1); err == nil {
			t.Fatal("missing inherited FD accepted")
		}
		return
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "generations", "a"), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestManagedLayoutSubprocessIssue39$")
	cmd.Env = append(os.Environ(), "LAYOUT_CHILD=1", "LAYOUT_ROOT="+root)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v: %s", err, out)
	}
}

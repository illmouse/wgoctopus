package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManagedLayoutDirectorySecurityIssue39(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to test directory ownership")
	}
	for _, component := range []string{"root", "generations", "generation"} {
		for _, defect := range []string{"mode", "special mode", "owner", "group"} {
			t.Run(component+"/"+defect, func(t *testing.T) {
				root := filepath.Join(t.TempDir(), "root")
				gens := filepath.Join(root, "generations")
				gen := filepath.Join(gens, "a")
				if err := os.MkdirAll(gen, 0700); err != nil {
					t.Fatal(err)
				}
				if managed, err := validateManagedLayoutAt(root, gen, root, true, true, 3); err != nil || !managed {
					t.Fatalf("secure layout: managed=%v err=%v", managed, err)
				}
				target := map[string]string{"root": root, "generations": gens, "generation": gen}[component]
				var err error
				switch defect {
				case "mode":
					err = os.Chmod(target, 0755)
				case "special mode":
					err = os.Chmod(target, os.ModeSetgid|0700)
				case "owner":
					err = os.Chown(target, 1, 0)
				case "group":
					err = os.Chown(target, 0, 1)
				}
				if err != nil {
					t.Fatal(err)
				}
				if managed, err := validateManagedLayoutAt(root, gen, root, true, true, 3); err == nil || managed {
					t.Fatalf("insecure layout accepted: managed=%v err=%v", managed, err)
				}
			})
		}
	}
}

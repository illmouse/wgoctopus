package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestManagedTrialRefusesBeforeStartup(t *testing.T) {
	if os.Getenv("WGOCTOPUS_TEST_TRIAL_CHILD") == "1" {
		os.Args = []string{"wgoctopus-agent", "--managed-trial", "--check-state", "--state-dir", os.Getenv("WGOCTOPUS_TEST_TRIAL_STATE")}
		main()
		os.Exit(0)
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestManagedTrialRefusesBeforeStartup$")
	cmd.Env = append(os.Environ(), "WGOCTOPUS_TEST_TRIAL_CHILD=1", "WGOCTOPUS_TEST_TRIAL_STATE="+dir)
	out, err := cmd.CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 2 || !strings.Contains(string(out), "managed trial is unavailable") {
		t.Fatalf("unexpected result: %v, %s", err, out)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("trial touched state directory: %v, %v", entries, err)
	}
}

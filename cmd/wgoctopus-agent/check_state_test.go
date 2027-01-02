package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/illmouse/wgoctopus/internal/state"
	"github.com/illmouse/wgoctopus/internal/store"
	"golang.org/x/sys/unix"
)

func TestValidStoredState(t *testing.T) {
	tests := []struct {
		name, input string
		valid       bool
	}{
		{"valid", `{"revision":1,"interfaces":[]}`, true},
		{"null interfaces", `{"revision":1,"interfaces":null}`, true},
		{"malformed", `{"revision":`, false},
		{"unknown", `{"revision":1,"interfaces":[],"password":"secret"}`, false},
		{"duplicate", `{"revision":1,"revision":2,"interfaces":[]}`, false},
		{"escaped duplicate", `{"revision":1,"revisi\u006fn":1,"interfaces":[]}`, false},
		{"invalid UTF8", string([]byte{0xff}), false},
		{"nested duplicate", `{"revision":1,"interfaces":[{"name":"x","name":"y"}]}`, false},
		{"trailing", `{"revision":1,"interfaces":[]} {}`, false},
		{"invalid state", `{"revision":1,"interfaces":[{"name":"secret"}]}`, false},
		{"missing", `{"revision":1}`, false},
		{"loss", `{"revision":1,"interfaces":[],"hop":null}`, false},
		{"case", `{"Revision":1,"interfaces":[]}`, false},
		{"root", `null`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validStoredState([]byte(tt.input)); got != tt.valid {
				t.Fatalf("valid=%v, want %v", got, tt.valid)
			}
		})
	}
}

func TestStoreFixtures(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	s := state.State{Revision: 42, Interfaces: []state.Interface{{Name: "wg0", ListenPort: 51820, PrivateKey: key, Address: "10.0.0.1/24", Obfuscation: state.Obfuscation{H1: "1", H2: "2", H3: "3", H4: "4"}, Peers: []state.Peer{{PublicKey: key, PresharedKey: key, AllowedIPs: []string{"10.0.0.2/32"}}}}}, Hop: &state.Hop{WANInterface: "eth0", HopIP: "192.0.2.1", Routes: []state.HopRoute{{ListenPort: 51821, BackendIP: "192.0.2.2", BackendPort: 51820}}}}
	for _, serialized := range []bool{false, true} {
		dir := t.TempDir()
		st := store.Store{Dir: dir}
		var err error
		if serialized {
			var b []byte
			b, err = json.Marshal(s)
			if err == nil {
				err = st.SaveSerialized(b)
			}
		} else {
			err = st.Save(s)
		}
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if !checkState(dir, &out) || !strings.HasPrefix(out.String(), "state: valid sha256:") {
			t.Fatalf("fixture: %q", out.String())
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestCheckStateSafety(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if checkState(dir, failingWriter{}) {
		t.Fatal("absent output error ignored")
	}
	if checkState(filepath.Join(dir, "missing"), &bytes.Buffer{}) {
		t.Fatal("missing directory accepted")
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if checkState(dir, &out) || out.String() != "state: unreadable\n" {
		t.Fatalf("symlink: %q", out.String())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if checkState(dir, &out) || out.String() != "state: unreadable\n" {
		t.Fatalf("fifo: %q", out.String())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"revision":1,"interfaces":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if checkState(dir, failingWriter{}) {
		t.Fatal("valid output error ignored")
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxStateBytes + 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if checkState(dir, &out) || out.String() != "state: unreadable\n" {
		t.Fatalf("large file: %q", out.String())
	}
}

func TestCheckState(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if !checkState(dir, &out) || out.String() != "state: absent\n" {
		t.Fatalf("absent: %q", out.String())
	}
	input := []byte(`{"revision":1,"interfaces":[],"password":"secret"}`)
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, input, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if checkState(dir, &out) || !strings.HasPrefix(out.String(), "state: invalid sha256:") || strings.Contains(out.String(), "secret") {
		t.Fatalf("output %q", out.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(input, after) {
		t.Fatal("state changed", err)
	}
}

func TestCheckStateProcess(t *testing.T) {
	if os.Getenv("CHECK_STATE_CHILD") == "1" {
		os.Args = []string{"agent", "--check-state", "--state-dir", os.Getenv("CHECK_STATE_DIR"), "--listen", "invalid", "--pull-server", "invalid", "--token-file", "/nonexistent"}
		main()
		return
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCheckStateProcess$")
	cmd.Env = append(os.Environ(), "CHECK_STATE_CHILD=1", "CHECK_STATE_DIR="+dir)
	output, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "state: absent") {
		t.Fatalf("process: %v %q", err, output)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("directory changed: %v %v", entries, err)
	}
}

func TestCheckStateSymlinks(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "real")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	valid := []byte(`{"revision":1,"interfaces":[]}`)
	target := filepath.Join(parent, "target.json")
	if err := os.WriteFile(target, valid, 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if checkState(dir, &out) || out.String() != "state: unreadable\n" {
		t.Fatalf("symlink to existing state: %q", out.String())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, valid, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "/", "///"} {
		out.Reset()
		if checkState(link+suffix, &out) || out.String() != "state: unreadable\n" {
			t.Errorf("directory symlink suffix %q: %q", suffix, out.String())
		}
	}
	out.Reset()
	if !checkState(dir+"/", &out) {
		t.Fatalf("real directory with trailing slash: %q", out.String())
	}
}

func TestCheckStateReadOnlyProcess(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"revision":1,"interfaces":[]}`), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCheckStateProcess$")
	cmd.Env = append(os.Environ(), "CHECK_STATE_CHILD=1", "CHECK_STATE_DIR="+dir, lockFDEnv+"=invalid")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "state: valid") {
		t.Fatalf("check state: %v %s", err, out)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Fatalf("directory changed: %v %v", entries, err)
	}
}

func TestCheckStateProcessStdoutFailure(t *testing.T) {
	dir := t.TempDir()
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("/dev/full unavailable: %v", err)
	}
	defer full.Close()
	for _, valid := range []bool{false, true} {
		if valid {
			if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"revision":1,"interfaces":[]}`), 0600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestCheckStateProcess$")
		cmd.Env = append(os.Environ(), "CHECK_STATE_CHILD=1", "CHECK_STATE_DIR="+dir)
		cmd.Stdout = full
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
			t.Fatalf("valid=%v: expected exit 1, got %v; stderr=%q", valid, err, stderr.String())
		}
	}
}

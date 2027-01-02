//go:build linux

package trialipc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeCgroupOps struct {
	events            []string
	writeErr, readErr error
	writes            int
}

func (o *fakeCgroupOps) write(_ *os.File, name, value string) error {
	o.writes++
	if name != "cgroup.kill" || value != "1" {
		panic("unexpected write")
	}
	return o.writeErr
}
func (o *fakeCgroupOps) read(_ *os.File, name string) (string, error) {
	if name != "cgroup.events" {
		panic("unexpected read")
	}
	if o.readErr != nil {
		return "", o.readErr
	}
	s := o.events[0]
	if len(o.events) > 1 {
		o.events = o.events[1:]
	}
	return s, nil
}
func TestCgroupFence(t *testing.T) {
	sentinel := errors.New("injected")
	for _, tc := range []struct {
		name    string
		ops     fakeCgroupOps
		wantErr bool
	}{
		{"drain", fakeCgroupOps{events: []string{"populated 1\n", "populated 0\n"}}, false},
		{"timeout", fakeCgroupOps{events: []string{"populated 1\n"}}, true},
		{"kill error", fakeCgroupOps{writeErr: sentinel}, true},
		{"read error", fakeCgroupOps{readErr: sentinel}, true},
		{"missing", fakeCgroupOps{events: []string{"frozen 0\n"}}, true},
		{"duplicate", fakeCgroupOps{events: []string{"populated 0\npopulated 0\n"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			f := CgroupFence{ops: &tc.ops}
			err := f.Fence(ctx)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Fence: %v", err)
			}
			if tc.ops.writes != 1 {
				t.Fatalf("writes=%d", tc.ops.writes)
			}
		})
	}
	f := CgroupFence{}
	if f.Fence(context.Background()) == nil || f.Launch() == nil {
		t.Fatal("must fail closed")
	}
}
func TestCgroupControlFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cgroup.kill"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f := CgroupFence{dir: d, ops: linuxCgroupOps{}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := f.Fence(ctx); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "cgroup.kill"))
	if err != nil || string(b) != "1" {
		t.Fatalf("kill = %q, %v", b, err)
	}
	if _, err := OpenCgroupFence(dir, "writer"); err == nil {
		t.Fatal("ordinary filesystem accepted")
	}
}

//go:build linux

package trialipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// CgroupFence is an isolated fencing primitive, not a supervisor. The caller
// must exclusively control the delegated subtree and prevent migration into or
// out of it throughout fencing and subsequent recovery. Privileged processes
// outside that trust boundary can defeat this guarantee. It is not connected
// to the production launch path.
type CgroupFence struct {
	dir *os.File
	ops cgroupOps
}

type cgroupOps interface {
	write(dir *os.File, name, value string) error
	read(dir *os.File, name string) (string, error)
}
type linuxCgroupOps struct{}

func controlFile(dir *os.File, name string, flags int) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}
func (linuxCgroupOps) write(dir *os.File, name, value string) error {
	f, err := controlFile(dir, name, unix.O_WRONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := io.WriteString(f, value)
	if err == nil && n != len(value) {
		return io.ErrShortWrite
	}
	return err
}
func (linuxCgroupOps) read(dir *os.File, name string) (string, error) {
	f, err := controlFile(dir, name, unix.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return "", err
	}
	if len(b) > 4096 {
		return "", errors.New("cgroup.events too large")
	}
	return string(b), nil
}

// OpenCgroupFence opens an existing cgroup v2 writer subtree. root must be a
// trusted delegated directory; child must be its single direct child. Neither
// is created here. No symlink traversal is allowed. The caller owns Close.
func OpenCgroupFence(root, child string) (*CgroupFence, error) {
	if !strings.HasPrefix(root, "/") || child == "" || child == "." || child == ".." || strings.ContainsAny(child, "/\x00") {
		return nil, errors.New("invalid cgroup path")
	}
	how := &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS}
	r, err := unix.Openat2(unix.AT_FDCWD, root, how)
	if err != nil {
		return nil, fmt.Errorf("open delegated root: %w", err)
	}
	defer unix.Close(r)
	var st unix.Statfs_t
	if err = unix.Fstatfs(r, &st); err != nil {
		return nil, err
	}
	if uint64(st.Type) != uint64(unix.CGROUP2_SUPER_MAGIC) {
		return nil, errors.New("not cgroup v2")
	}
	how.Resolve |= unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV
	fd, err := unix.Openat2(r, child, how)
	if err != nil {
		return nil, fmt.Errorf("open writer subtree: %w", err)
	}
	return &CgroupFence{dir: os.NewFile(uintptr(fd), child), ops: linuxCgroupOps{}}, nil
}

func (f *CgroupFence) Close() error { return f.dir.Close() }

// Fence sends cgroup.kill and waits until cgroup.events reports populated 0.
// A deadline is mandatory. Success is only a point-in-time observation; callers
// must maintain exclusive control and serialize Fence with all lifecycle work.
func (f *CgroupFence) Fence(ctx context.Context) error {
	if ctx == nil {
		return errors.New("missing context")
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("fencing requires deadline")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.ops.write(f.dir, "cgroup.kill", "1"); err != nil {
		return fmt.Errorf("cgroup.kill: %w", err)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		events, err := f.ops.read(f.dir, "cgroup.events")
		if err != nil {
			return fmt.Errorf("cgroup.events: %w", err)
		}
		populated, err := parsePopulated(events)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !populated {
			return nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}
func parsePopulated(s string) (bool, error) {
	found := false
	populated := false
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] != "populated" {
			continue
		}
		if found || len(fields) != 2 || (fields[1] != "0" && fields[1] != "1") {
			return false, errors.New("invalid populated event")
		}
		found = true
		populated = fields[1] == "1"
	}
	if !found {
		return false, errors.New("missing populated event")
	}
	return populated, nil
}

// Launch is deliberately unavailable: no pre-exec placement barrier is
// implemented. Starting first and moving a PID afterwards is unsafe.
func (f *CgroupFence) Launch() error { return errors.New("cgroup pre-exec launch barrier unavailable") }

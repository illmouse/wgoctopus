package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const lockFDEnv = "WGOCTOPUS_UPDATE_LOCK_FD"
const lockDirEnv = "WGOCTOPUS_UPDATE_LOCK_DIR"

func inheritedLockDir(fd int, stateDir string) (string, error) {
	dir, present := os.LookupEnv(lockDirEnv)
	if !present {
		return stateDir, nil
	}
	os.Unsetenv(lockDirEnv)
	if dir == "" || fd < 0 {
		return "", fmt.Errorf("managed update lock requires lock directory and inherited descriptor")
	}
	return dir, nil
}

// The raw descriptor remains owned by the process until exit; no os.File finalizer.
func inheritedLock() (int, error) {
	value, present := os.LookupEnv(lockFDEnv)
	if !present {
		return -1, nil
	}
	os.Unsetenv(lockFDEnv)
	fd, err := strconv.Atoi(value)
	if err != nil || fd < 3 || strconv.Itoa(fd) != value {
		return -1, fmt.Errorf("invalid inherited update lock descriptor")
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		return -1, fmt.Errorf("inherited update lock descriptor: %w", err)
	}
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_SETFD, flags|unix.FD_CLOEXEC); err != nil {
		return -1, fmt.Errorf("protect update lock descriptor: %w", err)
	}
	return fd, nil
}

func validateInheritedLock(fd int, state string) error {
	if fd < 0 {
		return nil
	}
	var dir, lock, named unix.Stat_t
	dfd, err := unix.Open(state, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open lock directory: %w", err)
	}
	defer unix.Close(dfd)
	if err = unix.Fstat(dfd, &dir); err != nil {
		return err
	}
	if dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Mode&07777 != 0700 || dir.Uid != 0 || dir.Gid != 0 {
		return fmt.Errorf("unsafe lock directory")
	}
	if err = unix.Fstat(fd, &lock); err != nil {
		return err
	}
	if err = unix.Fstatat(dfd, ".wgoctopus-agent.update.lock", &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if lock.Mode&unix.S_IFMT != unix.S_IFREG || lock.Mode&07777 != 0600 || lock.Uid != 0 || lock.Gid != 0 || lock.Nlink != 1 || named.Nlink != 1 || lock.Dev != named.Dev || lock.Ino != named.Ino {
		return fmt.Errorf("invalid update lock file")
	}
	info, err := os.ReadFile(filepath.Join("/proc/self/fdinfo", strconv.Itoa(fd)))
	if err != nil {
		return fmt.Errorf("read update lock evidence: %w", err)
	}
	for _, line := range strings.Split(string(info), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 9 && fields[0] == "lock:" && fields[2] == "FLOCK" && fields[3] == "ADVISORY" && fields[4] == "WRITE" && fields[7] == "0" && fields[8] == "EOF" {
			return nil
		}
	}
	return fmt.Errorf("inherited descriptor does not hold exclusive update lock")
}

// The descriptor is deliberately retained until process exit. Never unlink the
// lock file: another process may already have opened the same inode.
func acquireRuntimeLock(state string) (int, error) {
	return acquireRuntimeLockWithChmod(state, unix.Fchmodat)
}

func acquireRuntimeLockWithChmod(state string, chmod func(int, string, uint32, int) error) (int, error) {
	if !filepath.IsAbs(state) || filepath.Clean(state) != state || state == "/" {
		return -1, fmt.Errorf("noncanonical directory %q", state)
	}
	parent, err := openLayoutDirectory(filepath.Dir(state))
	if err != nil {
		return -1, err
	}
	defer unix.Close(parent)
	var parentStat unix.Stat_t
	if err := unix.Fstat(parent, &parentStat); err != nil {
		return -1, err
	}
	if (parentStat.Uid != 0 && parentStat.Uid != uint32(os.Geteuid())) || parentStat.Mode&0022 != 0 {
		return -1, fmt.Errorf("unsafe state parent directory")
	}
	name := filepath.Base(state)
	dfd, err := unix.Openat(parent, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	createdDir := false
	if err == unix.ENOENT {
		err = unix.Mkdirat(parent, name, 0700)
		createdDir = err == nil
		if err != nil && err != unix.EEXIST {
			return -1, fmt.Errorf("create state directory: %w", err)
		}
		dfd, err = unix.Openat(parent, name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return -1, fmt.Errorf("open state directory: %w", err)
	}
	defer unix.Close(dfd)
	var dir, namedDir unix.Stat_t
	if err := unix.Fstat(dfd, &dir); err != nil {
		return -1, err
	}
	if err := unix.Fstatat(parent, name, &namedDir, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return -1, err
	}
	if dir.Mode&unix.S_IFMT != unix.S_IFDIR || (!createdDir && dir.Mode&07777 != 0700) || dir.Uid != uint32(os.Geteuid()) || dir.Gid != uint32(os.Getegid()) || dir.Dev != namedDir.Dev || dir.Ino != namedDir.Ino {
		return -1, fmt.Errorf("unsafe state directory ownership or mode")
	}
	if createdDir && dir.Mode&07777 != 0700 {
		if err := chmod(dfd, "", 0700, unix.AT_EMPTY_PATH); err != nil {
			return -1, fmt.Errorf("set new state directory permissions (manual recovery may be required): %w", err)
		}
		if err := unix.Fstat(dfd, &dir); err != nil {
			return -1, err
		}
		if dir.Mode&07777 != 0700 {
			return -1, fmt.Errorf("unsafe state directory mode after chmod")
		}
	}
	flags := unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Openat(dfd, ".wgoctopus-agent.update.lock", flags|unix.O_CREAT|unix.O_EXCL, 0600)
	created := err == nil
	if err == unix.EEXIST {
		fd, err = unix.Openat(dfd, ".wgoctopus-agent.update.lock", flags, 0)
	}
	if err != nil {
		return -1, fmt.Errorf("open runtime lock: %w", err)
	}
	valid := false
	defer func() {
		if !valid {
			unix.Close(fd)
		}
	}()
	var lock, named unix.Stat_t
	if err := unix.Fstat(fd, &lock); err != nil {
		return -1, err
	}
	if err := unix.Fstatat(dfd, ".wgoctopus-agent.update.lock", &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return -1, err
	}
	if lock.Mode&unix.S_IFMT != unix.S_IFREG || (!created && lock.Mode&07777 != 0600) || lock.Uid != uint32(os.Geteuid()) || lock.Gid != uint32(os.Getegid()) || lock.Nlink != 1 || named.Nlink != 1 || lock.Dev != named.Dev || lock.Ino != named.Ino {
		return -1, fmt.Errorf("unsafe runtime lock file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return -1, fmt.Errorf("acquire runtime lock: %w", err)
	}
	if created {
		if err := unix.Fchmod(fd, 0600); err != nil {
			return -1, fmt.Errorf("set runtime lock permissions: %w", err)
		}
	}
	if err := unix.Fstat(fd, &lock); err != nil {
		return -1, err
	}
	if err := unix.Fstatat(dfd, ".wgoctopus-agent.update.lock", &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return -1, err
	}
	if lock.Mode&unix.S_IFMT != unix.S_IFREG || lock.Mode&07777 != 0600 || lock.Uid != uint32(os.Geteuid()) || lock.Gid != uint32(os.Getegid()) || lock.Nlink != 1 || named.Nlink != 1 || lock.Dev != named.Dev || lock.Ino != named.Ino {
		return -1, fmt.Errorf("unsafe runtime lock file")
	}
	valid = true
	return fd, nil
}

// The caller holds the update lock while checking, as does the launcher.
func requireNoPendingMarker(dir string) error {
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open marker directory: %w", err)
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	err = unix.Fstatat(dfd, ".wgoctopus-agent.pending", &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check pending marker: %w", err)
	}
	return fmt.Errorf("unfinished update exists")
}

// Trial inherits the held update lock and the exact pending marker.
func requireNoPendingMarkerOrTrial(dir string, inherited bool) error {
	value := os.Getenv("WGOCTOPUS_TRIAL_MARKER_FD")
	if value == "" {
		return requireNoPendingMarker(dir)
	}
	os.Unsetenv("WGOCTOPUS_TRIAL_MARKER_FD")
	if !inherited {
		return fmt.Errorf("trial requires inherited update lock")
	}
	fd, err := strconv.Atoi(value)
	if err != nil || fd < 3 || strconv.Itoa(fd) != value {
		return fmt.Errorf("invalid trial marker descriptor")
	}
	var opened, named unix.Stat_t
	if err := unix.Fstat(fd, &opened); err != nil {
		return err
	}
	if err := unix.Lstat(filepath.Join(dir, ".wgoctopus-agent.pending"), &named); err != nil {
		return err
	}
	if opened.Mode&unix.S_IFMT != unix.S_IFREG || opened.Nlink != 1 || opened.Dev != named.Dev || opened.Ino != named.Ino {
		return fmt.Errorf("trial marker identity mismatch")
	}
	unix.CloseOnExec(fd)
	return nil
}

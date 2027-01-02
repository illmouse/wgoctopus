package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const managedLayoutRoot = "/var/lib/wgoctopus"

// validateManagedLayout classifies a canonical state directory. Presence
// must come from LookupEnv, not Getenv: an empty option is still an option.
// Lock descriptor authenticity is checked separately by validateInheritedLock.
func validateManagedLayout(state, lockDir string, lockDirPresent, fdPresent bool, fd int) (bool, error) {
	return validateManagedLayoutAt(managedLayoutRoot, state, lockDir, lockDirPresent, fdPresent, fd)
}

// root is injectable only for tests; production callers use validateManagedLayout.
func validateManagedLayoutAt(root, state, lockDir string, lockDirPresent, fdPresent bool, fd int) (bool, error) {
	if err := layoutDirectory(state); err != nil {
		if !errors.Is(err, unix.ENOENT) || lockDirPresent || fdPresent {
			return false, err
		}
		parent, err := openLayoutDirectory(filepath.Dir(state))
		if err != nil {
			return false, err
		}
		unix.Close(parent)
	}
	if (lockDirPresent && !fdPresent) || (fdPresent && fd < 3) || (lockDirPresent && lockDir == "") {
		return false, fmt.Errorf("incomplete managed lock options")
	}
	if lockDirPresent {
		if err := layoutDirectory(lockDir); err != nil {
			return false, err
		}
		if lockDir != root {
			return false, fmt.Errorf("managed lock directory must be the fixed root")
		}
	}
	rel, err := filepath.Rel(root, state)
	if err != nil {
		return false, err
	}
	within := rel == "." || (rel != ".." && !strings.HasPrefix(rel, "../"))
	if !lockDirPresent {
		// Only the root itself is legacy inside the managed namespace.
		if within && rel != "." {
			return false, fmt.Errorf("state inside managed root requires managed options")
		}
		return false, nil
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) != 2 || parts[0] != "generations" || parts[1] == "" || parts[1] == "." || parts[1] == ".." {
		return false, fmt.Errorf("state must be a direct generation directory")
	}
	if err := secureManagedDirectories(root, parts[1]); err != nil {
		return false, err
	}
	return true, nil
}

// Open each component relative to its already opened parent without following
// symlinks, including ancestors of the configured root.
func layoutDirectory(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return fmt.Errorf("noncanonical directory %q", path)
	}
	fd, err := openLayoutDirectory(path)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

func openLayoutDirectory(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, fmt.Errorf("noncanonical directory %q", path)
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if path == "/" {
		return fd, nil
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("open directory %q: %w", path, err)
		}
		fd = next
	}
	return fd, nil
}

// Check managed directories on descriptors opened without following links.
func secureManagedDirectories(root, generation string) error {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { unix.Close(fd) }()
	rootParts := strings.Split(strings.TrimPrefix(root, "/"), "/")
	parts := append(rootParts, "generations", generation)
	for i, part := range parts {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open managed directory %q: %w", part, err)
		}
		unix.Close(fd)
		fd = next
		if i < len(rootParts)-1 {
			continue
		}
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			return fmt.Errorf("stat managed directory %q: %w", part, err)
		}
		if stat.Uid != 0 || stat.Gid != 0 || stat.Mode&07777 != 0700 {
			return fmt.Errorf("managed directory %q must be root:root with mode 0700", part)
		}
	}
	return nil
}

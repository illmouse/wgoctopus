# Managed layout validation contract

Normal agent startup validates the layout and update lock before checking the
pending marker or starting runtime effects. Version and check-state modes bypass
this gate. State must be a canonical absolute directory with no symlink components. A
standalone state directory may be absent if its immediate parent exists; managed
generations and inherited-lock directories must already exist. The fixed managed
root is `/var/lib/wgoctopus`.

A managed state is a direct child of `generations` under that root and requires
both `WGOCTOPUS_UPDATE_LOCK_DIR` (exactly the root) and a valid inherited
`WGOCTOPUS_UPDATE_LOCK_FD`. An unoptioned descendant is rejected. Legacy state
at the root or outside it accepts no options or FD alone: the latter supports
the legacy launcher and must hold the lock in the state directory. A directory
option without an FD is rejected. An inherited lock must be the named regular,
single-link root-owned 0600 inode in a root-owned 0700 directory and carry an
exclusive whole-file flock, verified through `/proc/self/fdinfo`. The descriptor
is retained until exit and marked close-on-exec.

Without an inherited FD, startup opens the parent without following symlinks and
requires it to be owned by root or the effective user and not group/world writable.
It creates only the final state directory if absent, then acquires a nonblocking
exclusive runtime lock in it, requiring owner/group equal to the effective IDs, 0700
directory and 0600 single-link regular file. New lock files use exclusive
creation and descriptor-relative chmod after locking; existing files are never
chmodded or removed. The pending marker is checked in the lock root for managed
state and in state otherwise; any existing marker causes refusal.

Path validation is a snapshot, not an atomic reservation: trusted immutable
ancestors and directories are required throughout subsequent use. It does not
prevent concurrent rename or mount substitution, validate generation contents,
or change stage acceptance.

New standalone directories are opened with O_PATH and verified. If their mode is already 0700, no chmod is needed. Otherwise, fchmodat2 with AT_EMPTY_PATH sets 0700 without changing umask. If this is unavailable or unsuccessful, startup fails closed and leaves the directory in place. An administrator must inspect the configured path, confirm its identity, ownership and contents, then set mode 0700 or remove it only if known to be the empty directory from the failed attempt, before retrying. Existing unsafe directories are never repaired automatically. This assumes a trusted parent excluding uncontrolled writes and cooperative participants that do not replace directories; hostile same-UID/root processes are outside this boundary.

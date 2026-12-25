"""Single-session guard for cooperating remote recovery commands.

This guard does not establish quiescence of older, unguarded commands.
"""
import shlex

from .provision import ProvisionError


def guarded_command(validation, mutation, *, directory='/var/lib/wgoctopus-recovery'):
    """Hold one lock across trusted, non-daemonizing shell scripts."""
    if not directory.startswith('/') or '\n' in directory or '\x00' in directory:
        raise ValueError('guard directory must be an absolute path')
    path = shlex.quote(directory)
    lock = shlex.quote(directory + '/lock')
    pending = shlex.quote(directory + '/pending')
    parent = shlex.quote(directory.rsplit('/', 1)[0] or '/')
    return f'''set -eu
umask 077
mkdir -p -- {path}
test -d {path} && test ! -L {path}
test "$(stat -c '%u:%a' -- {path})" = 0:700
sync -f {parent}
test ! -L {lock}
exec 9<> {lock}
test -f {lock}
test ! -L {lock}
test "$(stat -c '%u:%a:%h' -- {lock})" = 0:600:1
flock -n 9 || exit 75
# A killed holder can leave a descendant running without the lock descriptor.
mkdir -m 700 -- {pending} 2>/dev/null || exit 76
sync -f {path}
( set -eu
{validation}
)
( set -eu
{mutation}
)
rmdir -- {pending}
sync -f {path}
'''


async def run_guarded(executor, validation, mutation, *, directory='/var/lib/wgoctopus-recovery', timeout=120):
    result = await executor.run(guarded_command(validation, mutation, directory=directory),
                                timeout=timeout, check=False)
    if result.rc == 75:
        raise ProvisionError('remote recovery guard is already held')
    if result.rc == 76:
        raise ProvisionError('remote recovery guard has an unresolved operation; reconcile manually')
    if result.rc:
        raise ProvisionError('remote recovery guard, validation or mutation failed; reconcile manually')
    return result

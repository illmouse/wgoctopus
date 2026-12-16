"""Bind root's existing key file to the current sshd connection, read-only.

UseDNS=yes is refused: sshd's verified reverse hostname cannot be reliably
reconstructed here. The expected endpoint is the server-side socket address,
not a public destination that may have been translated by NAT. The caller must
obtain it independently from its trusted transport handoff. Authentication
provenance and revalidation before any later action are separate duties.
"""
import hashlib
import ipaddress
import json
import os
import pwd
import subprocess

from . import provision_cleanup_inspect


class BindingRefused(ValueError):
    pass


def _address(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise BindingRefused('invalid connection address') from exc


def _port(value):
    if not isinstance(value, str) or not value.isascii() or not value.isdecimal():
        raise BindingRefused('invalid connection port')
    number = int(value)
    if not 1 <= number <= 65535:
        raise BindingRefused('invalid connection port')
    return number


def _policy(args):
    try:
        result = subprocess.run(
            ['/usr/sbin/sshd', '-T', *args], check=True, capture_output=True,
            text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise BindingRefused('cannot inspect sshd policy') from exc
    policy = {}
    for line in result.stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise BindingRefused('malformed sshd policy')
        name, value = parts
        if name in ('usedns', 'authorizedkeyscommand', 'authorizedkeysfile'):
            if name in policy:
                raise BindingRefused('duplicate sshd policy')
            policy[name] = value
    return policy


def _secondary_absent(home):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open('/', flags)
    try:
        for part in home[1:].split('/') + ['.ssh']:
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise BindingRefused('untrusted authorized_keys directory')
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        info = os.fstat(directory)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise BindingRefused('untrusted authorized_keys directory')
        try:
            os.stat('authorized_keys2', dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise BindingRefused('secondary authorized keys file exists')
    finally:
        os.close(directory)


def _resolve(original_user, management_user, expected_local_address, expected_local_port, home, *, max_bytes=None):
    if original_user != 'root' or not management_user or management_user == original_user:
        raise BindingRefused('unsupported bootstrap or management user')
    try:
        account = pwd.getpwnam(original_user)
    except KeyError as exc:
        raise BindingRefused('bootstrap account missing') from exc
    if account.pw_name != 'root' or account.pw_uid != 0 or account.pw_gid != 0 or account.pw_dir != '/root':
        raise BindingRefused('unsupported bootstrap account')
    fields = os.environ.get('SSH_CONNECTION', '').split()
    if len(fields) != 4:
        raise BindingRefused('missing or malformed SSH_CONNECTION')
    client, client_port, server, server_port = fields
    client, server = _address(client), _address(server)
    client_port, server_port = _port(client_port), _port(server_port)
    if (server, server_port) != (_address(expected_local_address), _port(expected_local_port)):
        raise BindingRefused('server socket endpoint mismatch')
    global_policy = _policy([])
    if global_policy.get('usedns') != 'no':
        raise BindingRefused('UseDNS must be no')
    connection = f'user=root,addr={client},laddr={server},lport={server_port},host={client}'
    policy = _policy(['-C', connection])
    if policy.get('usedns') != 'no' or policy.get('authorizedkeyscommand') != 'none':
        raise BindingRefused('unsupported sshd policy')
    files = policy.get('authorizedkeysfile', '').split()
    if files not in (['.ssh/authorized_keys'], ['.ssh/authorized_keys', '.ssh/authorized_keys2']):
        raise BindingRefused('unsupported authorized keys files')
    if len(files) == 2:
        _secondary_absent(home)
    path = home + '/.ssh/authorized_keys'
    inspection = (provision_cleanup_inspect.inspect(path) if max_bytes is None else
                  provision_cleanup_inspect.inspect(path, max_bytes=max_bytes))
    context = {
        'account': {'name': account.pw_name, 'uid': account.pw_uid,
                    'gid': account.pw_gid, 'home': account.pw_dir},
        'management_user': management_user,
        'connection': {'client': client, 'client_port': client_port,
                       'server': server, 'server_port': server_port},
        'policy': {'usedns': 'no', 'authorizedkeyscommand': 'none',
                   'authorizedkeysfile': files},
        'inspection': inspection,
    }
    encoded = json.dumps(context, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return {'path': path, 'context': context, 'digest': hashlib.sha256(encoded).hexdigest()}


def bind(original_user, management_user, expected_local_address, expected_local_port, *, max_bytes=None):
    """Inspect and bind the fixed root target to a trusted local socket endpoint."""
    return _resolve(original_user, management_user, expected_local_address, expected_local_port,
                    '/root', max_bytes=max_bytes)

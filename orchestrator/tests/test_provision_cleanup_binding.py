from types import SimpleNamespace

import pytest

from wgoctopus_orch import provision_cleanup_binding as binding


@pytest.fixture
def setup_binding(monkeypatch):
    account = SimpleNamespace(pw_name='root', pw_uid=0, pw_gid=0, pw_dir='/root')
    monkeypatch.setattr(binding.pwd, 'getpwnam', lambda _: account)
    monkeypatch.setenv('SSH_CONNECTION', '192.0.2.1 34567 192.0.2.2 22')
    policies = [
        'usedns no\n',
        'usedns no\nauthorizedkeyscommand none\nauthorizedkeysfile .ssh/authorized_keys\n',
    ]
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        return SimpleNamespace(stdout=policies[len(calls) - 1])

    monkeypatch.setattr(binding.subprocess, 'run', run)
    monkeypatch.setattr(binding.provision_cleanup_inspect, 'inspect',
                        lambda path: {'path': path, 'sha256': 'abc'})
    return account, policies, calls


def bind():
    return binding.bind('root', 'manager', '192.0.2.2', '22')


def test_binding_context_and_commands(setup_binding):
    _, _, calls = setup_binding
    result = bind()
    assert result['path'] == '/root/.ssh/authorized_keys'
    assert len(result['digest']) == 64
    assert result['context']['account']['gid'] == 0
    assert calls == [
        ['/usr/sbin/sshd', '-T'],
        ['/usr/sbin/sshd', '-T', '-C',
         'user=root,addr=192.0.2.1,laddr=192.0.2.2,lport=22,host=192.0.2.1'],
    ]


@pytest.mark.parametrize('field,value', [
    ('pw_name', 'other'), ('pw_uid', 1), ('pw_gid', 1), ('pw_dir', '/other'),
])
def test_rejects_bad_account(setup_binding, field, value):
    setattr(setup_binding[0], field, value)
    with pytest.raises(binding.BindingRefused):
        bind()


@pytest.mark.parametrize('connection', [
    '', 'hostname 123 192.0.2.2 22', '192.0.2.1 0 192.0.2.2 22',
    '192.0.2.1 22 192.0.2.3 22', '192.0.2.1 22 192.0.2.2 65536',
])
def test_rejects_invalid_connection(setup_binding, monkeypatch, connection):
    monkeypatch.setenv('SSH_CONNECTION', connection)
    with pytest.raises(binding.BindingRefused):
        bind()


@pytest.mark.parametrize('policy', [
    'usedns yes\n', 'usedns no\nusedns no\n', 'badline\n', '',
])
def test_rejects_bad_global_policy(setup_binding, policy):
    setup_binding[1][0] = policy
    with pytest.raises(binding.BindingRefused):
        bind()


@pytest.mark.parametrize('policy', [
    'usedns yes\nauthorizedkeyscommand none\nauthorizedkeysfile .ssh/authorized_keys\n',
    'usedns no\nauthorizedkeyscommand /bin/true\nauthorizedkeysfile .ssh/authorized_keys\n',
    'usedns no\nauthorizedkeyscommand none\nauthorizedkeysfile /tmp/keys\n',
    'usedns no\nauthorizedkeyscommand none\n',
])
def test_rejects_bad_effective_policy(setup_binding, policy):
    setup_binding[1][1] = policy
    with pytest.raises(binding.BindingRefused):
        bind()


def test_secondary_symlink_refused(setup_binding, monkeypatch, tmp_path):
    ssh = tmp_path / '.ssh'
    ssh.mkdir()
    (ssh / 'authorized_keys2').symlink_to('missing')
    # The fixture directory is not root-owned on all test systems.
    real_fstat = binding.os.fstat

    def trusted_fstat(fd):
        info = real_fstat(fd)
        values = list(info)
        values[0] &= ~0o022
        values[4] = 0
        return binding.os.stat_result(values)

    monkeypatch.setattr(binding.os, 'fstat', trusted_fstat)
    with pytest.raises(binding.BindingRefused):
        binding._secondary_absent(str(tmp_path))
    (ssh / 'authorized_keys2').unlink()
    binding._secondary_absent(str(tmp_path))


def test_pair_checks_secondary(setup_binding, monkeypatch):
    setup_binding[1][1] = setup_binding[1][1].replace(
        '.ssh/authorized_keys\n', '.ssh/authorized_keys .ssh/authorized_keys2\n')
    checked = []
    monkeypatch.setattr(binding, '_secondary_absent', checked.append)
    bind()
    assert checked == ['/root']



def test_repeated_unrelated_policy_is_accepted(setup_binding):
    setup_binding[1][1] += chr(10).join(["acceptenv LANG", "acceptenv LC_*", ""])
    assert bind()["path"] == "/root/.ssh/authorized_keys"

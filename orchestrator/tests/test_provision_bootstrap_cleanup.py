import asyncssh
import pytest

from wgoctopus_orch.provision_bootstrap_cleanup import CleanupRefused, plan_key_removal


def test_exact_key_preserves_other_bytes(tmp_path):
    bootstrap = asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip()
    management = asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip()
    path = tmp_path / 'authorized_keys'
    other = b'# comment\r\n' + management + b' other\n\n'
    path.write_bytes(bootstrap + b' old\n' + other)
    result, status = plan_key_removal(path.read_bytes(), bootstrap, management)
    assert (result, status) == (other, 'remove')
    assert path.read_bytes() != result


def test_ambiguous_malformed_and_absent_refused():
    key = asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip()
    other = asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip()
    for content in (key + b'\n' + key + b'\n', b'bad line\n', b''):
        with pytest.raises(CleanupRefused):
            plan_key_removal(content, key, other)
    assert plan_key_removal(b'', key, other, intent_recorded=True) == (b'', 'already_absent')
    with pytest.raises(CleanupRefused):
        plan_key_removal(key + b'\n', key, key)


def test_certificate_authority_and_malformed_lines_refused():
    key = asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip()
    other = asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip()
    for line in (b'cert-authority ' + key,
                 b'no-pty,cert-authority ' + key,
                 b'command="unterminated ' + key,
                 b'\xff ' + key):
        with pytest.raises(CleanupRefused):
            plan_key_removal(line + b'\n', key, other)


def test_quoted_options_and_duplicate_identity():
    key = asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip()
    other = asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip()
    entry = br'command="echo \"hello world\"",no-pty ' + key + b' comment\r\n'
    with pytest.raises(CleanupRefused, match='options'):
        plan_key_removal(entry + other + b'\n', key, other)
    with pytest.raises(CleanupRefused, match='duplicate'):
        plan_key_removal(key + b'\n' + key + b' another comment\n', key, other)

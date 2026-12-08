"""Two-phase per-node management SSH key rotation (no real network)."""
import subprocess
from datetime import timedelta
from types import SimpleNamespace
from unittest import mock

import asyncssh
import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import key_rotation, service
from wgoctopus_orch.config import Settings
from wgoctopus_orch.models import Event, Node, now_utc
from wgoctopus_orch.provision import ExecResult, ProvisionError
from wgoctopus_orch.provision_steps import restricted_authorized_keys


def make_private(comment="old"):
    key = asyncssh.generate_private_key("ssh-ed25519", comment=comment)
    return key, key.export_private_key().decode()


class FakeExecutor:
    def __init__(self, *, on_run=None, fail_remove=False):
        self.cmds = []
        self.stdins = []
        self.closed = False
        self.on_run = on_run
        self.fail_remove = fail_remove

    async def run(self, cmd, *, stdin=None, stdin_path=None, timeout=120, check=True):
        self.cmds.append(cmd)
        if stdin is not None:
            self.stdins.append(stdin)
        if self.on_run is not None:
            self.on_run(cmd, stdin)
        if self.fail_remove and "awk" in cmd:
            raise ProvisionError("removal failed")
        return ExecResult(0, "", "")

    async def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self, exit_status=0):
        self.exit_status = exit_status
        self.closed = False
        self.commands = []

    async def run(self, cmd, check=False):
        self.commands.append(cmd)
        return SimpleNamespace(exit_status=self.exit_status, stdout="", stderr="")

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


def factory_for(session):
    return sessionmaker(bind=session.get_bind(), expire_on_commit=False)


def patch_ssh(executor=None, conn=None):
    return (
        mock.patch.object(key_rotation, "open_executor", mock.AsyncMock(return_value=executor)),
        mock.patch.object(key_rotation.asyncssh, "connect", mock.AsyncMock(return_value=conn)),
    )


def test_generate_management_keypair_is_ed25519():
    private_text, public_line = key_rotation.generate_management_keypair()
    assert private_text.startswith("-----BEGIN OPENSSH PRIVATE KEY-----")
    assert public_line.startswith("ssh-ed25519 ")
    assert "wgoctopus:node-rotation" in public_line


def test_restricted_authorized_keys_format():
    pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample"
    line = restricted_authorized_keys(pub, 18080)
    assert line == f'restrict,port-forwarding,permitopen="127.0.0.1:18080" {pub}\n'


def test_key_part_skips_options():
    pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample user@host"
    assert key_rotation.key_part(pub) == "AAAAC3NzaC1lZDI1NTE5AAAAIExample"
    restricted = restricted_authorized_keys(pub, 18080)
    assert key_rotation.key_part(restricted) == "AAAAC3NzaC1lZDI1NTE5AAAAIExample"


@pytest.mark.parametrize("bad", ["", "   ", "ssh-ed25519", "not a public key", "AAAABBBB"])
def test_key_part_rejects_malformed_lines(bad):
    with pytest.raises(key_rotation.KeyRotationError) as info:
        key_rotation.key_part(bad)
    assert info.value.code == "invalid_key"


def test_append_command_fixes_a_missing_trailing_newline(tmp_path):
    command = key_rotation._append_command("wgoctopus")
    assert "tail -c1" in command and "printf" in command
    target = tmp_path / "authorized_keys"
    shell = (f'[ -s "{target}" ] && [ "$(tail -c1 "{target}")" != "" ] && '
             f'printf "\\n" >> "{target}" || true')
    target.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOld")  # no trailing newline
    subprocess.run(["sh", "-c", shell], check=True)
    assert target.read_text().endswith("\n")
    target.write_text("ssh-ed25519 AAAAOld\n")
    subprocess.run(["sh", "-c", shell], check=True)
    assert target.read_text() == "ssh-ed25519 AAAAOld\n"  # no second newline


@pytest.mark.asyncio
async def test_rotate_swaps_db_before_removing_the_old_key(session, crypto, tmp_path):
    _, old_private = make_private()
    node = service.create_node(session, "n1", "192.0.2.10", "wgoctopus",
                               ssh_private_key=old_private, crypto=crypto)
    session.commit()
    node_id, old_enc = node.id, node.ssh_private_key_enc
    old_part = asyncssh.import_private_key(old_private).export_public_key().decode().split()[1]
    factory = factory_for(session)

    def on_run(cmd, _stdin):
        if "awk" in cmd:  # the old-line removal happens only after the committed swap
            with factory() as fresh:
                row = fresh.get(Node, node_id)
                assert row.ssh_key_rotated_at is not None
                assert crypto.decrypt(row.ssh_private_key_enc) != old_private

    executor = FakeExecutor(on_run=on_run)
    conn = FakeConnection()
    settings = Settings(ssh_known_hosts=str(tmp_path / "known_hosts"))
    patch_executor, patch_connect = patch_ssh(executor, conn)
    with patch_executor, patch_connect:
        result = await key_rotation.rotate_node_ssh_key(node_id, settings, crypto, factory)

    assert result["status"] == "rotated"
    assert result["node_id"] == node_id and result["name"] == "n1"
    assert result["fingerprint"].startswith("SHA256:")
    assert result["old_key_removed"] is True
    assert executor.closed and conn.closed
    appended = executor.stdins[0].decode()
    assert appended.startswith('restrict,port-forwarding,permitopen="127.0.0.1:18080" ')
    assert any(old_part in cmd for cmd in executor.cmds)

    with factory() as fresh:
        row = fresh.get(Node, node_id)
        assert row.ssh_key_rotated_at is not None
        assert row.ssh_private_key_enc != old_enc
        new_private = crypto.decrypt(row.ssh_private_key_enc)
        assert new_private != old_private
        assert row.ssh_public_key.startswith("ssh-ed25519 ")
        assert asyncssh.import_private_key(new_private).export_public_key().decode().strip() == row.ssh_public_key
        events = fresh.scalars(select(Event).where(Event.kind == "node.ssh_key_rotated")).all()
        assert len(events) == 1
        assert events[0].subject == "n1"
        assert events[0].data["node_id"] == node_id and events[0].data["by"] == "auto"
        assert events[0].data["fingerprint"] == result["fingerprint"]
        assert old_private not in str(events[0].data)


@pytest.mark.asyncio
async def test_old_key_part_comes_from_the_private_key(session, crypto, tmp_path):
    _, old_private = make_private()
    node = service.create_node(session, "n1", "192.0.2.10", "wgoctopus",
                               ssh_private_key=old_private, crypto=crypto)
    node.ssh_public_key = None  # imported/hand-edited row: the public column is empty
    session.commit()
    node_id = node.id
    old_part = asyncssh.import_private_key(old_private).export_public_key().decode().split()[1]
    executor = FakeExecutor()
    factory = factory_for(session)
    settings = Settings(ssh_known_hosts=str(tmp_path / "known_hosts"))
    patch_executor, patch_connect = patch_ssh(executor, FakeConnection())
    with patch_executor, patch_connect:
        result = await key_rotation.rotate_node_ssh_key(node_id, settings, crypto, factory)

    assert result["status"] == "rotated" and result["old_key_removed"] is True
    assert any(old_part in cmd for cmd in executor.cmds)


@pytest.mark.asyncio
async def test_unparseable_private_key_fails_before_any_remote_work(session, crypto):
    node = service.create_node(session, "n1", "192.0.2.10", "wgoctopus", crypto=crypto)
    node.ssh_private_key_enc = crypto.encrypt("not a private key")
    session.commit()
    executor = FakeExecutor()
    patch_executor, patch_connect = patch_ssh(executor, FakeConnection())
    with patch_executor, patch_connect, pytest.raises(key_rotation.KeyRotationError) as info:
        await key_rotation.rotate_node_ssh_key(node.id, Settings(), crypto, factory_for(session))
    assert info.value.code == "invalid_key"
    assert executor.cmds == []


@pytest.mark.asyncio
async def test_verify_failure_keeps_old_key(session, crypto, tmp_path):
    _, old_private = make_private()
    node = service.create_node(session, "n1", "192.0.2.10", "wgoctopus",
                               ssh_private_key=old_private, crypto=crypto)
    session.commit()
    node_id, old_enc = node.id, node.ssh_private_key_enc
    executor = FakeExecutor()
    factory = factory_for(session)
    settings = Settings(ssh_known_hosts=str(tmp_path / "known_hosts"))
    patch_executor, patch_connect = patch_ssh(executor, FakeConnection(exit_status=1))
    with patch_executor, patch_connect, pytest.raises(key_rotation.KeyRotationError) as info:
        await key_rotation.rotate_node_ssh_key(node_id, settings, crypto, factory)

    assert info.value.code == "verify_failed"
    assert executor.closed
    assert len(executor.cmds) == 2  # append, then remove the unverified line
    with factory() as fresh:
        row = fresh.get(Node, node_id)
        assert row.ssh_private_key_enc == old_enc
        assert row.ssh_key_rotated_at is None
        assert fresh.scalar(select(Event).where(Event.kind == "node.ssh_key_rotated")) is None


@pytest.mark.asyncio
async def test_root_node_verifies_with_id_u(session, crypto, tmp_path):
    _, private = make_private()
    node = service.create_node(session, "root-node", "192.0.2.12", "root",
                               ssh_private_key=private, crypto=crypto)
    session.commit()
    executor = FakeExecutor()
    conn = FakeConnection()
    factory = factory_for(session)
    settings = Settings(ssh_known_hosts=str(tmp_path / "known_hosts"))
    patch_executor, patch_connect = patch_ssh(executor, conn)
    with patch_executor, patch_connect:
        result = await key_rotation.rotate_node_ssh_key(node.id, settings, crypto, factory)
    assert result["status"] == "rotated"
    assert conn.commands == ["id -u"]


@pytest.mark.asyncio
async def test_non_root_node_verifies_with_sudo(session, crypto, tmp_path):
    _, private = make_private()
    node = service.create_node(session, "user-node", "192.0.2.13", "wgoctopus",
                               ssh_private_key=private, crypto=crypto)
    session.commit()
    conn = FakeConnection()
    factory = factory_for(session)
    settings = Settings(ssh_known_hosts=str(tmp_path / "known_hosts"))
    patch_executor, patch_connect = patch_ssh(FakeExecutor(), conn)
    with patch_executor, patch_connect:
        await key_rotation.rotate_node_ssh_key(node.id, settings, crypto, factory)
    assert conn.commands == ["sudo -n true"]


@pytest.mark.asyncio
async def test_old_key_removal_failure_still_rotates(session, crypto, tmp_path):
    _, old_private = make_private()
    node = service.create_node(session, "n1", "192.0.2.10", "wgoctopus",
                               ssh_private_key=old_private, crypto=crypto)
    session.commit()
    node_id, old_enc = node.id, node.ssh_private_key_enc
    executor = FakeExecutor(fail_remove=True)
    factory = factory_for(session)
    settings = Settings(ssh_known_hosts=str(tmp_path / "known_hosts"))
    patch_executor, patch_connect = patch_ssh(executor, FakeConnection())
    with patch_executor, patch_connect:
        result = await key_rotation.rotate_node_ssh_key(node_id, settings, crypto, factory)

    assert result["status"] == "rotated"
    assert result["old_key_removed"] is False
    with factory() as fresh:
        row = fresh.get(Node, node_id)
        assert row.ssh_private_key_enc != old_enc
        assert row.ssh_key_rotated_at is not None


@pytest.mark.asyncio
async def test_node_without_per_node_key_is_rejected(session, crypto):
    node = service.create_node(session, "shared", "192.0.2.11", "root", crypto=crypto)
    session.commit()
    with pytest.raises(key_rotation.KeyRotationError) as info:
        await key_rotation.rotate_node_ssh_key(node.id, Settings(), crypto, factory_for(session))
    assert info.value.code == "no_per_node_key"


@pytest.mark.asyncio
async def test_unknown_node_is_rejected(session, crypto):
    with pytest.raises(key_rotation.KeyRotationError) as info:
        await key_rotation.rotate_node_ssh_key(9999, Settings(), crypto, factory_for(session))
    assert info.value.code == "not_found"


def test_nodes_due_for_rotation(session, crypto):
    _, private = make_private()
    due = service.create_node(session, "due", "192.0.2.20", "root",
                              ssh_private_key=private, crypto=crypto)
    fresh = service.create_node(session, "fresh", "192.0.2.21", "root",
                                ssh_private_key=private, crypto=crypto)
    fresh.ssh_key_rotated_at = now_utc()
    stale = service.create_node(session, "stale", "192.0.2.22", "root",
                                ssh_private_key=private, crypto=crypto)
    stale.ssh_key_rotated_at = now_utc() - timedelta(seconds=90000)
    service.create_node(session, "shared", "192.0.2.23", "root", crypto=crypto)
    session.commit()
    assert key_rotation.nodes_due_for_rotation(session, Settings(key_rotation_interval=86400)) == [
        due.id, stale.id]


@pytest.mark.asyncio
async def test_rotate_all_nodes_continues_after_a_failure(session, crypto, tmp_path):
    _, private = make_private()
    bad = service.create_node(session, "bad", "192.0.2.30", "root",
                              ssh_private_key=private, crypto=crypto)
    service.create_node(session, "good", "192.0.2.31", "root",
                        ssh_private_key=private, crypto=crypto)
    session.commit()
    executor = FakeExecutor()
    factory = factory_for(session)
    settings = Settings(ssh_known_hosts=str(tmp_path / "known_hosts"))

    async def opener(node, *args, **kwargs):
        if node.id == bad.id:
            raise ProvisionError("unreachable")
        return executor

    with mock.patch.object(key_rotation, "open_executor", mock.AsyncMock(side_effect=opener)), \
         mock.patch.object(key_rotation.asyncssh, "connect", mock.AsyncMock(return_value=FakeConnection())):
        results = await key_rotation.rotate_all_nodes(settings, crypto, factory)

    statuses = {result["name"]: result["status"] for result in results}
    assert statuses == {"bad": "failed", "good": "rotated"}
    failed = next(result for result in results if result["name"] == "bad")
    assert failed["error"] == "unreachable"

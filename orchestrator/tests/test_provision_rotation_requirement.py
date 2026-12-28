"""Regression coverage for fresh management identities."""
import asyncssh
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Node
from wgoctopus_orch.provision import ProvisionRunner


def test_candidate_does_not_reuse_stored_management_key(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    old = asyncssh.generate_private_key('ssh-ed25519')
    with factory.begin() as s:
        node = Node(name='rotation', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'),
                    ssh_private_key_enc=crypto.encrypt(old.export_private_key().decode()),
                    ssh_public_key=old.export_public_key().decode().strip())
        s.add(node)
        s.flush()
        node_id = node.id
    from types import SimpleNamespace
    executor = SimpleNamespace(bootstrap_user='root', bootstrap_public_key=None,
                               bootstrap_auth_method='password')
    runner = ProvisionRunner(factory, crypto, crypto)
    private, public = runner.prepare_candidate(node_id, 'wgoctopus', executor)
    assert public.split()[:2] != old.export_public_key().decode().split()[:2]
    assert asyncssh.import_private_key(private).export_public_key().decode().split()[:2] == public.split()[:2]

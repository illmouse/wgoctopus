import asyncio

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.diagnostic_secrets import redact
from wgoctopus_orch.models import Node, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision import ProvisionError, ProvisionRunner, Step


def test_exact_overlapping_multiline_and_short():
    assert redact('zabcde a\nb x', ['abc', 'cde', 'a\nb', 'x', '']) == 'z*** *** ***'
    assert redact('aaaa', ['aaa']) == '***'
    assert redact('ordinary', []) == 'ordinary'


def test_sqlite_checked_redacts_before_truncation_and_preserves_credentials(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    token, password, key = 'a\nb', 'xy', 'private\nkey'
    with factory.begin() as s:
        node = Node(name='redaction', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt(token), ssh_password_enc=crypto.encrypt(password),
                    ssh_private_key_enc=crypto.encrypt(key))
        s.add(node)
        s.flush()
        node_id = node.id
        original = (node.agent_token_enc, node.ssh_password_enc, node.ssh_private_key_enc)

    class Executor:
        async def close(self):
            pass

    async def step(ctx):
        ctx.log('first ' + token)
        raise ValueError('x' * 195 + key + ' ' + password + ' tail' + 'z' * 1600)

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                             steps=[Step('redaction', step)])
    job_id = runner.create_job(node_id)
    with pytest.raises(ProvisionError) as error:
        asyncio.run(runner.run_job_checked(job_id))
    with factory() as s:
        node = s.get(Node, node_id)
        job = s.get(ProvisionJob, job_id)
        log = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id)).log
        assert (node.agent_token_enc, node.ssh_password_enc, node.ssh_private_key_enc) == original
        assert job.error == str(error.value)
        assert 'first ***' in log and '***' in job.error and ' ... ' in job.error
        assert all(secret not in job.error and secret not in log for secret in (token, password, key))

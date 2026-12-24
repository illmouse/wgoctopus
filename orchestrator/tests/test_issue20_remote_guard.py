import asyncio
import os
import shlex

import asyncssh
import pytest
import pytest_asyncio

from wgoctopus_orch.provision import ProvisionError, SshExecutor
from wgoctopus_orch.provision_remote_guard import run_guarded


@pytest_asyncio.fixture
async def lab():
    port = os.environ.get('ISSUE20_LAB_PORT')
    if not port:
        pytest.skip('isolated SSH lab is opt-in')
    key_dir = os.environ['ISSUE20_LAB_KEY_DIR']
    options = {'host': '127.0.0.1', 'port': int(port), 'username': 'root',
               'client_keys': [key_dir + '/client_key'], 'known_hosts': key_dir + '/known_hosts',
               'config': None, 'agent_path': None}
    async with asyncssh.connect(**options) as first, asyncssh.connect(**options) as second:
        one, two = SshExecutor(first), SshExecutor(second)
        directory = (await one.run('mktemp -d /tmp/wgoctopus-issue20-guard.XXXXXXXX')).out.strip()
        yield one, two, directory
        path = shlex.quote(directory)
        await two.run(f'rm -f {path}/ready {path}/result {path}/old {path}/parent {path}/release {path}/guard/lock; '
                      f'rmdir {path}/guard/pending 2>/dev/null || :; '
                      f'rmdir {path}/guard 2>/dev/null || :; rmdir {path}')


async def wait_ready(executor, path):
    for _ in range(100):
        if (await executor.run(f'test -f {path}/ready', check=False)).rc == 0:
            return
        await asyncio.sleep(.05)
    pytest.fail('remote command did not start')


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['validation', 'mutation'])
async def test_remote_guard_serializes_both_phases(lab, phase):
    one, two, directory = lab
    path = shlex.quote(directory)
    lockdir = directory + '/guard'
    delayed = f'printf ready > {path}/ready; sleep 2'
    validation = delayed if phase == 'validation' else ':'
    mutation = (delayed + '; ' if phase == 'mutation' else '') + f'printf done > {path}/result'
    task = asyncio.create_task(run_guarded(one, validation, mutation, directory=lockdir))
    await wait_ready(two, path)
    with pytest.raises(ProvisionError, match='already held'):
        await run_guarded(two, ':', f'printf wrong > {path}/result', directory=lockdir)
    await task
    assert (await two.run(f'cat {path}/result')).out == 'done'
    with pytest.raises(ProvisionError, match='validation or mutation failed'):
        await run_guarded(two, 'false', f'printf wrong > {path}/result', directory=lockdir)
    assert (await two.run(f'cat {path}/result')).out == 'done'
    with pytest.raises(ProvisionError, match='unresolved operation'):
        await run_guarded(two, ':', f'printf wrong > {path}/result', directory=lockdir)
    assert (await two.run(f'cat {path}/result')).out == 'done'


@pytest.mark.asyncio
async def test_guard_does_not_stop_older_unguarded_command(lab):
    one, two, directory = lab
    path = shlex.quote(directory)
    old = asyncio.create_task(one.run(f'printf ready > {path}/ready; sleep 1; printf old > {path}/old'))
    await wait_ready(two, path)
    await run_guarded(two, ':', f'printf guarded > {path}/result', directory=directory + '/guard')
    await old
    assert (await two.run(f'cat {path}/old')).out == 'old'
    assert (await two.run(f'cat {path}/result')).out == 'guarded'


@pytest.mark.asyncio
async def test_guard_remains_held_by_mutation_after_parent_is_killed(lab):
    one, two, directory = lab
    path = shlex.quote(directory)
    lockdir = directory + '/guard'
    task = asyncio.create_task(run_guarded(
        one, f'printf %s $$ > {path}/parent',
        f'printf ready > {path}/ready; sleep 2; printf done > {path}/result',
        directory=lockdir,
    ))
    await wait_ready(two, path)
    await two.run(f'kill -KILL $(cat {path}/parent)')
    with pytest.raises(ProvisionError, match='already held'):
        await run_guarded(two, ':', f'printf wrong > {path}/result', directory=lockdir)
    with pytest.raises(ProvisionError):
        await task
    assert (await two.run(f'cat {path}/result')).out == 'done'
    with pytest.raises(ProvisionError, match='unresolved operation'):
        await run_guarded(two, ':', ':', directory=lockdir)


@pytest.mark.asyncio
async def test_guard_can_be_lost_while_an_uncooperative_child_keeps_running(lab):
    one, two, directory = lab
    path = shlex.quote(directory)
    lockdir = directory + '/guard'
    task = asyncio.create_task(run_guarded(
        one, f'printf %s $$ > {path}/parent',
        f'exec 9>&-; printf ready > {path}/ready; sleep 2; printf old > {path}/old',
        directory=lockdir,
    ))
    await wait_ready(two, path)
    await two.run(f'kill -KILL $(cat {path}/parent)')
    with pytest.raises(ProvisionError, match='unresolved operation'):
        await run_guarded(two, ':', f'printf new > {path}/result', directory=lockdir)
    with pytest.raises(ProvisionError):
        await task
    assert (await two.run(f'cat {path}/old')).out == 'old'
    assert (await two.run(f'test ! -e {path}/result', check=False)).rc == 0


@pytest.mark.asyncio
async def test_disconnect_does_not_make_unfinished_guard_safe(lab):
    _, two, directory = lab
    path = shlex.quote(directory)
    lockdir = directory + '/guard'
    # Use a separate connection so closing it models a lost SSH transport.
    key_dir = os.environ['ISSUE20_LAB_KEY_DIR']
    conn = await asyncssh.connect(
        '127.0.0.1', port=int(os.environ['ISSUE20_LAB_PORT']), username='root',
        client_keys=[key_dir + '/client_key'], known_hosts=key_dir + '/known_hosts',
        config=None, agent_path=None,
    )
    try:
        # The lock or pending marker must prevent a retry while the child runs.
        task = asyncio.create_task(run_guarded(
            SshExecutor(conn), ':',
            f'printf ready > {path}/ready; '
            f'while test ! -f {path}/release; do sleep .05; done; printf old > {path}/old',
            directory=lockdir,
        ))
        await wait_ready(two, path)
        conn.abort()
        with pytest.raises((ProvisionError, asyncssh.Error, OSError)):
            await task
        with pytest.raises(ProvisionError):
            await run_guarded(two, ':', f'printf new > {path}/result', directory=lockdir)
        await two.run(f'touch {path}/release')
        for _ in range(100):
            if (await two.run(f'test -f {path}/old', check=False)).rc == 0:
                break
            await asyncio.sleep(.05)
        else:
            pytest.fail('detached command did not continue after disconnect')
        assert (await two.run(f'test ! -e {path}/result', check=False)).rc == 0
    finally:
        await two.run(f'touch {path}/release')
        for _ in range(100):
            if (await two.run(f'test -f {path}/old', check=False)).rc == 0:
                break
            await asyncio.sleep(.05)
        conn.close()
        await conn.wait_closed()


@pytest.mark.asyncio
async def test_real_runner_refuses_legacy_command_continuing_after_disconnect(
    lab, legacy_database, crypto,  # noqa: F811
):
    from sqlalchemy.orm import sessionmaker

    from wgoctopus_orch.models import ProvisionCleanupIntent, ProvisionHandoff, ProvisionJob
    from wgoctopus_orch.provision import ProvisionRunner

    _, probe, directory = lab
    path = shlex.quote(directory)
    key_dir = os.environ['ISSUE20_LAB_KEY_DIR']
    conn = await asyncssh.connect(
        '127.0.0.1', port=int(os.environ['ISSUE20_LAB_PORT']), username='root',
        client_keys=[key_dir + '/client_key'], known_hosts=key_dir + '/known_hosts',
        config=None, agent_path=None,
    )
    task = asyncio.create_task(SshExecutor(conn).run(
        f'printf ready > {path}/ready; '
        f'while test ! -f {path}/release; do sleep .05; done; printf old > {path}/old'
    ))
    await probe.run(f'printf retained > {path}/result')
    try:
        await wait_ready(probe, path)
        conn.abort()
        with pytest.raises((ProvisionError, asyncssh.Error, OSError)):
            await task

        _, engine = legacy_database
        factory = sessionmaker(bind=engine, expire_on_commit=False)

        def no_connection(*args, **kwargs):
            pytest.fail('unproven legacy operation must fail before SSH')

        assert (await probe.run(f'test ! -e {path}/old', check=False)).rc == 0
        runner = ProvisionRunner(factory, crypto, crypto, executor_factory=no_connection)
        job_id = runner.create_job(1, {'legacy_recovery_job_id': 20,
                                       'approved_host_fingerprint': 'approved'})
        await runner.run_job(job_id)
        assert (await probe.run(f'test ! -e {path}/old', check=False)).rc == 0
        with factory() as session:
            job = session.get(ProvisionJob, job_id)
            assert job.state == 'failed'
            assert 'no remote completion proof' in job.error
            assert job.preflight_no_effect is True
            assert session.get(ProvisionHandoff, 1).status == 'manual_action'
            assert session.get(ProvisionCleanupIntent, 1) is None
        await probe.run(f'touch {path}/release')
        for _ in range(100):
            if (await probe.run(f'test -f {path}/old', check=False)).rc == 0:
                break
            await asyncio.sleep(.05)
        else:
            pytest.fail('old command did not continue after disconnect')
        assert (await probe.run(f'cat {path}/result')).out == 'retained'
    finally:
        await probe.run(f'touch {path}/release')
        for _ in range(100):
            if (await probe.run(f'test -f {path}/old', check=False)).rc == 0:
                break
            await asyncio.sleep(.05)
        conn.close()
        await conn.wait_closed()


from test_issue14_legacy_upgrade import legacy_database  # noqa: F401

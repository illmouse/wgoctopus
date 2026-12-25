import asyncio
import base64
import inspect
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
    options = {'host': os.environ.get('ISSUE20_LAB_HOST', '127.0.0.1'), 'port': int(port), 'username': 'root',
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
async def test_remote_guard_rejects_non_private_lock_file(lab):
    one, two, directory = lab
    path = shlex.quote(directory)
    lockdir = directory + '/guard'
    await two.run(f'mkdir -m 700 {shlex.quote(lockdir)}; '
                  f': > {shlex.quote(lockdir + "/lock")}; '
                  f'chmod 644 {shlex.quote(lockdir + "/lock")}')
    with pytest.raises(ProvisionError, match='validation or mutation failed'):
        await run_guarded(one, ':', f'printf unsafe > {path}/result', directory=lockdir)
    assert (await two.run(f'test ! -e {path}/result', check=False)).rc == 0
    assert (await two.run(f'test ! -e {path}/guard/pending', check=False)).rc == 0


@pytest.mark.asyncio
async def test_remote_guard_rejects_fifo_lock_without_blocking(lab):
    one, two, directory = lab
    lockdir = directory + '/guard'
    await two.run(f'mkdir -m 700 {shlex.quote(lockdir)}; '
                  f'mkfifo -m 600 {shlex.quote(lockdir + "/lock")}')
    with pytest.raises(ProvisionError, match='validation or mutation failed'):
        await run_guarded(one, ':', ':', directory=lockdir)
    assert (await two.run(f'test -p {shlex.quote(lockdir + "/lock")}')).rc == 0
    assert (await two.run(f'test ! -e {shlex.quote(lockdir + "/pending")}', check=False)).rc == 0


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
        os.environ.get('ISSUE20_LAB_HOST', '127.0.0.1'), port=int(os.environ['ISSUE20_LAB_PORT']), username='root',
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
        os.environ.get('ISSUE20_LAB_HOST', '127.0.0.1'), port=int(os.environ['ISSUE20_LAB_PORT']), username='root',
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
            assert 'automated legacy recovery is unsupported' in job.error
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


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['validation', 'mutation'])
async def test_remote_durable_guard_covers_validation_and_mutation(lab, phase):
    from wgoctopus_orch import provision_durable_result

    one, two, directory = lab
    path = shlex.quote(directory)
    protocol = directory + '/protocol'
    await two.run(f'mkdir -m 700 {shlex.quote(protocol)}')
    source = base64.b64encode(inspect.getsource(provision_durable_result).encode()).decode()
    script = f"""
import base64, time
exec(base64.b64decode({source!r}))
def delay():
    open({(directory + '/ready')!r}, 'w').close()
    time.sleep(2)
def validate():
    if {phase!r} == 'validation': delay()
def mutate():
    if {phase!r} == 'mutation': delay()
    with open({(directory + '/effect')!r}, 'x') as output: output.write('once')
    return {{'created': True}}
print(execute({protocol!r}, {{'node': 'test-node', 'operation': 'test'}}, validate, mutate))
"""
    command = 'python3 -c ' + shlex.quote(script)
    try:
        task = asyncio.create_task(one.run(command))
        await wait_ready(two, path)
        concurrent = await two.run(command, check=False)
        assert concurrent.rc != 0
        assert 'guard is already held' in concurrent.err
        assert "'created': True" in (await task).out
        replay = await two.run(command)
        assert "'created': True" in replay.out
        assert (await two.run(f'cat {path}/effect')).out == 'once'
    finally:
        if not task.done():
            await task
        await two.run(
            f'rm -f {path}/effect {shlex.quote(protocol)}/lock '
            f'{shlex.quote(protocol)}/result; rmdir {shlex.quote(protocol)}'
        )


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['validation', 'mutation'])
async def test_remote_successor_uses_completed_predecessor_under_guard(lab, phase):
    from wgoctopus_orch import provision_durable_result

    one, two, directory = lab
    path = shlex.quote(directory)
    protocol = directory + '/protocol'
    await two.run(f'mkdir -m 700 {shlex.quote(protocol)}')
    source = base64.b64encode(inspect.getsource(provision_durable_result).encode()).decode()
    script = f"""
import base64, time
exec(base64.b64decode({source!r}))
previous = {{'node': 'test-node', 'credential': 'test-key', 'operation': 'previous', 'history_sha256': 'a' * 64}}
current = {{**previous, 'operation': 'next'}}
def check(result):
    if result != {{'done': True}}: raise DurableResultError('wrong result')
def delay():
    open({(directory + '/ready')!r}, 'w').close()
    time.sleep(2)
def validate():
    if {phase!r} == 'validation': delay()
def mutate():
    if {phase!r} == 'mutation': delay()
    with open({(directory + '/effect')!r}, 'x') as output: output.write('once')
    return {{'done': True}}
execute({protocol!r}, previous, lambda: None, lambda: {{'done': True}}, verify_result=check)
print(execute_after({protocol!r}, previous, current, check, validate, mutate, verify_result=check))
"""
    command = 'python3 -c ' + shlex.quote(script)
    try:
        task = asyncio.create_task(one.run(command))
        await wait_ready(two, path)
        concurrent = await two.run(command, check=False)
        assert concurrent.rc != 0
        assert 'guard is already held' in concurrent.err
        assert "'done': True" in (await task).out
        assert "'done': True" in (await two.run(command)).out
        assert (await two.run(f'cat {path}/effect')).out == 'once'
    finally:
        if not task.done():
            await task
        await two.run(
            f'rm -f {path}/effect {shlex.quote(protocol)}/lock '
            f'{shlex.quote(protocol)}/result {shlex.quote(protocol)}/successor '
            f'{shlex.quote(protocol)}/next/lock {shlex.quote(protocol)}/next/result; '
            f'rmdir {shlex.quote(protocol)}/next {shlex.quote(protocol)}'
        )


@pytest.mark.asyncio
async def test_remote_durable_file_result_survives_lost_reply(lab):
    from wgoctopus_orch import provision_durable_result

    _, probe, directory = lab
    path = shlex.quote(directory)
    protocol = directory + '/protocol'
    target = directory + '/target'
    await probe.run(f'mkdir -m 700 {shlex.quote(protocol)} {shlex.quote(target)}')
    source = base64.b64encode(inspect.getsource(provision_durable_result).encode()).decode()
    script = (
        "import base64; "
        f"exec(base64.b64decode({source!r})); "
        f"print(create_private_file({protocol!r}, {target!r}, 'value', b'contents', 'test-node'))"
    )
    command = 'python3 -c ' + shlex.quote(script)
    key_dir = os.environ['ISSUE20_LAB_KEY_DIR']
    conn = await asyncssh.connect(
        os.environ.get('ISSUE20_LAB_HOST', '127.0.0.1'),
        port=int(os.environ['ISSUE20_LAB_PORT']), username='root',
        client_keys=[key_dir + '/client_key'], known_hosts=key_dir + '/known_hosts',
        config=None, agent_path=None,
    )
    try:
        task = asyncio.create_task(SshExecutor(conn).run(
            f'{command}; printf ready > {path}/ready; sleep 2'
        ))
        await wait_ready(probe, path)
        conn.abort()
        with pytest.raises((ProvisionError, asyncssh.Error, OSError)):
            await task
        retry = await probe.run(command)
        assert "'created': True" in retry.out
        assert (await probe.run(f'cat {shlex.quote(target)}/value')).out == 'contents'
        await probe.run(f'printf changed > {shlex.quote(target)}/value')
        mismatch = await probe.run(command, check=False)
        assert mismatch.rc != 0
        assert 'no longer matches durable result' in mismatch.err
        assert (await probe.run(f'cat {shlex.quote(target)}/value')).out == 'changed'
    finally:
        conn.close()
        await conn.wait_closed()
        # The disconnected shell may outlive SSH; let its bounded sleep finish.
        await asyncio.sleep(2.2)
        await probe.run(
            f'rm -f {shlex.quote(target)}/value {shlex.quote(protocol)}/lock '
            f'{shlex.quote(protocol)}/result; '
            f'rmdir {shlex.quote(target)} {shlex.quote(protocol)}'
        )


@pytest.mark.asyncio
async def test_remote_durable_crash_leaves_pending_and_blocks_replay(lab):
    from wgoctopus_orch import provision_durable_result

    _, probe, directory = lab
    path = shlex.quote(directory)
    protocol = directory + '/protocol'
    await probe.run(f'mkdir -m 700 {shlex.quote(protocol)}')
    source = base64.b64encode(inspect.getsource(provision_durable_result).encode()).decode()
    script = f"""
import base64, os
exec(base64.b64decode({source!r}))
def validate():
    pass
def mutate():
    with open({(directory + '/effect')!r}, 'x') as output:
        output.write('once')
    os._exit(77)
execute({protocol!r}, {{'node': 'test-node', 'operation': 'crash-test'}}, validate, mutate)
"""
    command = 'python3 -c ' + shlex.quote(script)
    try:
        crashed = await probe.run(command, check=False)
        assert crashed.rc != 0
        assert (await probe.run(f'test -f {shlex.quote(protocol)}/pending')).rc == 0
        retry = await probe.run(command, check=False)
        assert retry.rc != 0
        assert 'unresolved operation; manual reconciliation required' in retry.err
        assert (await probe.run(f'cat {path}/effect')).out == 'once'
        assert (await probe.run(f'test -f {shlex.quote(protocol)}/pending')).rc == 0
    finally:
        await probe.run(
            f'rm -f {path}/effect {shlex.quote(protocol)}/pending '
            f'{shlex.quote(protocol)}/lock {shlex.quote(protocol)}/result; '
            f'rmdir {shlex.quote(protocol)}'
        )


from test_issue14_legacy_upgrade import legacy_database  # noqa: F401

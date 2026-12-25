import json
import multiprocessing
import os
import threading

import pytest

from wgoctopus_orch.provision_durable_result import DurableResultError, execute, execute_after

INTENT = {'node': 'node-1', 'operation': 'install', 'credential': 'fingerprint',
          'initial_state': 'absent', 'history_sha256': 'a' * 64}
NEXT_INTENT = {**INTENT, 'operation': 'configure'}


def _check_done(result):
    if result != {'done': True}:
        raise DurableResultError('predecessor outcome mismatch')


def test_successor_requires_completed_predecessor_and_matching_identity(tmp_path):
    def run(previous=INTENT, current=NEXT_INTENT):
        return execute_after(tmp_path, previous, current, _check_done,
                             lambda: None, lambda: {'done': True},
                             verify_result=_check_done)

    with pytest.raises(DurableResultError, match='no durable result'):
        run()
    assert not (tmp_path / 'pending').exists()
    assert not (tmp_path / 'successor').exists()
    execute(tmp_path, INTENT, lambda: None, lambda: {'done': True})
    for field in ('node', 'credential'):
        with pytest.raises(DurableResultError, match=f'{field} mismatch'):
            run(current={**NEXT_INTENT, field: 'other'})
    with pytest.raises(DurableResultError, match='history evidence mismatch'):
        run(current={**NEXT_INTENT, 'history_sha256': 'b' * 64})
    with pytest.raises(DurableResultError, match='intent mismatch'):
        run(previous={**INTENT, 'initial_state': 'other'})
    with pytest.raises(DurableResultError, match='predecessor outcome mismatch'):
        execute_after(tmp_path, INTENT, NEXT_INTENT,
                      lambda result: _check_done({'done': False}),
                      lambda: pytest.fail('validated'), lambda: pytest.fail('mutated'),
                      verify_result=_check_done)
    assert not (tmp_path / 'successor').exists()
    assert run() == {'done': True}
    assert run() == {'done': True}
    with pytest.raises(DurableResultError, match='successor intent mismatch'):
        run(current={**NEXT_INTENT, 'operation': 'other'})


@pytest.mark.parametrize('phase', ['validation', 'mutation'])
def test_successor_holds_predecessor_guard_across_validation_and_mutation(tmp_path, phase):
    execute(tmp_path, INTENT, lambda: None, lambda: {'done': True})
    entered, release = threading.Event(), threading.Event()
    errors = []

    def validate():
        if phase == 'validation':
            entered.set()
            assert release.wait(5)

    def mutate():
        if phase == 'mutation':
            entered.set()
            assert release.wait(5)
        return {'done': True}

    def worker():
        try:
            execute_after(tmp_path, INTENT, NEXT_INTENT, _check_done, validate,
                          mutate, verify_result=_check_done)
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    try:
        assert entered.wait(5)
        with pytest.raises(DurableResultError, match='guard is already held'):
            execute(tmp_path, INTENT, lambda: None, lambda: None)
        with pytest.raises(DurableResultError, match='guard is already held'):
            execute_after(tmp_path, INTENT, NEXT_INTENT, _check_done,
                          lambda: None, lambda: None, verify_result=_check_done)
    finally:
        release.set()
        thread.join(5)
    assert not thread.is_alive()
    assert not errors


def _crash_successor(directory):
    execute_after(directory, INTENT, NEXT_INTENT, _check_done, lambda: None,
                  lambda: os._exit(23), verify_result=_check_done)


def test_successor_crash_preserves_binding_and_refuses_retry(tmp_path):
    execute(tmp_path, INTENT, lambda: None, lambda: {'done': True})
    process = multiprocessing.Process(target=_crash_successor, args=(tmp_path,))
    process.start()
    process.join(5)
    assert process.exitcode == 23
    with pytest.raises(DurableResultError, match='unresolved operation'):
        execute_after(tmp_path, INTENT, NEXT_INTENT, _check_done,
                      lambda: pytest.fail('revalidated'),
                      lambda: pytest.fail('repeated'), verify_result=_check_done)
    with pytest.raises(DurableResultError, match='successor intent mismatch'):
        execute_after(tmp_path, INTENT, {**NEXT_INTENT, 'operation': 'other'},
                      _check_done, lambda: None, lambda: pytest.fail('mutated'),
                      verify_result=_check_done)


def test_lost_reply_returns_durable_result_without_repeating(tmp_path):
    calls = []
    result = execute(tmp_path, INTENT, lambda: calls.append('validate'),
                     lambda: calls.append('mutate') or {'installed': True})
    assert result == {'installed': True}
    assert execute(tmp_path, INTENT, lambda: pytest.fail('revalidated'),
                   lambda: pytest.fail('repeated')) == result
    assert calls == ['validate', 'mutate']
    with pytest.raises(DurableResultError, match='intent mismatch'):
        execute(tmp_path, {**INTENT, 'credential': 'other'}, lambda: None, lambda: None)


def test_fresh_result_is_verified_before_persisting_and_failure_blocks_retry(tmp_path):
    calls = []

    def verify(result):
        calls.append(('verify', result))
        raise DurableResultError('outcome not confirmed')

    with pytest.raises(DurableResultError, match='outcome not confirmed'):
        execute(tmp_path, INTENT, lambda: calls.append(('validate', None)),
                lambda: calls.append(('mutate', None)) or {'done': True},
                verify_result=verify)

    assert calls == [('validate', None), ('mutate', None), ('verify', {'done': True})]
    assert (tmp_path / 'pending').exists()
    assert not (tmp_path / 'result').exists()
    with pytest.raises(DurableResultError, match='unresolved operation'):
        execute(tmp_path, INTENT, lambda: pytest.fail('revalidated'),
                lambda: pytest.fail('mutated'), verify_result=verify)


@pytest.mark.parametrize('name', ['value', 'result'])
@pytest.mark.parametrize('alias', [False, True])
def test_private_file_rejects_protocol_target_directory_collision(tmp_path, name, alias):
    from wgoctopus_orch.provision_durable_result import create_private_file

    protocol = tmp_path / 'protocol'
    protocol.mkdir(mode=0o700)
    target = protocol / '..' / 'protocol' if alias else protocol
    with pytest.raises(DurableResultError, match='must be distinct'):
        create_private_file(protocol, target, name, b'contents', 'node-1')
    assert sorted(path.name for path in protocol.iterdir()) == []


def test_private_file_survives_restrictive_umask_and_replays(tmp_path):
    from wgoctopus_orch.provision_durable_result import create_private_file

    protocol, target = tmp_path / 'protocol', tmp_path / 'target'
    protocol.mkdir(mode=0o700)
    target.mkdir(mode=0o700)
    old_umask = os.umask(0o777)
    try:
        assert create_private_file(protocol, target, 'value', b'contents', 'node-1') == {'created': True}
        assert create_private_file(protocol, target, 'value', b'contents', 'node-1') == {'created': True}
    finally:
        os.umask(old_umask)
    assert (target / 'value').read_bytes() == b'contents'
    assert (target / 'value').stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('callback_name', ['validate', 'mutate'])
def test_async_callbacks_are_rejected_before_durable_operation_starts(tmp_path, callback_name):
    async def async_callback():
        return {'done': True}

    callbacks = {'validate': lambda: None, 'mutate': lambda: {'done': True}}
    callbacks[callback_name] = async_callback
    with pytest.raises(DurableResultError, match='callbacks must be synchronous'):
        execute(tmp_path, INTENT, callbacks['validate'], callbacks['mutate'])
    assert not (tmp_path / 'pending').exists()
    assert not (tmp_path / 'result').exists()


def test_execute_after_rejects_async_successor_callbacks(tmp_path):
    async def async_mutate():
        return {'done': True}

    with pytest.raises(DurableResultError, match='callbacks must be synchronous'):
        execute_after(tmp_path, INTENT, NEXT_INTENT, _check_done, lambda: None,
                      async_mutate, verify_result=_check_done)
    assert not (tmp_path / 'pending').exists()


def test_sync_predecessor_verifier_returning_awaitable_blocks_successor(tmp_path):
    async def deferred():
        return None

    calls = []

    def verifier(result):
        calls.append('verify')
        return deferred()

    execute(tmp_path, INTENT, lambda: None, lambda: {'done': True})
    with pytest.raises(DurableResultError, match='callbacks must be synchronous'):
        execute_after(tmp_path, INTENT, NEXT_INTENT, verifier,
                      lambda: calls.append('validate'), lambda: calls.append('mutate'),
                      verify_result=_check_done)
    assert calls == ['verify']
    assert not (tmp_path / 'next').exists()
    assert not (tmp_path / 'pending').exists()


@pytest.mark.parametrize('name', ['pending', 'result'])
def test_fifo_protocol_records_fail_without_blocking(tmp_path, name):
    os.mkfifo(tmp_path / name, 0o600)
    with pytest.raises(DurableResultError, match='untrusted protocol file'):
        execute(tmp_path, INTENT, lambda: None, lambda: None)
    assert (tmp_path / name).is_fifo()


def test_awaitable_result_and_internal_callbacks_are_rejected(tmp_path):
    async def deferred():
        return {'done': True}

    def returns_awaitable(*args):
        return deferred()

    execute(tmp_path, INTENT, lambda: None, lambda: {'done': True})
    with pytest.raises(DurableResultError, match='callbacks must be synchronous'):
        execute(tmp_path, INTENT, lambda: None, lambda: None, verify_result=returns_awaitable)
    with pytest.raises(DurableResultError, match='callbacks must be synchronous'):
        execute(tmp_path, INTENT, lambda: None, lambda: None, _on_result=returns_awaitable)


def test_awaitable_mutation_result_leaves_pending_marker(tmp_path):
    async def deferred():
        return {'done': True}

    with pytest.raises(DurableResultError, match='callbacks must be synchronous'):
        execute(tmp_path, INTENT, lambda: None, lambda: deferred())
    assert (tmp_path / 'pending').exists()
    assert not (tmp_path / 'result').exists()


def test_partial_mutation_fails_closed(tmp_path):
    def partial():
        (tmp_path / 'effect').write_text('partial')
        raise RuntimeError('lost connection')

    with pytest.raises(RuntimeError, match='lost connection'):
        execute(tmp_path, INTENT, lambda: None, partial)
    with pytest.raises(DurableResultError, match='unresolved'):
        execute(tmp_path, INTENT, lambda: None, lambda: pytest.fail('repeated'))
    assert (tmp_path / 'effect').read_text() == 'partial'


def test_concurrent_retry_cannot_enter_during_validation(tmp_path):
    entered = threading.Event()
    release = threading.Event()
    errors = []

    def validate():
        entered.set()
        assert release.wait(5)

    def worker():
        try:
            execute(tmp_path, INTENT, validate, lambda: 'done')
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    try:
        assert entered.wait(5)
        with pytest.raises(DurableResultError, match='already held'):
            execute(tmp_path, INTENT, lambda: None, lambda: pytest.fail('concurrent mutation'))
    finally:
        release.set()
        thread.join(5)
    assert not thread.is_alive()
    assert not errors
    assert execute(tmp_path, INTENT, lambda: None, lambda: None) == 'done'


def _crash(directory):
    execute(directory, INTENT, lambda: None, lambda: os._exit(23))


def test_process_crash_leaves_pending_across_restart(tmp_path):
    process = multiprocessing.Process(target=_crash, args=(tmp_path,))
    process.start()
    process.join(5)
    assert process.exitcode == 23
    with pytest.raises(DurableResultError, match='unresolved'):
        execute(tmp_path, INTENT, lambda: None, lambda: pytest.fail('repeated'))


def test_restart_after_result_persisted_before_pending_cleanup(tmp_path):
    intent = json.dumps(INTENT, sort_keys=True, separators=(',', ':')).encode()
    record = json.dumps({'intent': INTENT, 'result': {'installed': True}},
                        sort_keys=True, separators=(',', ':')).encode()
    (tmp_path / 'pending').write_bytes(intent)
    (tmp_path / 'result').write_bytes(record)
    assert execute(tmp_path, INTENT, lambda: pytest.fail('revalidated'),
                   lambda: pytest.fail('repeated')) == {'installed': True}
    assert not (tmp_path / 'pending').exists()


def test_pending_result_mismatch_does_not_clear_pending(tmp_path):
    (tmp_path / 'pending').write_text('{}')
    (tmp_path / 'result').write_text(json.dumps({'intent': INTENT, 'result': 'done'}))
    with pytest.raises(DurableResultError, match='unresolved'):
        execute(tmp_path, INTENT, lambda: pytest.fail('revalidated'),
                lambda: pytest.fail('repeated'))
    assert (tmp_path / 'pending').exists()


def test_corrupt_or_untrusted_result_fails_closed(tmp_path):
    (tmp_path / 'result').write_text('{')
    with pytest.raises(DurableResultError, match='invalid durable result'):
        execute(tmp_path, INTENT, lambda: None, lambda: pytest.fail('mutation'))


@pytest.mark.parametrize('name', ['lock', 'pending', 'result'])
def test_group_writable_protocol_files_fail_closed(tmp_path, name):
    path = tmp_path / name
    path.write_text('{}')
    path.chmod(0o660)
    with pytest.raises(DurableResultError, match='untrusted'):
        execute(tmp_path, INTENT, lambda: pytest.fail('validated'),
                lambda: pytest.fail('mutated'))

def test_private_file_operation_is_once_and_identity_bound(tmp_path):
    from wgoctopus_orch.provision_durable_result import create_private_file

    protocol = tmp_path / 'protocol'
    target = tmp_path / 'target'
    protocol.mkdir(mode=0o700)
    target.mkdir(mode=0o700)
    assert create_private_file(protocol, target, 'value', b'contents', 'node-1') == {'created': True}
    assert (target / 'value').read_bytes() == b'contents'
    assert (target / 'value').stat().st_mode & 0o777 == 0o600
    assert create_private_file(protocol, target, 'value', b'contents', 'node-1') == {'created': True}
    with pytest.raises(DurableResultError, match='intent mismatch'):
        create_private_file(protocol, target, 'value', b'contents', 'node-2')


def test_private_file_conflict_is_never_overwritten(tmp_path):
    from wgoctopus_orch.provision_durable_result import create_private_file

    protocol = tmp_path / 'protocol'
    target = tmp_path / 'target'
    protocol.mkdir(mode=0o700)
    target.mkdir(mode=0o700)
    (target / 'value').write_text('existing')
    with pytest.raises(DurableResultError, match='already exists'):
        create_private_file(protocol, target, 'value', b'new', 'node-1')
    assert (target / 'value').read_text() == 'existing'
    with pytest.raises(DurableResultError, match='unresolved'):
        create_private_file(protocol, target, 'value', b'new', 'node-1')


@pytest.mark.parametrize('change', ['missing', 'content', 'mode', 'symlink'])
def test_private_file_retry_rejects_changed_result(tmp_path, change):
    from wgoctopus_orch.provision_durable_result import create_private_file
    protocol = tmp_path / 'protocol'
    target = tmp_path / 'target'
    protocol.mkdir(mode=0o700)
    target.mkdir(mode=0o700)
    path = target / 'value'
    create_private_file(protocol, target, 'value', b'contents', 'node-1')
    if change == 'missing':
        path.unlink()
    elif change == 'content':
        path.write_bytes(b'changed!')
    elif change == 'mode':
        path.chmod(0o644)
    else:
        path.unlink()
        path.symlink_to(target / 'other')
    with pytest.raises(DurableResultError, match='no longer matches'):
        create_private_file(protocol, target, 'value', b'contents', 'node-1')
    if change == 'missing':
        assert not path.exists()


def test_private_file_retry_keeps_pending_when_result_no_longer_matches(tmp_path):
    from wgoctopus_orch.provision_durable_result import create_private_file
    protocol = tmp_path / 'protocol'
    target = tmp_path / 'target'
    protocol.mkdir(mode=0o700)
    target.mkdir(mode=0o700)
    create_private_file(protocol, target, 'value', b'contents', 'node-1')
    record = json.loads((protocol / 'result').read_text())
    (protocol / 'pending').write_text(json.dumps(record['intent'], sort_keys=True, separators=(',', ':')))
    (target / 'value').unlink()

    with pytest.raises(DurableResultError, match='no longer matches'):
        create_private_file(protocol, target, 'value', b'contents', 'node-1')
    assert (protocol / 'pending').exists()


@pytest.mark.parametrize('phase', ['before_guard', 'after_write'])
def test_private_file_rejects_replaced_target_directory(tmp_path, monkeypatch, phase):
    from wgoctopus_orch import provision_durable_result as durable

    protocol = tmp_path / 'protocol'
    target = tmp_path / 'target'
    old_target = tmp_path / 'old-target'
    protocol.mkdir(mode=0o700)
    target.mkdir(mode=0o700)

    def replace_target():
        target.rename(old_target)
        target.mkdir(mode=0o700)

    if phase == 'before_guard':
        execute = durable.execute

        def replaced_execute(*args, **kwargs):
            replace_target()
            return execute(*args, **kwargs)

        monkeypatch.setattr(durable, 'execute', replaced_execute)
    else:
        create = durable._create

        def replaced_create(directory_fd, name, data):
            create(directory_fd, name, data)
            if name == 'value':
                replace_target()

        monkeypatch.setattr(durable, '_create', replaced_create)

    with pytest.raises(durable.DurableResultError, match='target directory changed'):
        durable.create_private_file(protocol, target, 'value', b'contents', 'node-1')
    assert not (target / 'value').exists()
    assert (protocol / 'pending').exists()
    assert not (protocol / 'result').exists()
    assert (old_target / 'value').exists() is (phase == 'after_write')

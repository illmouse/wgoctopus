import json
import multiprocessing
import os
import threading

import pytest

from wgoctopus_orch.provision_durable_result import DurableResultError, execute

INTENT = {'node': 'node-1', 'operation': 'install', 'credential': 'fingerprint',
          'initial_state': 'absent'}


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

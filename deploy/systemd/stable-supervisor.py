#!/usr/bin/env python3
"""Run one stable agent under the shared lock; systemd owns the cgroup."""
import os
import signal
import sys
import time

from _inherited_lock_child import spawn
from local_supervisor import StableLock

STATE = '/var/lib/wgoctopus'
LAUNCHER = '/usr/local/libexec/wgoctopus/launch-agent.py'
GRACE = 5.0


def run(state=STATE, launcher=LAUNCHER):
    raise RuntimeError('stable startup disabled: unit cgroup descendant fencing is not implemented')
    stopping = False

    def request_stop(signum, frame):
        nonlocal stopping
        stopping = True

    old = {sig: signal.signal(sig, request_stop) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        with StableLock(state, update_lock_session=True) as lock:
            if stopping:
                return 0
            env = dict(os.environ, WGOCTOPUS_STATE_DIR=state)
            child = spawn(lock, [sys.executable, launcher], env=env,
                          expected_session=lock.session, start_new_session=True)
            # Keep the leader unreaped while signalling its group, preventing PGID reuse.
            def exited():
                return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None

            try:
                while not stopping and not exited():
                    time.sleep(0.1)
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                deadline = time.monotonic() + GRACE
                while not exited() and time.monotonic() < deadline:
                    time.sleep(0.1)
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                status = child.wait()
                return 0 if stopping else (status if status > 0 else 1)
            finally:
                if child.returncode is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait()
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)


def run_transactions(state, processes, checker, callback):
    """Run a transaction session with supplied fencing and trust authorities.

    The installed entrypoint does not call this experimental composition.
    """
    from command_supervisor import GenerationStateValidation, release_checker
    from generation_adapter import GenerationAdapter
    from transaction_supervisor import ManifestStore, Supervisor

    generations = os.path.join(state, 'generations')
    if checker is None:
        checker = release_checker(os.path.join(state, 'releases'))
    lock = processes.lock
    if not isinstance(lock, StableLock) or lock.directory != os.fspath(state) or not lock.update_lock_session:
        raise ValueError('processes must share the update lock session')
    adapter = GenerationAdapter(generations, checker)
    validation = GenerationStateValidation(generations, checker)
    processes.sync_candidate = adapter.sync
    supervisor = Supervisor(lock, ManifestStore(state), processes, adapter.prepare,
                            validation.validate_recovery)
    return supervisor.run(callback)


def main():
    try:
        return run()
    except (OSError, ValueError, RuntimeError) as exc:
        print(f'stable supervisor refused: {exc}', file=sys.stderr)
        return 78


if __name__ == '__main__':
    sys.exit(main())

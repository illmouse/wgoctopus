"""Cooperative update lock handoff."""
import os
import subprocess
from local_supervisor import StableLock

def spawn(lock, argv, *, env=None, expected_session=None, trial_fd=None, trial_nonce=None, **options):
    if type(lock) is not StableLock or not lock.update_lock_session:
        raise ValueError("shared update lock session required")
    if os.getpid() != lock.owner:
        raise RuntimeError("lock object cannot be used after fork")
    if any(key in options for key in ("pass_fds", "close_fds")):
        raise ValueError("descriptor inheritance is managed by handoff")
    if (trial_fd is None) != (trial_nonce is None):
        raise ValueError('trial descriptor and nonce must be supplied together')
    if trial_fd is not None and (type(trial_fd) is not int or trial_fd < 0 or
                                 not isinstance(trial_nonce, str) or not trial_nonce or
                                 len(trial_nonce) > 128 or any(c.isspace() for c in trial_nonce)):
        raise ValueError('invalid trial identity')
    with lock._session_guard:
        if lock.fd is None:
            raise RuntimeError("supervisor lock not held")
        if expected_session is not None and lock.session != expected_session:
            raise RuntimeError('supervisor lock session changed; fencing required')
        child_env = dict(os.environ if env is None else env)
        child_env["WGOCTOPUS_UPDATE_LOCK_FD"] = str(lock.fd)
        child_env["WGOCTOPUS_UPDATE_LOCK_DIR"] = lock.directory
        child_env.pop('WGOCTOPUS_TRIAL_FD', None)
        child_env.pop('WGOCTOPUS_TRIAL_NONCE', None)
        fds = (lock.fd,)
        if trial_fd is not None:
            if trial_fd == lock.fd:
                raise ValueError('trial and lock descriptors must differ')
            child_env['WGOCTOPUS_TRIAL_FD'] = str(trial_fd)
            child_env['WGOCTOPUS_TRIAL_NONCE'] = trial_nonce
            fds += (trial_fd,)
        return subprocess.Popen(argv, env=child_env, pass_fds=fds, close_fds=True, **options)

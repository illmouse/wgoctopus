import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from cryptography.fernet import Fernet

from wgoctopus_orch import db, fresh_init, ownership

playwright = pytest.importorskip('playwright.sync_api')


def unused_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_for(predicate, process, log, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail(f'orchestrator exited {process.returncode}: {log.read_text()}')
        result = predicate()
        if result:
            return result
        time.sleep(.1)
    pytest.fail(f'timed out waiting for lifecycle: {log.read_text()}')


def test_restore_restart_quarantine_release_readiness(tmp_path):
    backups = tmp_path / 'backups'
    backups.mkdir()
    snapshot = backups / 'synthetic.db'
    key = Fernet.generate_key()
    fresh_init._build(snapshot, key, db.migration_head())
    recovery_port, api_port = unused_port(), unused_port()
    while api_port == recovery_port:
        api_port = unused_port()
    recovery = f'http://127.0.0.1:{recovery_port}'
    normal = f'http://127.0.0.1:{api_port}'
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(WGOCTOPUS_DATABASE_URL=f'sqlite:///{tmp_path / "live.db"}',
               WGOCTOPUS_DATA_DIR=str(tmp_path), WGOCTOPUS_MASTER_KEY=key.decode(),
               WGOCTOPUS_RECOVERY_BACKUP_DIR=str(backups),
               WGOCTOPUS_RECOVERY_HOST='127.0.0.1', WGOCTOPUS_RECOVERY_PORT=str(recovery_port),
               WGOCTOPUS_API_HOST='127.0.0.1', WGOCTOPUS_API_PORT=str(api_port),
               WGOCTOPUS_RECONCILER_ENABLED='false', WGOCTOPUS_API_ALLOW_NO_AUTH='true',
               PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'))
    log = tmp_path / 'server.log'
    with log.open('w') as output:
        process = subprocess.Popen([sys.executable, '-m', 'wgoctopus_orch'], env=env,
                                   stdout=output, stderr=subprocess.STDOUT)
        try:
            def tokens():
                return re.findall(r'Recovery bearer token \(expires in \d+s\): (\S+)', log.read_text())

            def status(url):
                try:
                    return httpx.get(url, timeout=.5, trust_env=False).status_code
                except httpx.HTTPError:
                    return None

            wait_for(lambda: tokens() and status(recovery + '/readyz') == 503, process, log)
            first = tokens()[0]
            with playwright.sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                try:
                    page = browser.new_page()
                    page.goto(recovery + '/recovery')
                    page.locator('#token').fill(first)
                    page.get_by_role('button', name='Connect').click()
                    playwright.expect(page.locator('#operations')).to_be_visible()
                    page.locator('#backup').select_option(snapshot.name)
                    page.locator('#validate').click()
                    playwright.expect(page.locator('#message')).to_contain_text('Snapshot validated')
                    page.locator('#maintenance').check()
                    page.locator('#restore').click()
                    playwright.expect(page.locator('#message')).to_contain_text('Snapshot installed')
                    wait_for(lambda: len(tokens()) >= 2 and status(recovery + '/readyz') == 503,
                             process, log)
                    second = tokens()[1]
                    assert first != second
                    assert ownership.quarantined(tmp_path / 'live.db')
                    page.reload()
                    page.locator('#token').fill(first)
                    page.get_by_role('button', name='Connect').click()
                    playwright.expect(page.locator('#message')).to_contain_text('401')
                    page.locator('#token').fill(second)
                    page.get_by_role('button', name='Connect').click()
                    playwright.expect(page.locator('#server-status')).to_have_text('The database is quarantined.')
                    assert page.locator('#restore-section').is_hidden()
                    page.locator('#confirm-release').check()
                    page.locator('#release').click()
                    playwright.expect(page.locator('#message')).to_contain_text('Quarantine released')
                    wait_for(lambda: status(normal + '/readyz') == 200, process, log)
                    assert not ownership.quarantined(tmp_path / 'live.db')
                    assert status(recovery + '/readyz') is None
                finally:
                    browser.close()
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

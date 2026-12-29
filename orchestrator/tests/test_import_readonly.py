import os
import sqlite3
import pytest
from wgoctopus_orch.importer import import_source


def test_readonly_external_and_live_alias(tmp_path, monkeypatch):
    if os.geteuid() == 0:
        pytest.skip('requires unprivileged user')
    directory = tmp_path / 'external'
    directory.mkdir()
    source = directory / 'source.db'
    with sqlite3.connect(source) as conn:
        conn.execute('create table example (id integer)')
    source.chmod(0o444)
    directory.chmod(0o555)
    live = tmp_path / 'live.db'
    with sqlite3.connect(live):
        pass
    url = 'sqlite:///' + str(live)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    try:
        with import_source(source, live_url=url) as conn:
            assert conn.execute('select count(*) from example').fetchone() == (0,)
        assert not (directory / 'source.db.maintenance.lock').exists()
        alias = tmp_path / 'alias'
        alias.symlink_to(live)
        for path in (live, alias):
            with pytest.raises(ValueError, match='live database'):
                with import_source(path, live_url=url):
                    pass
    finally:
        directory.chmod(0o755)

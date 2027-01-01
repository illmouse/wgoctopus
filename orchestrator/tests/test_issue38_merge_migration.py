from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine


@pytest.mark.parametrize("start", ["0039_request_instance", "0040_revision_quarantine"])
def test_merge_preserves_data_and_repeated_upgrade(tmp_path, start):
    root = Path(__file__).resolve().parents[1]
    url = f"sqlite:///{tmp_path / 'merge.db'}"
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["wgoctopus_explicit_url"] = True
    command.upgrade(cfg, start)
    engine = create_engine(url)
    try:
        with engine.begin() as conn:
            conn.exec_driver_sql("INSERT INTO user_requests (id, type, status, tg_id, requested_at, notification_refs) VALUES (1, 'limit', 'pending', 42, CURRENT_TIMESTAMP, '[]')")
            conn.exec_driver_sql("INSERT INTO nodes (id, name, ssh_host, ssh_port, ssh_user, agent_port, agent_token_enc, mgmt_mode, enabled, pinned, created_at) VALUES (1, 'node', 'localhost', 22, 'root', 7070, 'token', 'direct', 1, 0, CURRENT_TIMESTAMP)")
            conn.exec_driver_sql("INSERT INTO node_observed (node_id, state, healthy) VALUES (1, 'IN_SYNC', 1)")
        command.upgrade(cfg, "head")
        command.upgrade(cfg, "head")
        command.downgrade(cfg, "0039_execution_records")
        command.upgrade(cfg, "head")
        with engine.connect() as conn:
            assert conn.exec_driver_sql("SELECT tg_id, instance_id FROM user_requests").one() == (42, None)
            assert conn.exec_driver_sql("SELECT node_id, quarantine_node_revision FROM node_observed").one() == (1, None)
            assert conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one() == "0041_merge_request_quarantine"
    finally:
        engine.dispose()

import json
from pathlib import Path

from alembic import command
from alembic.config import Config

from wgoctopus_orch.db import make_engine, upgrade_to_head


def test_upgrade_backfills_revision_quarantine(tmp_path):
    root = Path(__file__).resolve().parents[1]
    url = f"sqlite:///{tmp_path / 'upgrade.db'}"
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    cfg.attributes["wgoctopus_explicit_url"] = True
    command.upgrade(cfg, "0039_execution_records")
    engine = make_engine(url)
    try:
        with engine.begin() as conn:
            for ident, state in (
                (1, "BLOCKED_REVISION_AHEAD"),
                (2, "BLOCKED_REVISION_AHEAD"),
                (3, "IN_SYNC"),
                (4, "IN_SYNC"),
                (5, "IN_SYNC"),
            ):
                conn.exec_driver_sql(
                    "INSERT INTO nodes (id, name, ssh_host, ssh_port, ssh_user, agent_port, agent_token_enc, "
                    "mgmt_mode, enabled, pinned, created_at) VALUES (?, ?, ?, 22, ?, 7070, ?, ?, 1, 0, CURRENT_TIMESTAMP)",
                    (ident, f"node-{ident}", "localhost", "root", "token", "direct"),
                )
                conn.exec_driver_sql(
                    "INSERT INTO node_observed (node_id, state, healthy) VALUES (?, ?, 0)",
                    (ident, state),
                )
            conn.exec_driver_sql(
                "INSERT INTO events (kind, subject, ts, data) VALUES (?, ?, CURRENT_TIMESTAMP, ?)",
                [("reconcile.error", str(ident),
                  json.dumps({"error_kind": "revision_ahead", "node_revision": revision}))
                 for ident, revision in ((1, 12), (4, 17))],
            )
        with engine.begin() as conn:
            conn.exec_driver_sql(
                "INSERT INTO events (kind, subject, ts, data) VALUES (?, ?, CURRENT_TIMESTAMP, ?)",
                ("node.blocked", "5", json.dumps({"kind": "BLOCKED_REVISION_AHEAD"})),
            )
        upgrade_to_head(url)
        with engine.connect() as conn:
            assert conn.exec_driver_sql(
                "SELECT node_id, quarantine_node_revision FROM node_observed ORDER BY node_id"
            ).all() == [(1, 12), (2, 0), (3, None), (4, 17), (5, 0)]
        # Simulate the durable part of the release transaction and then a
        # newer ahead event on a different node. IDs, not timestamps, order them.
        with engine.begin() as conn:
            conn.exec_driver_sql(
                "INSERT INTO events (kind, subject, ts, data) VALUES (?, ?, CURRENT_TIMESTAMP, ?)",
                [("node.revision_quarantine_released", "1", "{}"),
                 ("node.revision_quarantine_released", "4", "{}"),
                 ("reconcile.error", "4", json.dumps({"error_kind": "revision_ahead", "node_revision": 19}))],
            )
            conn.exec_driver_sql("UPDATE node_observed SET quarantine_node_revision = NULL, state = NULL WHERE node_id = 1")
            conn.exec_driver_sql("UPDATE node_observed SET quarantine_node_revision = 19 WHERE node_id = 4")
        command.downgrade(cfg, "0039_execution_records")
        upgrade_to_head(url)
        with engine.connect() as conn:
            assert conn.exec_driver_sql(
                "SELECT node_id, quarantine_node_revision FROM node_observed ORDER BY node_id"
            ).all() == [(1, None), (2, 0), (3, None), (4, 19), (5, 0)]
    finally:
        engine.dispose()

from pathlib import Path

import sqlalchemy as sa
from alembic import command
from alembic.config import Config


def test_0025_does_not_wipe_node_children(tmp_path):
    url = f"sqlite:///{tmp_path / 'm.db'}"
    here = Path(__file__).resolve().parents[1]
    cfg = Config(str(here / "alembic.ini"))
    cfg.set_main_option("script_location", str(here / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "0024_api_tokens")
    eng = sa.create_engine(url)
    with eng.begin() as c:
        c.exec_driver_sql("INSERT INTO nodes (id,name,agent_token_enc,ssh_host,ssh_port,ssh_user,mgmt_mode,agent_port,enabled,created_at,kind,protected,pinned) "
                          "VALUES (1,'n','x','h',22,'root','ssh',9000,1,'2026-01-01','node',0,0)")
        c.exec_driver_sql("INSERT INTO node_revisions (node_id,desired_revision,updated_at) VALUES (1,4,'2026-01-01')")
    eng.dispose()
    command.upgrade(cfg, "head")
    with sa.create_engine(url).connect() as c:
        assert c.exec_driver_sql("SELECT desired_revision FROM node_revisions").scalar() == 4

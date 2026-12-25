from concurrent.futures import ThreadPoolExecutor
import os
import subprocess
import sys
from threading import Event
import time
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text

from wgoctopus_orch.node_fence import (
    FenceBusy, acquire_node_fence, begin_node_fence_transaction, renew_node_fence,
    verify_node_fence,
)


@pytest.fixture
def fence_db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'fence.db'}", connect_args={"timeout": 10})
    with engine.begin() as connection:
        connection.execute(text("""
            CREATE TABLE node_operation_fence (
                node_id VARCHAR(255) PRIMARY KEY,
                generation BIGINT NOT NULL,
                owner VARCHAR(36),
                expires_at DATETIME
            )
        """))
    yield engine
    engine.dispose()


def owner():
    return str(uuid4())


def test_concurrent_acquisition_has_exactly_one_winner(fence_db):
    def acquire():
        try:
            return acquire_node_fence(fence_db, "node-a", owner(), 60)
        except Exception as exc:
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(acquire) for _ in range(2)]
    results = [future.result() for future in futures]
    assert sum(not isinstance(result, Exception) for result in results) == 1
    assert sum(isinstance(result, FenceBusy) for result in results) == 1


def test_independent_processes_cannot_acquire_same_live_fence(fence_db):
    script = """
import sys
from uuid import uuid4
from sqlalchemy import create_engine
from wgoctopus_orch.node_fence import acquire_node_fence, FenceBusy
engine = create_engine(sys.argv[1], connect_args={"timeout": 10})
print("ready", flush=True)
sys.stdin.readline()
try:
    fence = acquire_node_fence(engine, "process-node", str(uuid4()), 60)
    print(f"acquired:{fence.generation}")
except FenceBusy:
    print("busy")
finally:
    engine.dispose()
"""
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(fence_db.url)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for _ in range(2)
    ]
    try:
        assert [process.stdout.readline().strip() for process in processes] == ["ready", "ready"]
        for process in processes:
            process.stdin.write("\n")
            process.stdin.flush()
        results = [process.communicate(timeout=20) for process in processes]
        assert all(process.returncode == 0 for process in processes), results
        assert sorted(stdout.strip() for stdout, _ in results) == ["acquired:1", "busy"]
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.communicate()


def test_expired_reacquisition_increments_generation_and_rejects_stale(fence_db):
    first = acquire_node_fence(fence_db, "node-a", owner(), 1)
    with fence_db.begin() as connection:
        connection.execute(text(
            "UPDATE node_operation_fence SET expires_at=datetime('now','-1 second') WHERE node_id='node-a'"
        ))
    second = acquire_node_fence(fence_db, "node-a", owner(), 60)
    assert second.generation == first.generation + 1
    with fence_db.connect() as connection:
        begin_node_fence_transaction(connection)
        assert not verify_node_fence(connection, first)
        assert verify_node_fence(connection, second)


def test_renewal_keeps_generation_and_rejects_expired_or_replaced_owner(fence_db):
    first = acquire_node_fence(fence_db, "node-a", owner(), 10)
    renewed = renew_node_fence(fence_db, first, 60)
    assert renewed.generation == first.generation
    assert renewed.owner == first.owner
    assert renewed.expires_at > first.expires_at
    with fence_db.begin() as connection:
        connection.execute(text(
            "UPDATE node_operation_fence SET expires_at=CURRENT_TIMESTAMP WHERE node_id='node-a'"
        ))
    with pytest.raises(FenceBusy):
        renew_node_fence(fence_db, renewed)
    second = acquire_node_fence(fence_db, "node-a", owner())
    with pytest.raises(FenceBusy):
        renew_node_fence(fence_db, renewed)
    with fence_db.connect() as connection:
        begin_node_fence_transaction(connection)
        assert verify_node_fence(connection, second)


@pytest.mark.parametrize("lease", [0, -1, 86401, 1.5, True])
def test_renewal_rejects_invalid_lease_lengths(fence_db, lease):
    fence = acquire_node_fence(fence_db, "node-a", owner())
    with pytest.raises(ValueError):
        renew_node_fence(fence_db, fence, lease)


@pytest.mark.skipif(not os.getenv("WGOCTOPUS_TEST_POSTGRES_URL"), reason="disposable PostgreSQL URL not configured")
def test_postgres_renewal_cannot_revive_lease_after_waiting_for_lock():
    node = f"renew-wait-{uuid4().hex}"
    engine = create_engine(
        os.environ["WGOCTOPUS_TEST_POSTGRES_URL"],
        connect_args={"application_name": node},
    )
    try:
        fence = acquire_node_fence(engine, node, owner(), 1)
        with engine.connect() as blocker:
            blocker.begin()
            blocker.execute(text(
                "SELECT node_id FROM node_operation_fence WHERE node_id=:node FOR UPDATE"
            ), {"node": node}).first()
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(renew_node_fence, engine, fence, 60)
                try:
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        with engine.connect() as observer:
                            waiting = observer.execute(text("""
                                SELECT EXISTS (
                                    SELECT 1 FROM pg_stat_activity
                                    WHERE application_name=:name AND wait_event_type='Lock'
                                )
                            """), {"name": node}).scalar_one()
                        if waiting:
                            break
                        time.sleep(0.05)
                    assert waiting, "renewal never waited for the fence row lock"
                    time.sleep(1.2)
                finally:
                    blocker.commit()
                with pytest.raises(FenceBusy):
                    future.result(timeout=10)
        replacement = acquire_node_fence(engine, node, owner(), 60)
        assert replacement.generation == fence.generation + 1
        with pytest.raises(FenceBusy):
            renew_node_fence(engine, fence, 60)
    finally:
        with engine.begin() as connection:
            connection.execute(text("DELETE FROM node_operation_fence WHERE node_id=:node"), {"node": node})
        engine.dispose()


def test_nodes_have_independent_fence_rows(fence_db):
    first = acquire_node_fence(fence_db, "node-a", owner())
    second = acquire_node_fence(fence_db, "node-b", owner())
    assert first.generation == second.generation == 1
    with pytest.raises(FenceBusy):
        acquire_node_fence(fence_db, "node-a", owner())
    with fence_db.connect() as connection:
        assert connection.execute(text(
            "SELECT owner FROM node_operation_fence WHERE node_id='node-b'"
        )).scalar_one() == second.owner

def test_missing_fence_schema_fails_closed(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'missing-fence.db'}")
    try:
        with pytest.raises(Exception, match="node_operation_fence"):
            acquire_node_fence(engine, "node-a", owner())
    finally:
        engine.dispose()


@pytest.mark.parametrize("lease", [0, -1, 86401, 1.5, True])
def test_invalid_lease_lengths_fail_closed(fence_db, lease):
    with pytest.raises(ValueError):
        acquire_node_fence(fence_db, "node-a", owner(), lease)


def test_expiry_equal_to_database_now_is_acquirable(fence_db):
    fence = acquire_node_fence(fence_db, "node-a", owner())
    with fence_db.begin() as connection:
        connection.execute(text(
            "UPDATE node_operation_fence SET expires_at=CURRENT_TIMESTAMP WHERE node_id='node-a'"
        ))
    second = acquire_node_fence(fence_db, "node-a", owner())
    assert second.generation == fence.generation + 1
    assert fence.expires_at.tzinfo is not None


def test_verification_requires_protected_immediate_transaction(fence_db):
    fence = acquire_node_fence(fence_db, "node-a", owner())
    with fence_db.connect() as connection:
        with pytest.raises(RuntimeError, match="open transaction"):
            verify_node_fence(connection, fence)
        connection.begin()
        with pytest.raises(RuntimeError, match="BEGIN IMMEDIATE"):
            verify_node_fence(connection, fence)
        connection.rollback()
    with fence_db.connect() as connection:
        begin_node_fence_transaction(connection)
        assert verify_node_fence(connection, fence)
        connection.rollback()


@pytest.mark.skipif(not os.getenv("WGOCTOPUS_TEST_POSTGRES_URL"), reason="disposable PostgreSQL URL not configured")
def test_postgres_verification_checks_expiry_after_row_lock():
    engine = create_engine(os.environ["WGOCTOPUS_TEST_POSTGRES_URL"])
    fence = acquire_node_fence(engine, "wait-crosses-expiry", owner(), 1)
    with engine.connect() as blocker, engine.connect() as verifier:
        blocker.begin()
        blocker.execute(text(
            "SELECT node_id FROM node_operation_fence WHERE node_id=:node FOR UPDATE"
        ), {"node": fence.node_id}).first()
        outcome = []
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(lambda: (
                begin_node_fence_transaction(verifier),
                outcome.append(verify_node_fence(verifier, fence)),
            ))
            time.sleep(1.2)
            blocker.commit()
            future.result(timeout=10)
        assert outcome == [False]
        verifier.rollback()
    engine.dispose()


@pytest.mark.skipif(not os.getenv("WGOCTOPUS_TEST_POSTGRES_URL"), reason="disposable PostgreSQL URL not configured")
def test_postgres_exclusive_lock_blocks_insert_until_empty_table_drop():
    engine = create_engine(os.environ["WGOCTOPUS_TEST_POSTGRES_URL"])
    schema = f"node_fence_test_{uuid4().hex}"
    with engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        connection.execute(text(
            f'CREATE TABLE "{schema}".node_operation_fence '
            "(node_id VARCHAR(255) PRIMARY KEY, generation BIGINT NOT NULL, "
            "owner VARCHAR(36), expires_at TIMESTAMPTZ)"
        ))
    scoped_engine = create_engine(
        os.environ["WGOCTOPUS_TEST_POSTGRES_URL"],
        connect_args={"options": f"-csearch_path={schema}"},
    )

    locked = Event()
    release = Event()
    acquiring = Event()

    def downgrade():
        with engine.connect() as connection:
            transaction = connection.begin()
            connection.exec_driver_sql(f'SET LOCAL search_path TO "{schema}"')
            connection.execute(text(
                "LOCK TABLE node_operation_fence IN ACCESS EXCLUSIVE MODE"
            ))
            assert connection.execute(text(
                "SELECT 1 FROM node_operation_fence LIMIT 1"
            )).first() is None
            locked.set()
            assert release.wait(10)
            connection.execute(text("DROP TABLE node_operation_fence"))
            transaction.commit()

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            drop_future = pool.submit(downgrade)
            assert locked.wait(10)

            def insert():
                acquiring.set()
                return acquire_node_fence(scoped_engine, "racer", owner())

            insert_future = pool.submit(insert)
            assert acquiring.wait(10)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                with engine.connect() as observer:
                    waiting = observer.execute(text("""
                        SELECT EXISTS (
                            SELECT 1 FROM pg_stat_activity
                            WHERE datname=current_database()
                              AND query ILIKE '%INSERT INTO node_operation_fence%'
                              AND wait_event_type='Lock'
                        )
                    """)).scalar_one()
                if waiting:
                    break
                time.sleep(0.01)
            assert waiting, "acquisition never reached the ACCESS EXCLUSIVE lock"
            release.set()
            drop_future.result(timeout=10)
            with pytest.raises(Exception, match="node_operation_fence"):
                insert_future.result(timeout=10)
    finally:
        release.set()
        with engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        scoped_engine.dispose()
        engine.dispose()


def test_real_migration_upgrade_and_downgrade_preserve_generation_history(tmp_path):
    from alembic import command
    from alembic.config import Config

    url = f"sqlite:///{tmp_path / 'migration.db'}"
    config = Config("alembic.ini")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "0040_network_mutation_intent")
    command.upgrade(config, "0041_node_operation_fence")
    migration_engine = create_engine(url)
    with migration_engine.begin() as connection:
        connection.execute(text(
            "INSERT INTO node_operation_fence(node_id,generation,owner,expires_at) "
            "VALUES ('history',7,NULL,NULL)"
        ))
    with pytest.raises(RuntimeError, match="generation history"):
        command.downgrade(config, "0040_network_mutation_intent")
    with migration_engine.connect() as connection:
        assert connection.execute(text(
            "SELECT generation FROM node_operation_fence WHERE node_id='history'"
        )).scalar_one() == 7
    with migration_engine.begin() as connection:
        connection.execute(text("DELETE FROM node_operation_fence"))
    command.downgrade(config, "0040_network_mutation_intent")
    migration_engine.dispose()


def test_job_fence_migration_preserves_existing_jobs_and_refuses_identity_loss(tmp_path):
    from alembic import command
    from alembic.config import Config

    url = f"sqlite:///{tmp_path / 'job-fence-migration.db'}"
    config = Config("alembic.ini")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "0041_node_operation_fence")
    engine = create_engine(url)
    with engine.begin() as connection:
        connection.execute(text(
            "INSERT INTO provision_jobs (id,node_id,state,options,created_at) "
            "VALUES (1,1,'queued','{}',CURRENT_TIMESTAMP)"
        ))
    command.upgrade(config, "0042_provision_job_fence")
    with engine.begin() as connection:
        row = connection.execute(text(
            "SELECT state,fence_owner,fence_generation FROM provision_jobs WHERE id=1"
        )).one()
        assert tuple(row) == ("queued", None, None)
        connection.execute(text(
            "UPDATE provision_jobs SET fence_owner=:owner,fence_generation=3 WHERE id=1"
        ), {"owner": owner()})
    with pytest.raises(RuntimeError, match="fence identity"):
        command.downgrade(config, "0041_node_operation_fence")
    with engine.begin() as connection:
        assert connection.execute(text(
            "SELECT fence_generation FROM provision_jobs WHERE id=1"
        )).scalar_one() == 3
        connection.execute(text(
            "UPDATE provision_jobs SET fence_owner=NULL,fence_generation=NULL WHERE id=1"
        ))
    command.downgrade(config, "0041_node_operation_fence")
    engine.dispose()


@pytest.mark.skipif(not os.getenv("WGOCTOPUS_TEST_POSTGRES_URL"), reason="disposable PostgreSQL URL not configured")
def test_postgres_job_fence_migration_refuses_identity_loss():
    from alembic import command
    from alembic.config import Config
    from sqlalchemy.engine import make_url
    from sqlalchemy.orm import Session
    from wgoctopus_orch.models import Node

    url = os.environ["WGOCTOPUS_TEST_POSTGRES_URL"]
    admin = create_engine(url)
    schema = f"job_fence_migration_{uuid4().hex}"
    with admin.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    scoped_url = make_url(url).update_query_dict({"options": f"-csearch_path={schema}"})
    engine = create_engine(scoped_url)
    config = Config("alembic.ini")
    config.set_main_option("sqlalchemy.url", scoped_url.render_as_string(hide_password=False).replace("%", "%%"))
    try:
        command.upgrade(config, "0041_node_operation_fence")
        with Session(engine) as session, session.begin():
            session.add(Node(id=1, name="migration-test", ssh_host="localhost",
                             ssh_user="root", mgmt_mode="ssh", agent_token_enc="test"))
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO provision_jobs (id,node_id,state,options,created_at) "
                "VALUES (1,1,'queued','{}',CURRENT_TIMESTAMP)"
            ))
        command.upgrade(config, "0042_provision_job_fence")
        with engine.begin() as connection:
            assert tuple(connection.execute(text(
                "SELECT state,fence_owner,fence_generation FROM provision_jobs WHERE id=1"
            )).one()) == ("queued", None, None)
            connection.execute(text(
                "UPDATE provision_jobs SET fence_owner=:owner,fence_generation=3 WHERE id=1"
            ), {"owner": owner()})
        with pytest.raises(RuntimeError, match="fence identity"):
            command.downgrade(config, "0041_node_operation_fence")
        with engine.begin() as connection:
            assert connection.execute(text(
                "SELECT fence_generation FROM provision_jobs WHERE id=1"
            )).scalar_one() == 3
            connection.execute(text(
                "UPDATE provision_jobs SET fence_owner=NULL,fence_generation=NULL WHERE id=1"
            ))
        command.downgrade(config, "0041_node_operation_fence")
    finally:
        engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        admin.dispose()

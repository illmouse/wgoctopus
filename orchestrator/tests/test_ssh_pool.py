"""Persistent SSH connection manager: reuse, backoff, hung-connection handling."""

import asyncio
from types import SimpleNamespace

import asyncssh
import httpx
import pytest
from cryptography.fernet import Fernet
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import ssh_pool as ssh_pool_module
from wgoctopus_orch.agent_client import AgentClient
from wgoctopus_orch.config import Settings
from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.health import HealthChecker
from wgoctopus_orch.metrics import render_metrics
from wgoctopus_orch.models import Event, NodeObserved
from wgoctopus_orch.reconciler import NodeState, Reconciler
from wgoctopus_orch.service import create_node
from wgoctopus_orch.ssh_pool import SshBackoffError, SshPool
from wgoctopus_orch.transport import SshTunnelTransport

CRYPTO = Crypto(Fernet.generate_key())


class FakeListener:
    def __init__(self, port):
        self.port, self.closed = port, False

    def get_port(self):
        return self.port

    def close(self):
        self.closed = True


class FakeWriter:
    def close(self):
        pass


class FakeConn:
    """Stands in for asyncssh's connection; forwards straight to the fake agent."""

    def __init__(self, agent_port):
        self.agent_port, self.closed, self.aborted = agent_port, False, False
        self.probe = "ok"  # ok | hang | refuse | lost
        self.probes = 0
        self.listener = None

    def is_closed(self):
        return self.closed

    def close(self):
        self.closed = True

    def abort(self):
        self.closed = self.aborted = True

    async def wait_closed(self):
        return None

    async def forward_local_port(self, *_args):
        self.listener = FakeListener(self.agent_port)
        return self.listener

    async def open_connection(self, host, port):
        self.probes += 1
        if self.probe == "hang":
            await asyncio.sleep(60)
        if self.probe == "refuse":
            raise asyncssh.ChannelOpenError(2, "refused")
        if self.probe == "lost":
            raise asyncssh.ConnectionLost("gone")
        return None, FakeWriter()


@pytest.fixture
def clock():
    return SimpleNamespace(now=1000.0)


@pytest.fixture
def dialer(monkeypatch):
    state = SimpleNamespace(calls=0, conns=[], error=None, agent_port=0)

    async def connect(*args, **kwargs):
        state.calls += 1
        state.kwargs = kwargs
        if state.error:
            raise state.error
        conn = FakeConn(state.agent_port)
        state.conns.append(conn)
        return conn

    monkeypatch.setattr(asyncssh, "connect", connect)
    return state


@pytest.fixture
def setup(tmp_path, clock, dialer, fake_agent_factory):
    async def build(**settings_kw):
        agent, = await fake_agent_factory()
        dialer.agent_port = agent.port
        key_file = tmp_path / "id"
        key_file.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key())
        settings = Settings(ssh_key_file=str(key_file), ssh_known_hosts=str(tmp_path / "kh"), ssh_tofu=True,
                            ssh_connect_timeout=.3, agent_request_timeout=3.0, **settings_kw)
        pool = SshPool(settings, CRYPTO, clock=lambda: clock.now, wall=lambda: clock.now + 5000,
                       random_fn=lambda: .5)
        transport = SshTunnelTransport(settings, crypto=CRYPTO, pool=pool)
        node = SimpleNamespace(id=1, ssh_host="h", ssh_port=22, ssh_user="u", agent_port=agent.port,
                               agent_token_enc=CRYPTO.encrypt(agent.token))
        return SimpleNamespace(agent=agent, pool=pool, transport=transport, node=node, settings=settings)
    return build


async def healthz(env, timeout=3.0):
    async with env.transport.open(env.node) as conn:
        return await AgentClient(conn, timeout=timeout).healthz()


@pytest.mark.asyncio
async def test_sequential_and_concurrent_operations_share_one_connection(setup, dialer):
    env = await setup()
    assert await healthz(env) == "ok"
    assert await healthz(env) == "ok"
    assert set(await asyncio.gather(*(healthz(env) for _ in range(10)))) == {"ok"}
    assert dialer.calls == 1
    assert dialer.kwargs["keepalive_interval"] == 15 and dialer.kwargs["keepalive_count_max"] == 2
    state = env.pool.snapshot()[1]
    assert state.state == "connected" and state.reconnect_count == 0 and state.last_ok_at
    await env.transport.close()
    assert dialer.conns[0].closed and dialer.conns[0].listener.closed


@pytest.mark.asyncio
async def test_concurrent_first_use_waits_for_single_connect(setup, dialer):
    env = await setup()
    assert set(await asyncio.gather(*(healthz(env) for _ in range(8)))) == {"ok"}
    assert dialer.calls == 1
    await env.transport.close()


@pytest.mark.asyncio
async def test_reconnect_after_connection_drops(setup, dialer):
    env = await setup()
    await healthz(env)
    dialer.conns[0].closed = True
    assert env.pool.snapshot()[1].state == "down"
    await healthz(env)
    assert dialer.calls == 2
    state = env.pool.snapshot()[1]
    assert state.state == "connected" and state.reconnect_count == 1
    await env.transport.close()


@pytest.mark.asyncio
async def test_failed_connect_backs_off_then_retries_after_expiry(setup, dialer, clock):
    env = await setup()
    dialer.error = OSError("refused")
    with pytest.raises(OSError, match="refused"):
        await healthz(env)
    assert dialer.calls == 1
    for _ in range(3):  # fail fast, no dialing
        with pytest.raises(SshBackoffError) as info:
            await healthz(env)
        assert 0 < info.value.remaining <= 5
    assert isinstance(info.value, OSError) and dialer.calls == 1
    assert env.pool.snapshot()[1].state == "backoff"
    clock.now += 5.1
    assert env.pool.snapshot()[1].state == "down"
    with pytest.raises(OSError, match="refused"):  # second dial, backoff doubles to 10s
        await healthz(env)
    assert dialer.calls == 2
    clock.now += 9
    with pytest.raises(SshBackoffError):
        await healthz(env)
    clock.now += 2
    dialer.error = None
    assert await healthz(env) == "ok"
    state = env.pool.snapshot()[1]
    assert state.state == "connected" and state.consecutive_failures == 0
    assert state.connect_failures_total == 2 and state.last_error is None
    await env.transport.close()


@pytest.mark.asyncio
async def test_backoff_is_capped_and_resets_when_parameters_change(setup, dialer, clock):
    env = await setup()
    dialer.error = OSError("refused")
    for _ in range(12):
        clock.now += 1000
        with pytest.raises(OSError):
            await healthz(env)
    assert env.pool._state(1).backoff_until - clock.now == 300
    env.node.ssh_host = "elsewhere"  # new parameters: retry immediately
    calls = dialer.calls
    with pytest.raises(OSError):
        await healthz(env)
    assert dialer.calls == calls + 1


@pytest.mark.asyncio
async def test_hung_connection_is_torn_down_and_next_op_reconnects(setup, dialer):
    env = await setup()
    await healthz(env)
    first = dialer.conns[0]
    first.probe = "hang"
    env.agent.delay = 1
    with pytest.raises(httpx.TimeoutException):
        await healthz(env, timeout=.1)
    assert first.aborted and first.listener.closed
    assert env.pool.snapshot()[1].state == "down"
    assert env.pool.snapshot()[1].last_error == "liveness probe failed"
    env.agent.delay = 0
    assert await healthz(env) == "ok"
    assert dialer.calls == 2
    await env.transport.close()


@pytest.mark.asyncio
async def test_slow_or_stopped_agent_keeps_healthy_connection(setup, dialer):
    env = await setup()
    await healthz(env)
    dialer.conns[0].probe = "refuse"  # SSH answers, agent port refuses
    env.agent.delay = 1
    with pytest.raises(httpx.TimeoutException):
        await healthz(env, timeout=.1)
    env.agent.delay = 0
    await env.agent.stop()
    with pytest.raises(httpx.RequestError):
        await healthz(env)
    assert not dialer.conns[0].closed and dialer.calls == 1
    await env.transport.close()


@pytest.mark.asyncio
async def test_cancelled_operation_schedules_liveness_check(setup, dialer):
    env = await setup()
    await healthz(env)
    dialer.conns[0].probe = "lost"
    env.agent.delay = 1

    async def op():
        async with env.transport.open(env.node) as conn:
            await conn.request("GET", "/healthz", timeout=None)

    task = asyncio.create_task(op())
    await asyncio.sleep(.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(.1)
    assert dialer.conns[0].aborted
    await env.transport.close()


@pytest.mark.asyncio
async def test_watchdog_closes_dead_connection_and_keeps_live_one(setup, dialer):
    env = await setup()
    await healthz(env)
    await env.pool.watchdog_once()
    assert not dialer.conns[0].closed and dialer.conns[0].probes == 1
    dialer.conns[0].probe = "hang"
    await env.pool.watchdog_once()
    assert dialer.conns[0].aborted and env.pool.snapshot()[1].state == "down"
    await env.pool.watchdog_once()  # nothing left to probe
    await healthz(env)
    dialer.conns[1].closed = True  # closed behind our back
    await env.pool.watchdog_once()
    assert env.pool.snapshot()[1].last_error == "connection lost"
    await env.transport.close()


@pytest.mark.asyncio
async def test_watchdog_loop_runs_and_stops(setup, dialer):
    env = await setup(ssh_watchdog_interval=.05)
    await healthz(env)
    stop = asyncio.Event()
    task = asyncio.create_task(env.pool.run_watchdog(stop))
    await asyncio.sleep(.2)
    assert dialer.conns[0].probes >= 2
    stop.set()
    await task
    off = SshPool(Settings(ssh_watchdog_interval=0), CRYPTO)
    await off.run_watchdog(asyncio.Event())  # disabled: returns immediately
    await env.transport.close()


@pytest.mark.asyncio
async def test_watchdog_closes_connections_of_disabled_removed_and_pull_nodes(setup, dialer, session, crypto):
    env = await setup()
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    nodes = [create_node(session, name, "127.0.0.1", "u", agent_port=env.agent.port,
                         agent_token=env.agent.token, crypto=crypto) for name in ("a", "b", "c")]
    env.pool.crypto = env.transport.crypto = crypto
    for node in nodes:
        async with env.transport.open(node):
            pass
    assert dialer.calls == 3
    nodes[0].enabled = False
    nodes[1].mgmt_mode = "pull"
    session.commit()
    await env.pool.watchdog_once(factory)
    assert [conn.closed for conn in dialer.conns] == [True, True, False]
    assert set(env.pool.snapshot()) == {nodes[2].id}
    await env.transport.close()


@pytest.mark.asyncio
async def test_parameter_change_invalidates_connection(setup, dialer):
    env = await setup()
    await healthz(env)
    env.node.ssh_port = 2222
    await healthz(env)
    assert dialer.calls == 2 and dialer.conns[0].closed and not dialer.conns[1].closed
    env.node.ssh_password_enc = CRYPTO.encrypt("pw")  # credential change also reconnects
    await healthz(env)
    assert dialer.calls == 3
    await env.transport.close()


@pytest.mark.asyncio
async def test_close_node_and_thread_safe_request_close(setup, dialer):
    env = await setup()
    await healthz(env)
    await env.pool.close_node(1)
    assert dialer.conns[0].closed and env.pool.snapshot() == {}
    await healthz(env)
    await asyncio.to_thread(env.pool.request_close, 1)
    await asyncio.sleep(.1)
    assert dialer.conns[1].closed
    SshPool(Settings(), CRYPTO).request_close(1)  # no loop yet: no-op
    await env.transport.close()


@pytest.mark.asyncio
async def test_node_without_id_and_missing_credentials(setup, dialer):
    env = await setup()
    del env.node.id
    await healthz(env)
    assert list(env.pool.snapshot()) == [("h", 22, "u")]
    await env.transport.close()
    nokey = SshPool(Settings(ssh_known_hosts=env.settings.ssh_known_hosts), CRYPTO)
    with pytest.raises(ValueError, match="SSH key"):
        await nokey.acquire(env.node)


@pytest.mark.asyncio
async def test_failed_forward_aborts_connection(setup, dialer, monkeypatch):
    env = await setup()

    async def boom(self, *args):
        raise OSError("forward denied")

    monkeypatch.setattr(FakeConn, "forward_local_port", boom)
    with pytest.raises(OSError, match="forward denied"):
        await healthz(env)
    assert dialer.conns[0].aborted
    assert env.pool.snapshot()[1].state == "backoff"


@pytest.mark.asyncio
async def test_cancelled_connect_does_not_start_backoff(setup, dialer, monkeypatch):
    env = await setup()

    async def slow(*args, **kwargs):
        await asyncio.sleep(60)

    monkeypatch.setattr(asyncssh, "connect", slow)
    task = asyncio.create_task(healthz(env))
    await asyncio.sleep(.05)
    assert env.pool.snapshot()[1].state == "connecting"
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    state = env.pool.snapshot()[1]
    assert state.state == "down" and state.consecutive_failures == 0


@pytest.mark.asyncio
async def test_metrics_exposed(setup, dialer, session, crypto, clock):
    env = await setup()
    node = create_node(session, "edge", "127.0.0.1", "u", agent_port=env.agent.port,
                       agent_token=env.agent.token, crypto=crypto)
    env.pool.crypto = env.transport.crypto = crypto
    async with env.transport.open(node) as conn:
        await AgentClient(conn).healthz()
    clock.now += 60
    text = render_metrics(session, ssh_pool=env.pool)
    assert 'wgoctopus_ssh_connection_up{node="edge"} 1' in text
    assert 'wgoctopus_ssh_connection_age_seconds{node="edge"} 60.0' in text
    assert 'wgoctopus_ssh_reconnects_total{node="edge"} 0' in text
    assert 'wgoctopus_ssh_connect_failures_total{node="edge"} 0' in text
    assert 'wgoctopus_ssh_last_ok_timestamp_seconds{node="edge"} 6000' in text
    assert "# TYPE wgoctopus_ssh_reconnects_total counter" in text
    dialer.conns[0].closed = True
    assert 'wgoctopus_ssh_connection_up{node="edge"} 0' in render_metrics(session, ssh_pool=env.pool)
    assert "wgoctopus_ssh_connection_up{" not in render_metrics(session)
    await env.transport.close()


@pytest.mark.asyncio
async def test_health_respects_backoff_without_dialing(setup, dialer, session, crypto, clock):
    env = await setup()
    node = create_node(session, "hb", "127.0.0.1", "u", agent_port=env.agent.port,
                       agent_token=env.agent.token, crypto=crypto)
    env.pool.crypto = env.transport.crypto = crypto
    settings = Settings(transport="ssh", health_fail_threshold=3)
    checker = HealthChecker(sessionmaker(bind=session.get_bind(), expire_on_commit=False),
                            lambda _node: env.transport, settings)
    dialer.error = OSError("refused")
    for _ in range(3):
        await checker.check_once()
    assert dialer.calls == 1  # one real dial, two fail-fast checks
    assert checker.failures[node.id] == 3
    session.expire_all()
    observed = session.get(NodeObserved, node.id)
    assert observed.healthy is False and observed.last_error == "agent unreachable"
    clock.now += 6
    dialer.error = None
    await checker.check_once()
    assert dialer.calls == 2
    session.expire_all()
    assert session.get(NodeObserved, node.id).healthy
    await env.transport.close()


@pytest.mark.asyncio
async def test_reconciler_maps_backoff_to_unreachable_without_error_event(session, crypto):
    node = create_node(session, "rb", "127.0.0.1", "u", crypto=crypto)

    class Backoff:
        def open(self, _node):
            raise SshBackoffError(node.id, 12)

    settings = Settings(transport="ssh")
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    reconciler = Reconciler(factory, lambda _node: Backoff(), settings, crypto=crypto)
    outcomes = await reconciler.reconcile_once()
    assert outcomes[node.id].error == "agent unreachable"
    assert reconciler.status()[node.id].state == NodeState.UNREACHABLE
    kinds = {event.kind for event in session.query(Event)}
    assert "reconcile.error" not in kinds


def test_ssh_settings_from_env(monkeypatch):
    settings = Settings.from_env()
    assert (settings.ssh_keepalive_interval, settings.ssh_keepalive_count, settings.ssh_watchdog_interval) == (15, 2, 30)
    monkeypatch.setenv("WGOCTOPUS_SSH_KEEPALIVE_INTERVAL", "7")
    monkeypatch.setenv("WGOCTOPUS_SSH_KEEPALIVE_COUNT", "4")
    monkeypatch.setenv("WGOCTOPUS_SSH_WATCHDOG_INTERVAL", "0")
    settings = Settings.from_env()
    assert (settings.ssh_keepalive_interval, settings.ssh_keepalive_count, settings.ssh_watchdog_interval) == (7, 4, 0)
    monkeypatch.setenv("WGOCTOPUS_SSH_KEEPALIVE_COUNT", "0")
    with pytest.raises(ValueError, match="KEEPALIVE_COUNT"):
        Settings.from_env()
    monkeypatch.setenv("WGOCTOPUS_SSH_KEEPALIVE_COUNT", "x")
    with pytest.raises(ValueError, match="numeric"):
        Settings.from_env()


def test_build_reconciler_shares_one_pool(session, monkeypatch):
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", Fernet.generate_key().decode())
    from wgoctopus_orch.reconciler import build_reconciler
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    reconciler = build_reconciler(Settings(transport="ssh"), factory)
    first, second = reconciler.transport_factory(None), reconciler.transport_factory(None)
    assert first.ssh.pool is second.ssh.pool is reconciler.ssh_pool
    assert isinstance(reconciler.ssh_pool, ssh_pool_module.SshPool)
    assert build_reconciler(Settings(transport="direct"), factory).ssh_pool is None


def test_api_node_delete_and_disable_close_connection_and_expose_state(api):
    client, _sessions, reconciler, _crypto = api

    class FakePool:
        def __init__(self):
            self.closed = []

        def wall(self):
            return 0

        def request_close(self, key):
            self.closed.append(key)

        def snapshot(self):
            return {ident: ssh_pool_module.SshNodeState(state="connected", last_ok_at=1.0)
                    for ident in (1, 2)}

    reconciler.ssh_pool = pool = FakePool()
    created = client.post("/v1/nodes", json={"name": "n1", "ssh_host": "h", "ssh_user": "u", "agent_token": "t"})
    ident = created.json()["id"]
    assert created.json()["ssh_connection"] is None or created.json()["ssh_connection"]["state"] == "connected"
    patched = client.patch(f"/v1/nodes/{ident}", json={"enabled": False})
    assert patched.status_code == 200 and pool.closed == [ident]
    pool.snapshot = lambda: {ident: ssh_pool_module.SshNodeState(state="connected")}
    assert client.get(f"/v1/nodes/{ident}").json()["ssh_connection"]["state"] == "connected"
    assert client.delete(f"/v1/nodes/{ident}").status_code == 204
    assert pool.closed == [ident, ident]
    assert "wgoctopus_ssh_connection_up" in client.get("/metrics").text

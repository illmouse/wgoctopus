import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest

from wgoctopus_orch import reviewed_apply as reviewed
from wgoctopus_orch.models import Node, NodeObserved


class Session:
    def __init__(self):
        self.node = SimpleNamespace(ssh_host='host', ssh_port=22, ssh_user='root', agent_port=8080,
                                    mgmt_mode='ssh', agent_token_enc='token', ssh_private_key_enc='key',
                                    ssh_password_enc=None, ssh_key_id=1, enabled=True, pinned=False)
        self.events = []
        self.observed = SimpleNamespace(quarantine_node_revision=None)

    def get(self, model, node_id):
        if node_id != 1:
            return None
        return self.node if model is Node else self.observed if model is NodeObserved else None

    def get_bind(self):
        return self

    def execute(self, query):
        pass

    def expire_all(self):
        pass

    def add(self, event):
        self.events.append(event)

    def commit(self):
        pass


class Transport:
    def __init__(self, node):
        self.receipt = SimpleNamespace(node_key=1, address=reviewed.address(node)[:5], key='host-key')
        self.identity = {'key': 'host-key', 'peer': 'host'}
        self.current = True
        self.calls = []
        self.opens = 0
        self.status = 204
        self.after_request = None

    @asynccontextmanager
    async def open(self, node):
        self.opens += 1
        yield self

    def verified_identity_receipt(self):
        return self.receipt

    def diagnostic_identity(self):
        return self.identity

    def diagnostic_connection_current(self):
        return self.current

    async def request(self, method, path, *, json, timeout):
        self.calls.append((path, json))
        if path.endswith('reviewed-plan'):
            data = {'scope': 'frozen_node_operations_v1', 'desired_revision': json['revision'],
                    'plan_id': 'a' * 64, 'interfaces': [], 'operations': [],
                    'expires_at': (datetime.now(timezone.utc) + timedelta(seconds=120)).isoformat()}
            return httpx.Response(200, json=data, request=httpx.Request(method, 'http://agent' + path))
        if self.after_request:
            self.after_request()
        body = {409: 'stale or unavailable plan; do not retry\n',
                503: 'execution uncertain; do not retry\n'}.get(self.status, '')
        return httpx.Response(self.status, text=body,
                              request=httpx.Request(method, 'http://agent' + path))


@pytest.fixture
def setup(monkeypatch):
    state = {'revision': 4, 'interfaces': []}
    monkeypatch.setattr(reviewed, 'current_state', lambda session, node_id, crypto: state.copy())
    session = Session()
    return session, state, Transport(session.node), reviewed.ReviewStore()


async def issue(setup):
    session, state, transport, store = setup
    return await reviewed.preview(session, 1, 'alice', transport, None, store)


async def apply(setup, ticket, digest=None, actor='alice'):
    session, state, transport, store = setup
    return await reviewed.execute(session, 1, actor, ticket['review_token'],
                                  digest or ticket['plan_digest'], lambda node: transport, None, store)


@pytest.mark.asyncio
async def test_bound_plan_success_and_replay(setup):
    ticket = await issue(setup)
    assert await apply(setup, ticket) == {'status': 'applied', 'revision': 4}
    assert setup[2].calls == [('/v1/reviewed-plan', {'revision': 4, 'interfaces': []}),
                              ('/v1/reviewed-execute', {'plan_id': 'a' * 64})]
    with pytest.raises(reviewed.ReviewRefused):
        await apply(setup, ticket)
    assert len(setup[2].calls) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize('change', ['revision', 'checksum', 'address', 'key', 'token', 'digest', 'actor', 'expired'])
async def test_local_binding_refuses_without_connection_or_retry(setup, change):
    ticket = await issue(setup)
    session, state, transport, store = setup
    if change == 'revision':
        state['revision'] += 1
    elif change == 'checksum':
        state['interfaces'] = [{'name': 'changed'}]
    elif change == 'address':
        session.node.ssh_host = 'other'
    elif change == 'key':
        session.node.ssh_private_key_enc = 'other'
    elif change == 'token':
        session.node.agent_token_enc = 'other'
    elif change == 'expired':
        from dataclasses import replace
        token = ticket['review_token']
        store._records[token] = replace(store._records[token], expires=time.monotonic() - 1)
    with pytest.raises(reviewed.ReviewRefused):
        await apply(setup, ticket, digest='b' * 64 if change == 'digest' else None,
                    actor='bob' if change == 'actor' else 'alice')
    with pytest.raises(reviewed.ReviewRefused):
        await apply(setup, ticket)
    assert transport.opens == 1
    assert len(transport.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize('change', ['receipt', 'identity', 'connection'])
async def test_connection_binding_refuses_before_execute(setup, change):
    ticket = await issue(setup)
    transport = setup[2]
    if change == 'receipt':
        transport.receipt = SimpleNamespace(node_key=1, address=transport.receipt.address, key='new')
    elif change == 'identity':
        transport.identity = {'key': 'new'}
    else:
        transport.current = False
    with pytest.raises(reviewed.ReviewRefused):
        await apply(setup, ticket)
    assert len(transport.calls) == 1
    with pytest.raises(reviewed.ReviewRefused):
        await apply(setup, ticket)
    assert transport.opens == 2


@pytest.mark.asyncio
@pytest.mark.parametrize('status', [409, 503])
async def test_agent_refusal_and_uncertain_failure_do_not_retry(setup, status):
    ticket = await issue(setup)
    transport = setup[2]
    transport.status = status
    with pytest.raises(reviewed.ReviewRefused if status == 409 else httpx.HTTPStatusError):
        await apply(setup, ticket)
    assert any(e.kind == 'reconcile.review_execution_uncertain' for e in setup[0].events) == (status == 503)
    with pytest.raises(reviewed.ReviewRefused):
        await apply(setup, ticket)
    assert len(transport.calls) == 2


@pytest.mark.asyncio
async def test_connection_loss_after_success_is_uncertain(setup):
    ticket = await issue(setup)
    setup[2].after_request = lambda: setattr(setup[2], 'current', False)
    with pytest.raises(RuntimeError):
        await apply(setup, ticket)
    assert any(e.kind == 'reconcile.review_execution_uncertain' for e in setup[0].events)

@pytest.mark.asyncio
async def test_review_preserves_bind_input_and_operations(setup):
    session, state, transport, store = setup
    state["interfaces"] = [{"name": "wg0", "bind_ip": "192.0.2.10"}]
    original_request = transport.request

    async def request(method, path, *, json, timeout):
        response = await original_request(method, path, json=json, timeout=timeout)
        if path.endswith("reviewed-plan"):
            plan = response.json()
            plan["operations"] = [{"kind": "daemon", "daemon": {"action": "launch_create", "bind_ip": json["interfaces"][0]["bind_ip"]}}]
            return httpx.Response(200, json=plan, request=response.request)
        return response

    transport.request = request
    ticket = await issue(setup)
    assert transport.calls[0][1]["interfaces"][0]["bind_ip"] == "192.0.2.10"
    assert ticket["plan"]["operations"][0]["daemon"]["bind_ip"] == "192.0.2.10"
    assert await apply(setup, ticket) == {"status": "applied", "revision": 4}


@pytest.mark.asyncio
@pytest.mark.parametrize(('status', 'body'), [
    (409, 'reviewed execution disabled'),
    (409, 'unsupported planner'),
    (409, 'stale or unavailable plan; do not retry' + chr(92) + 'n'),
    (401, 'unauthorized'),
    (405, 'method not allowed'),
    (422, 'invalid plan'),
    (503, 'execution uncertain; do not retry'),
    (500, 'internal server error'),
])
async def test_other_agent_errors_remain_uncertain(setup, status, body):
    ticket = await issue(setup)
    transport = setup[2]
    original_request = transport.request

    async def request(method, path, *, json, timeout):
        response = await original_request(method, path, json=json, timeout=timeout)
        return httpx.Response(status, content=(body + chr(10)).encode(),
                              headers={'content-type': 'text/plain; charset=utf-8'},
                              request=response.request)

    transport.request = request
    with pytest.raises(httpx.HTTPStatusError):
        await apply(setup, ticket)
    assert any(e.kind == 'reconcile.review_execution_uncertain' for e in setup[0].events)
    with pytest.raises(reviewed.ReviewRefused):
        await apply(setup, ticket)
    assert len(transport.calls) == 2

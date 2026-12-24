import pytest
from sqlalchemy import select
from test_smoke import BEARER, csrf_of, login, ui  # noqa: F401

from wgoctopus_orch.models import Event


@pytest.mark.parametrize('endpoint', ['dangerous-preview', 'dangerous-approval'])
def test_real_reviewed_routes_require_admin_and_csrf(ui, monkeypatch, endpoint):  # noqa: F811
    monkeypatch.delenv('WGOCTOPUS_REVIEWED_EXECUTION', raising=False)
    client, sessions = ui
    url = f'/v1/nodes/1/{endpoint}'
    body = {'review_token': 'secret-token', 'plan_digest': 'a' * 64, 'confirm': True}
    assert client.post(url, json=body).status_code == 401
    assert login(client, 'ops').status_code == 200
    assert client.post(url, json=body, headers=csrf_of(client)).status_code == 403
    assert login(client).status_code == 200
    assert client.post(url, json=body).status_code == 403
    assert client.post(url, json=body, headers=csrf_of(client)).status_code == 409
    assert client.post(url, json=body, headers=BEARER).status_code == 409
    with sessions() as session:
        events = session.scalars(select(Event).where(Event.kind == 'reconcile.review_refused')).all()
        assert len(events) == 2
        assert all(event.data['code'] == 'reviewed_execution_disabled' for event in events)
        assert 'secret-token' not in str([event.data for event in events])

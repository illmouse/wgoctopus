import httpx
import pytest

from wgoctopus_orch.__main__ import _rotate_ssh_key_command


@pytest.fixture
def api(monkeypatch):
    requests = []
    responses = []
    client = httpx.Client

    def handle(request):
        requests.append(request)
        response = responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    def make_client(**kwargs):
        return client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(httpx, "Client", make_client)
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN", "test-token")
    return requests, responses


def test_node_name_resolved_and_rotated(api, capsys):
    requests, responses = api
    responses.extend([httpx.Response(200, json=[{"id": 7, "name": "node"}]),
                      httpx.Response(200, json={"name": "node", "status": "rotated",
                                                "fingerprint": "fp"})])
    assert _rotate_ssh_key_command(["--node", "node", "--api-url", "https://test"]) == 0
    assert [(r.method, r.url.path) for r in requests] == [
        ("GET", "/v1/nodes"), ("POST", "/v1/nodes/7/rotate-ssh-key")]
    assert all(r.headers["authorization"] == "Bearer test-token" for r in requests)
    assert "node: rotated" in capsys.readouterr().out


def test_all_reports_partial_failure(api, capsys):
    requests, responses = api
    responses.append(httpx.Response(200, json={"results": [
        {"name": "a", "status": "rotated", "fingerprint": "fp"},
        {"name": "b", "status": "failed", "error": "failed"}]}))
    assert _rotate_ssh_key_command(["--all"]) == 1
    assert requests[0].url.path == "/v1/nodes/rotate-ssh-keys"
    assert "1 rotated, 1 failed" in capsys.readouterr().out


@pytest.mark.parametrize("response", [httpx.Response(409, json={"detail": "disabled"}),
                                     httpx.ConnectError("unavailable")])
def test_api_failure_does_not_fallback(api, response, capsys):
    requests, responses = api
    responses.append(response)
    assert _rotate_ssh_key_command(["--node", "12"]) == 1
    assert len(requests) == 1
    assert requests[0].url.path == "/v1/nodes/12/rotate-ssh-key"
    assert "API request failed" in capsys.readouterr().err


def test_missing_name_does_not_rotate(api):
    requests, responses = api
    responses.append(httpx.Response(200, json=[]))
    assert _rotate_ssh_key_command(["--node", "missing"]) == 1
    assert len(requests) == 1


def test_token_file(api, monkeypatch, tmp_path):
    requests, responses = api
    token = tmp_path / "token"
    token.write_text("from-file\n")
    monkeypatch.delenv("WGOCTOPUS_API_TOKEN")
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN_FILE", str(token))
    responses.append(httpx.Response(200, json={"results": []}))
    assert _rotate_ssh_key_command(["--all"]) == 0
    assert requests[0].headers["authorization"] == "Bearer from-file"


@pytest.mark.parametrize("url", ["http://example.com", "http://localhost.example.com",
                                 "http://127.0.0.1@example.com"])
def test_rejects_remote_http(api, url):
    requests, _ = api
    assert _rotate_ssh_key_command(["--all", "--api-url", url]) == 1
    assert not requests


@pytest.mark.parametrize("url", ["http://127.0.0.1", "http://[::1]",
                                 "http://localhost", "https://example.com"])
def test_allowed_urls(api, url):
    requests, responses = api
    responses.append(httpx.Response(200, json={"results": []}))
    assert _rotate_ssh_key_command(["--all", "--api-url", url]) == 0
    assert len(requests) == 1


def test_redirect_not_followed(api):
    requests, responses = api
    responses.append(httpx.Response(307, headers={"location": "http://evil.example/"}))
    assert _rotate_ssh_key_command(["--all"]) == 1
    assert len(requests) == 1


@pytest.mark.parametrize("value", ["0", "3601", "nan", "inf"])
def test_invalid_timeout(api, value):
    requests, _ = api
    assert _rotate_ssh_key_command(["--all", "--timeout", value]) == 1
    assert not requests


def test_post_timeout_is_unknown_and_not_retried(api, capsys):
    requests, responses = api
    responses.append(httpx.ReadTimeout("test-token"))
    assert _rotate_ssh_key_command(["--all", "--timeout", "12"]) == 1
    assert len(requests) == 1
    assert requests[0].extensions["timeout"]["read"] == 12
    error = capsys.readouterr().err
    assert "outcome unknown" in error
    assert "test-token" not in error


def test_detail_redacts_token(api, capsys):
    _, responses = api
    responses.append(httpx.Response(409, json={"detail": "disabled test-token"}))
    assert _rotate_ssh_key_command(["--all"]) == 1
    error = capsys.readouterr().err
    assert "disabled [redacted]" in error
    assert "test-token" not in error

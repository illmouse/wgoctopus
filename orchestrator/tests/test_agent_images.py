import gzip
from dataclasses import replace

import pytest

from wgoctopus_orch import agent_images
from wgoctopus_orch.config import Settings
from wgoctopus_orch.provision import ProvisionError


class Upload:
    def __init__(self, data):
        self.data = data
        self.closed = False

    async def read(self, size):
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk

    async def close(self):
        self.closed = True


@pytest.mark.asyncio
async def test_store_agent_archive_and_resolve_push(session, tmp_path):
    settings = replace(Settings(), agent_image_store_dir=str(tmp_path / "agent-images"))
    upload = Upload(gzip.compress(b"docker-save-tar"))
    item = await agent_images.save_upload(
        session, upload, settings, version="1.2.3",
        image_ref="ghcr.io/example/agent:1.2.3",
        expected_image_id="sha256:" + "a" * 64,
    )
    session.flush()
    path = agent_images.image_path(item, settings)
    assert upload.closed and path.is_file()
    assert item.sha256 and item.size == path.stat().st_size and item.active
    options = agent_images.resolve_delivery_options(
        session, {"delivery_mode": "push"}, settings
    )
    assert options["delivery_mode"] == "push"
    assert options["image_archive"] == str(path)
    assert options["expected_image_id"] == item.expected_image_id
    assert options["agent_version"] == "1.2.3"
    assert agent_images.is_in_use(session, item.id) is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "data,version,image_id",
    [
        (b"not gzip", "1.0", "sha256:" + "a" * 64),
        (gzip.compress(b"x"), "../bad", "sha256:" + "a" * 64),
        (gzip.compress(b"x"), "1.0", "not-an-id"),
    ],
)
async def test_agent_archive_validation(session, tmp_path, data, version, image_id):
    settings = replace(Settings(), agent_image_store_dir=str(tmp_path / "images"))
    with pytest.raises(ValueError):
        await agent_images.save_upload(
            session, Upload(data), settings, version=version,
            image_ref="agent:test", expected_image_id=image_id,
        )


def test_push_mode_requires_uploaded_image_or_legacy_archive(session):
    with pytest.raises(ProvisionError, match="requires an uploaded"):
        agent_images.resolve_delivery_options(session, {"delivery_mode": "push"}, Settings())
    assert agent_images.resolve_delivery_options(
        session, {"image_archive": "/tmp/legacy.tar"}, Settings()
    )["delivery_mode"] == "push"


def test_global_agent_delivery_default_from_environment(monkeypatch):
    monkeypatch.setenv("WGOCTOPUS_AGENT_DELIVERY_MODE", "push")
    assert Settings.from_env().agent_delivery_mode == "push"
    monkeypatch.setenv("WGOCTOPUS_AGENT_DELIVERY_MODE", "invalid")
    with pytest.raises(ValueError, match="must be pull or push"):
        Settings.from_env()

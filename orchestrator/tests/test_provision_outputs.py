import asyncio

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import provision_steps
from wgoctopus_orch.models import Node, ProvisionStep
from wgoctopus_orch.provision import ProvisionRunner, Step


@pytest.mark.parametrize("outcome", ["ok", "skipped", "failed"])
def test_step_outputs_are_durable_and_allowlisted(session, crypto, monkeypatch, outcome):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name="output-test", ssh_host="host", ssh_user="root", mgmt_mode="push",
                    agent_token_enc=crypto.encrypt("agent-token"))
        s.add(node)
        s.flush()
        node_id = node.id

    class Executor:
        async def close(self):
            pass

    async def detect(ctx):
        ctx.extra.update(distro="debian", codename="bookworm", arch="x86_64",
                         ssh_private_key="private-secret")

    async def image(ctx):
        ctx.extra.update(image="registry/image:1", agent_image_id="sha256:abc",
                         image_id="sha256:abc", agent_version="1")
        if outcome == "failed":
            raise ValueError("failed")
        return outcome

    monkeypatch.setattr(provision_steps, "detect", detect)
    monkeypatch.setattr(provision_steps, "image", image)
    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                             steps=[Step("detect", detect), Step("image", image)])
    job_id = runner.create_job(node_id)
    asyncio.run(runner.run_job(job_id))
    with factory() as s:
        steps = s.scalars(select(ProvisionStep).where(ProvisionStep.job_id == job_id)
                          .order_by(ProvisionStep.seq)).all()
        assert steps[0].outputs == {"distro": "debian", "codename": "bookworm", "arch": "x86_64"}
        if outcome == "failed":
            assert steps[1].outputs is None
        else:
            assert steps[1].outputs == {"image": "registry/image:1", "agent_image_id": "sha256:abc",
                                        "image_id": "sha256:abc", "agent_version": "1"}

import asyncio

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Node, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision import ProvisionRunner, Step


@pytest.mark.parametrize("outcome", ["ok", "skipped", "failed", "cancelled"])
def test_step_logs_are_isolated(session, crypto, outcome):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name="step-logs", ssh_host="host", ssh_user="root", mgmt_mode="push",
                    agent_token_enc=crypto.encrypt("agent-token"))
        s.add(node)
        s.flush()
        node_id = node.id

    class Executor:
        async def close(self):
            pass

    async def first(ctx):
        ctx.log("first agent-token")
        ctx.extra["shared"] = True

    async def second(ctx):
        assert ctx.extra["shared"]
        ctx.log("second agent-token")
        if outcome == "failed":
            raise ValueError("failure agent-token")
        if outcome == "cancelled":
            raise asyncio.CancelledError
        return outcome

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                             steps=[Step("first", first), Step("second", second)])
    job_id = runner.create_job(node_id)
    if outcome == "cancelled":
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(runner.run_job(job_id))
    else:
        asyncio.run(runner.run_job(job_id))

    with factory() as s:
        steps = s.scalars(select(ProvisionStep).where(ProvisionStep.job_id == job_id)
                          .order_by(ProvisionStep.seq)).all()
        assert (steps[0].state, steps[0].log) == ("ok", "first ***")
        expected = {"ok": ("ok", "second ***"),
                    "skipped": ("skipped", "second ***"),
                    "failed": ("failed", "second ***\nfailure ***"),
                    "cancelled": ("failed", "second ***\ncancelled")}
        assert (steps[1].state, steps[1].log) == expected[outcome]
        assert s.get(ProvisionJob, job_id).state == {
            "ok": "succeeded", "skipped": "succeeded",
            "failed": "failed", "cancelled": "cancelled",
        }[outcome]

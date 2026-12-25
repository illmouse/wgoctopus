from types import SimpleNamespace

import pytest

from wgoctopus_orch import provision_legacy_plan as planner
from wgoctopus_orch.provision import ExecResult, ProvisionError


@pytest.fixture
def setup(monkeypatch):
    seen = []
    conflict = []

    async def reconcile(ctx, step, state):
        seen.append(step)
        if step == 'detect':
            ctx.extra['distro'] = 'debian'
        if conflict and step == 'agent container':
            raise ProvisionError('conflicting agent container')

    class Executor:
        async def run(self, command, **kwargs):
            seen.append(command)
            if command.startswith('for p in'):
                return ExecResult(0, 'curl\n', '')
            if command.startswith('cat /etc/sysctl'):
                return ExecResult(0, 'net.ipv4.ip_forward = 1\n', '')
            return ExecResult(0, '', '')

    from wgoctopus_orch import provision_legacy_mutation

    monkeypatch.setattr(provision_legacy_mutation, 'reserve_legacy_mutation', lambda *args: None)
    monkeypatch.setattr(provision_legacy_mutation, 'complete_legacy_mutation', lambda *args: None)
    monkeypatch.setattr(planner, 'reconcile', reconcile)
    return SimpleNamespace(extra={}, executor=Executor()), seen, conflict


@pytest.mark.asyncio
async def test_preflight_is_read_only_and_missing_packages_fail_closed(setup):
    ctx, seen, _ = setup
    plan = await planner.plan_recovery(ctx, {})
    assert plan.missing_packages == ('curl',)
    assert [step for step in planner.STEPS if step != 'packages'] == [
        item for item in seen if item in planner.STEPS]
    assert not any('apt-get' in item for item in seen)
    with pytest.raises(ProvisionError, match='remote durable-result protocol'):
        await planner.apply_recovery(ctx, {}, plan)
    assert not any('apt-get' in item for item in seen)


@pytest.mark.asyncio
async def test_late_conflict_does_not_mutate(setup):
    ctx, seen, conflict = setup
    plan = await planner.plan_recovery(ctx, {})
    conflict.append(True)
    with pytest.raises(ProvisionError, match='conflicting agent container'):
        await planner.apply_recovery(ctx, {}, plan)
    assert not any('apt-get' in item for item in seen)
    assert seen.count('agent container') == 2

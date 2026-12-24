"""Standalone, conservative two-phase planner for legacy package repair.

This is not wired into the provisioning runner. The caller must enforce the
legacy evidence and handoff checks and serialize recovery for the node.
"""
from dataclasses import dataclass

from .provision import ProvisionError
from .provision_legacy_recovery import reconcile
from .provision_steps import BASE_PACKAGES, sh

STEPS = (
    'detect', 'addresses', 'hop network', 'packages', 'docker',
    'management user', 'host security', 'fail2ban', 'agent token',
    'node key', 'agent image', 'agent container', 'health check',
)


@dataclass(frozen=True)
class LegacyRecoveryPlan:
    missing_packages: tuple[str, ...]


async def plan_recovery(ctx, historical_states):
    """Inspect every supported effect without issuing host mutations."""
    missing = ()
    for step in STEPS:
        if step != 'packages':
            await reconcile(ctx, step, historical_states.get(step))
            continue
        if ctx.extra.get('distro') not in ('debian', 'ubuntu'):
            raise ProvisionError('legacy recovery cannot verify packages on this distribution')
        result = await ctx.executor.run(
            f'for p in {BASE_PACKAGES}; do dpkg -s "$p" >/dev/null 2>&1 || echo "$p"; done',
            check=False,
        )
        if result.rc:
            raise ProvisionError('legacy recovery cannot inspect base packages')
        packages = result.out.split()
        if len(packages) != len(set(packages)) or any(p not in BASE_PACKAGES.split() for p in packages):
            raise ProvisionError('legacy recovery received invalid package inspection')
        missing = tuple(packages)
        conf = await ctx.executor.run('cat /etc/sysctl.d/99-wgoctopus.conf', check=False)
        forwarding = await ctx.executor.run('test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1', check=False)
        if conf.rc or conf.out != 'net.ipv4.ip_forward = 1\n' or forwarding.rc:
            raise ProvisionError('legacy recovery cannot verify IP forwarding; reconcile manually')
    return LegacyRecoveryPlan(missing_packages=missing)


async def apply_recovery(ctx, historical_states, plan):
    """Revalidate the complete plan, then install only missing base packages."""
    if not isinstance(plan, LegacyRecoveryPlan):
        raise ProvisionError('invalid legacy recovery plan')
    current = await plan_recovery(ctx, historical_states)
    if current != plan:
        raise ProvisionError('legacy recovery plan changed; inspect it again')
    if not current.missing_packages:
        return 'skipped'
    from .provision_legacy_mutation import complete_legacy_mutation, reserve_legacy_mutation

    reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    result = await ctx.executor.run(
        sh('export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; '
           f"apt-get install -y -qq {' '.join(current.missing_packages)}"),
        timeout=600,
    )
    if result.rc:
        raise ProvisionError('legacy package mutation failed; reconcile manually')
    complete_legacy_mutation(ctx, 'packages', 'install_base_packages')
    return 'ok'

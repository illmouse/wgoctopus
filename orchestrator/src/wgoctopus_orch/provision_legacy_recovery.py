"""Reconcile a selected legacy journal while retaining unproven bootstrap access."""
import hashlib
import re
import shlex
from copy import deepcopy

from sqlalchemy import select

from .models import (
    Node, ProvisionCleanupIntent, ProvisionHandoff, ProvisionJob, ProvisionStep, SshKey,
)
from .provision import ProvisionError
from .provision_steps import AGENT_DIR, BASE_PACKAGES, CONTAINER, agent_command, fail2ban_jail

LEGACY_STEPS = frozenset((
    'detect', 'addresses', 'hop network', 'packages', 'docker', 'management user',
    'host security', 'fail2ban', 'agent token', 'node key', 'agent image',
    'agent container', 'health check',
))


def recovery_evidence(session, job, names):
    # Refresh the complete evidence set: callers may have reused a Session or
    # passed an ORM instance loaded before another transaction changed it.
    node = session.scalar(select(Node).where(Node.id == job.node_id).execution_options(populate_existing=True))
    current = session.scalar(select(ProvisionJob).where(
        ProvisionJob.id == job.id).execution_options(populate_existing=True))
    if node is None or current is None or current.node_id != node.id:
        raise ProvisionError('legacy recovery job or node binding changed; reconcile manually')
    job = current
    # queued -> running is the runner's expected claim transition. All other
    # states are invalid evidence, including terminal states after claim.
    if job.state not in ('queued', 'running'):
        raise ProvisionError('legacy recovery job is not queued or running; reconcile manually')
    key = None
    if node.ssh_key_id is not None:
        key = session.scalar(select(SshKey).where(SshKey.id == node.ssh_key_id).execution_options(populate_existing=True))
        if key is None:
            raise ProvisionError('legacy recovery credential is missing; reconcile manually')
    source_id = job.options.get('legacy_recovery_job_id')
    source = session.scalar(select(ProvisionJob).where(ProvisionJob.id == source_id).execution_options(populate_existing=True))
    handoff = session.scalar(select(ProvisionHandoff).where(
        ProvisionHandoff.node_id == node.id).execution_options(populate_existing=True))
    if (not source or source.node_id != job.node_id or source.state not in ('succeeded', 'failed', 'cancelled')
            or source.run_kind is not None or source.retry_of_job_id is not None
            or source.checkpoint_context is not None or not handoff
            or handoff.status != 'manual_action' or handoff.origin_job_id is not None
            or handoff.bootstrap_auth_method not in (None, 'unknown')
            or handoff.bootstrap_public_key
            or session.scalar(select(ProvisionCleanupIntent).where(
                ProvisionCleanupIntent.node_id == node.id).execution_options(populate_existing=True))):
        raise ProvisionError('legacy recovery requires an unlinked manual handoff, no cleanup intent, and a selected legacy job')
    newer = session.scalars(select(ProvisionJob).where(
        ProvisionJob.node_id == job.node_id, ProvisionJob.id > source.id,
        ProvisionJob.id != job.id).execution_options(populate_existing=True)).all()
    if any(item.state not in ('failed', 'cancelled') or item.preflight_no_effect is not True
           for item in newer):
        raise ProvisionError('legacy recovery source has newer unrelated activity; mutation may still be running; inspect it first')
    # A local success does not prove that delegated remote work stopped.
    # Journals written before a remote completion protocol cannot provide proof.
    uncertain = session.scalar(select(ProvisionJob.id).where(
        ProvisionJob.node_id == job.node_id, ProvisionJob.id <= source.id,
        ((ProvisionJob.preflight_no_effect.is_not(True)) |
         (ProvisionJob.state.not_in(('failed', 'cancelled'))))).limit(1))
    if uncertain is not None:
        raise ProvisionError(
            'automated legacy recovery is unsupported: older remote mutation has no remote completion proof; '
            'no retry or VPN changes were made; preserve manual access and contact the operator/admin'
        )
    historical_steps = session.scalars(
        select(ProvisionStep).join(ProvisionJob, ProvisionStep.job_id == ProvisionJob.id)
        .where(ProvisionJob.node_id == job.node_id, ProvisionJob.id != job.id)
        .execution_options(populate_existing=True)
    ).all()
    for row in historical_steps:
        outputs = row.outputs
        if (row.name not in ('detect', 'health check')
                and row.state not in ('pending', 'skipped')
                or outputs is not None and not isinstance(outputs, dict)
                or isinstance(outputs, dict) and (
                     outputs.get('legacy_mutation_intent') is not None
                     or outputs.get('legacy_mutation_context') is not None
                     or outputs.get('legacy_mutation_result') is not None
                    or outputs.get('legacy_key_intent') is not None)):
            raise ProvisionError('legacy no-effect evidence conflicts with recorded remote activity; reconcile manually')
    mutating_steps = LEGACY_STEPS - {'detect', 'health check'}
    current_options = {k: v for k, v in job.options.items()
                       if k not in ('legacy_recovery_job_id', 'approved_host_fingerprint')}
    source_options = {k: v for k, v in (source.options or {}).items()
                      if k not in ('legacy_recovery_job_id', 'approved_host_fingerprint')}
    if current_options != source_options:
        raise ProvisionError('legacy recovery options differ from the selected job; historical inputs cannot be reconstructed')
    rows = session.scalars(select(ProvisionStep).where(ProvisionStep.job_id == source.id)
                           .order_by(ProvisionStep.seq).execution_options(populate_existing=True)).all()
    if any(row.name in mutating_steps and row.state in ('running', 'failed') for row in rows):
        raise ProvisionError('legacy mutation may still be running; reconcile manually')
    historical_names = [row.name for row in rows]
    required_names = LEGACY_STEPS - {'addresses', 'hop network', 'node key'}
    running = [i for i, row in enumerate(rows) if row.state == 'running']
    if (len(historical_names) != len(set(historical_names))
            or not set(historical_names) <= LEGACY_STEPS
            or (source.state == 'succeeded' and not required_names <= set(historical_names))
            or [row.seq for row in rows] != list(range(len(rows)))
            or not rows or any(row.state not in ('ok', 'skipped', 'failed', 'pending', 'running') for row in rows)
            or (source.state == 'succeeded' and any(row.state not in ('ok', 'skipped') for row in rows))
            or (running and (source.state not in ('failed', 'cancelled') or len(running) != 1
                or any(row.state not in ('ok', 'skipped') for row in rows[:running[0]])
                or any(row.state != 'pending' for row in rows[running[0] + 1:])))
            or any(row.state in ('ok', 'skipped') for row in rows[
                next((i for i, item in enumerate(rows) if item.state in ('failed', 'pending')), len(rows)):])
            or set(names) != LEGACY_STEPS or len(names) != len(LEGACY_STEPS)):
        raise ProvisionError('legacy recovery journal is incomplete or has an unsupported step layout')
    # Return canonical, value-based evidence (not a digest). In particular, a
    # key id/fingerprint and the node's direct credential bindings prevent an
    # evidence snapshot from being reused after credentials are swapped.
    binding = (
        node.id, node.ssh_host, node.ssh_port, node.ssh_user, node.mgmt_mode,
        node.ssh_private_key_enc, node.ssh_public_key, node.ssh_password_enc,
        node.ssh_key_id, key.fingerprint if key is not None else None,
        job.id, job.node_id, 'active', job.options, job.run_kind,
        job.retry_of_job_id, job.preflight_no_effect,
        source.id, source.node_id, source.state, source.options,
        source.run_kind, source.retry_of_job_id, source.checkpoint_context,
        source.preflight_no_effect,
        handoff.status, handoff.origin_job_id, handoff.bootstrap_auth_method,
        handoff.bootstrap_public_key,
    )
    return (binding, *(
        (row.seq, row.name, row.state, row.log, deepcopy(row.outputs)) for row in rows
    ))


async def reconcile(ctx, step, historical_state=None):
    """Verify legacy state without changing the host."""
    ex = ctx.executor
    interrupted = historical_state in ('running', 'failed')
    # No host-wide lock covers administrators, Docker and detached SSH commands.
    # Verify existing state only; never authorize a later remote mutation.
    if interrupted and step == 'addresses':
        raise ProvisionError('legacy recovery cannot establish interrupted address inputs; reconcile manually')

    async def require(command, reason, *, expected=None):
        result = await ex.run(command, check=False)
        if result.rc or (expected is not None and result.out != expected):
            raise ProvisionError('legacy recovery cannot verify ' + reason + '; reconcile manually')
        return result.out.strip()

    if step == 'detect':
        from .provision_steps import detect
        await detect(ctx)
        return 'ok'
    if step == 'addresses':
        from .models import NodeAddress
        from .provision_addresses import norm, scan
        with ctx.session_factory() as session:
            configured = [(row.address, row.prefix_len, row.interface) for row in
                session.scalars(select(NodeAddress).where(NodeAddress.node_id == ctx.node.id))]
        if configured:
            found = await scan(ex)
            for address, prefix, interface in configured:
                if not any(item['address'] == norm(address)
                           and (prefix is None or item['prefix'] == prefix)
                           and (not interface or item['iface'] == interface) for item in found):
                    raise ProvisionError('legacy recovery cannot verify configured address ' + address + '; reconcile manually')
        ctx.log('configured addresses verified without changing networking')
        return 'skipped'
    if step == 'hop network':
        if ctx.node.kind != 'hop':
            return 'skipped'
        from .provision_addresses import IFACE_RE, default_iface, norm, scan
        found = await scan(ex)
        host = norm(ctx.node.ssh_host or '')
        here = next((item for item in found if item['address'] == host
                     and item['family'] == 'inet'), None)
        iface = ctx.node.wan_interface or (here['iface'] if here else await default_iface(ex, 'inet'))
        hop_ip = norm(ctx.node.hop_ip) if ctx.node.hop_ip else (
            host if here else next((item['address'] for item in found
                                    if item['iface'] == iface and item['family'] == 'inet'
                                    and item['scope'] == 'global'), None))
        if (not iface or not IFACE_RE.fullmatch(iface) or not hop_ip
                or not any(item['iface'] == iface and item['address'] == hop_ip
                           and item['family'] == 'inet' for item in found)):
            raise ProvisionError('legacy recovery cannot verify hop networking; reconcile manually')
        if ctx.node.wan_interface and ctx.node.hop_ip:
            ctx.log('hop networking verified without changing networking')
            return 'skipped'
        raise ProvisionError('legacy recovery cannot safely update hop network inputs; reconcile manually')
    if step == 'management user':
        ctx.log('stored management key and passwordless sudo verified; account retained')
    elif step == 'host security':
        ctx.log('bootstrap key retained: ownership is unproven and no cleanup intent exists; reconcile access manually before retirement')
    elif step == 'packages':
        if ctx.extra.get('distro') not in ('debian', 'ubuntu'):
            raise ProvisionError('legacy recovery cannot verify packages on this distribution')
        await require(f'for p in {BASE_PACKAGES}; do dpkg -s "$p" >/dev/null 2>&1 || exit 1; done', 'base packages')
        await require('cat /etc/sysctl.d/99-wgoctopus.conf', 'IP forwarding configuration', expected='net.ipv4.ip_forward = 1\n')
        await require('test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1', 'IP forwarding')
    elif step == 'docker':
        await require("docker version --format '{{.Server.Version}}'", 'Docker')
    elif step == 'fail2ban':
        if ctx.options.get('harden') is True:
            jail = fail2ban_jail(getattr(ctx.settings, 'fail2ban_ignoreip', ()))
            current = await ex.run('cat /etc/fail2ban/jail.d/wgoctopus.conf', check=False)
            if current.rc == 0 and current.out != jail:
                raise ProvisionError('legacy recovery found conflicting fail2ban configuration; reconcile manually')
            if current.rc:
                raise ProvisionError('legacy recovery cannot verify fail2ban configuration; reconcile manually')
            active = await ex.run('systemctl is-active --quiet fail2ban && fail2ban-client status sshd >/dev/null', check=False)
            if active.rc:
                raise ProvisionError('legacy recovery cannot verify fail2ban sshd jail; reconcile manually')
    elif step == 'agent token':
        current = await ex.run(f'cat {AGENT_DIR}/token', check=False)
        if current.rc == 0:
            if current.out != ctx.token + '\n':
                raise ProvisionError('legacy recovery found a conflicting agent token; reconcile manually')
        else:
            raise ProvisionError('legacy recovery cannot verify agent token; reconcile manually')
    elif step == 'node key':
        if ctx.node.mgmt_mode in ('pull', 'auto'):
            stored = getattr(ctx.node, 'pull_public_key', None)
            if not stored and getattr(ctx.node, 'id', None) is not None:
                with ctx.session_factory() as session:
                    prior = session.execute(
                        select(ProvisionJob, ProvisionStep)
                        .join(ProvisionStep, ProvisionStep.job_id == ProvisionJob.id)
                        .where(ProvisionJob.node_id == ctx.node.id,
                               ProvisionJob.run_kind == 'legacy_recovery',
                               ProvisionJob.state.in_(('failed', 'cancelled')),
                               ProvisionStep.name == 'node key', ProvisionStep.state == 'ok')
                        .order_by(ProvisionJob.id.desc())
                    ).all()
                    for previous, row in prior:
                        if (previous.options or {}).get('legacy_recovery_job_id') == ctx.options.get('legacy_recovery_job_id'):
                            stored = (row.outputs or {}).get('pull_public_key')
                            if stored:
                                current = session.scalar(select(ProvisionJob).where(
                                    ProvisionJob.node_id == ctx.node.id,
                                    ProvisionJob.run_kind == 'legacy_recovery',
                                    ProvisionJob.state == 'running'))
                                if (not current or not current.checkpoint_context
                                        or previous.checkpoint_context != current.checkpoint_context):
                                    raise ProvisionError('legacy recovery key context changed; reconcile manually')
                                break
            private = f'{AGENT_DIR}/nodekey'
            public = private + '.pub'
            if not stored:
                raise ProvisionError('legacy recovery cannot establish node key ownership; reconcile manually')
            derived = await require(f'test -f {private} && test ! -L {private} && '
                                    f'test -f {public} && test ! -L {public} && '
                                    f'ssh-keygen -y -f {private}', 'node private key')
            published = await require(f'cat {public}', 'node public key')
            key = ' '.join(derived.split()[:2])
            if (not key.startswith('ssh-ed25519 ') or len(key.split()) != 2
                    or ' '.join(published.split()[:2]) != key or (stored and stored != key)):
                raise ProvisionError('legacy recovery cannot verify stored node public key; reconcile manually')
            ctx.extra['pull_public_key'] = key
    elif step == 'agent image':
        ref = ctx.options.get('image') or ctx.settings.agent_image
        inspection = await ex.run(f"docker image inspect --format '{{{{.Id}}}}' {shlex.quote(ref)}", check=False)
        if inspection.rc:
            raise ProvisionError('legacy recovery cannot verify agent image; reconcile manually')
        image_id = inspection.out.strip()
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
            raise ProvisionError('legacy recovery cannot verify agent image ID')
        expected = ctx.options.get('expected_image_id')
        if expected and expected != image_id:
            raise ProvisionError('legacy recovery agent image ID differs from the requested image')
        digest = ctx.options.get('image_digest') or (ref if '@sha256:' in ref else None)
        if digest:
            command = "docker image inspect --format '{{join .RepoDigests \" \"}}' " + shlex.quote(ref)
            digests = await require(command, 'agent image digest')
            if not any(item.endswith('@' + digest.rsplit('@', 1)[-1]) for item in digests.split()):
                raise ProvisionError('legacy recovery cannot verify requested image digest')
        version = ctx.options.get('agent_version')
        if not version:
            label = await ex.run(
                "docker image inspect --format '{{index .Config.Labels \"org.opencontainers.image.version\"}}' "
                + shlex.quote(ref), check=False)
            version = label.out.strip()
            if version in ('', '<no value>', '<nil>'):
                version = image_id
        ctx.extra.update(image=ref, image_id=image_id, agent_image_id=image_id, agent_version=version)
    elif step == 'agent container':
        image_id = ctx.extra['image_id']
        cmd, mounts = agent_command(ctx)
        spec = hashlib.sha256(repr((image_id, image_id, cmd, mounts,
            hashlib.sha256(ctx.token.encode()).hexdigest())).encode()).hexdigest()
        command = "docker inspect -f '{{.State.Running}} {{index .Config.Labels \"wgoctopus.spec\"}}' " + CONTAINER
        current = await ex.run(command, check=False)
        if current.rc:
            raise ProvisionError('legacy recovery cannot verify running agent container; reconcile manually')
        if current.out != f'true {spec}\n':
            raise ProvisionError('legacy recovery found a conflicting agent container; reconcile manually')
    elif step == 'health check':
        from .provision_steps import wait_healthy
        await wait_healthy(ctx)
        return 'ok'
    ctx.log('current state verified; no legacy action replayed')
    return 'skipped'

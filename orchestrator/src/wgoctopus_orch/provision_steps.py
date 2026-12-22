"""Idempotent host provisioning steps executed over SSH (Debian/Ubuntu)."""
import asyncio
import hashlib
import re
import shlex
from pathlib import Path

from .provision import ProvisionError, Step
from .provision_addresses import addresses, hop_network
from .ssh_identity import ApprovedIdentitySnapshot

AGENT_DIR = "/etc/wgoctopus"
CONTAINER = "wgoctopus-agent"
STATE_VOLUME = "wgoctopus-agent-state"
BASE_PACKAGES = "ca-certificates curl gnupg iproute2 iptables openssh-client"


def sh(script):
    """Wrap a multi-line script so it runs under POSIX sh with errexit."""
    return f"sh -ec {shlex.quote(script)}"


async def detect(ctx):
    ex = ctx.executor
    res = await ex.run(". /etc/os-release; echo \"$ID $VERSION_CODENAME $(uname -m)\"")
    distro, codename, arch = (res.out.split() + ["", "", ""])[:3]
    if arch not in {"x86_64", "aarch64"}:
        raise ProvisionError(f"unsupported architecture: {arch}")
    if not ex.use_sudo:
        who = (await ex.run("id -u")).out.strip()
        if who != "0":
            raise ProvisionError("connect as root or use a sudo-capable user")
    else:
        if (await ex.run("true", check=False)).rc:
            raise ProvisionError("passwordless sudo is required")
    ctx.extra.update(distro=distro, codename=codename, arch=arch)
    ctx.log(f"{distro} {codename} {arch}")


async def packages(ctx):
    ex = ctx.executor
    if ctx.extra["distro"] not in {"debian", "ubuntu"}:
        ctx.log(f"package setup skipped on unsupported distribution: {ctx.extra['distro']}")
        return "skipped"
    missing = (await ex.run(
        f"for p in {BASE_PACKAGES}; do dpkg -s $p >/dev/null 2>&1 || echo $p; done")).out.split()
    if missing:
        ctx.log("installing: " + " ".join(missing))
        await ex.run(sh("export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; "
                        f"apt-get install -y -qq {' '.join(missing)}"), timeout=600)
    conf = "net.ipv4.ip_forward = 1\n"
    cur = (await ex.run("cat /etc/sysctl.d/99-wgoctopus.conf 2>/dev/null", check=False)).out
    fwd = (await ex.run("cat /proc/sys/net/ipv4/ip_forward")).out.strip()
    if cur == conf and fwd == "1" and not missing:
        return "skipped"
    await ex.run("tee /etc/sysctl.d/99-wgoctopus.conf >/dev/null", stdin=conf.encode())
    await ex.run("sysctl -q -w net.ipv4.ip_forward=1")
    ctx.log("ip_forward enabled")


async def docker(ctx):
    ex = ctx.executor
    if (await ex.run("docker version --format '{{.Server.Version}}'", check=False)).rc == 0:
        ctx.log("docker already installed")
        return "skipped"
    if ctx.extra["distro"] not in {"debian", "ubuntu"}:
        raise ProvisionError("Docker must be installed before provisioning on this distribution")
    distro, codename = ctx.extra["distro"], ctx.extra["codename"]
    arch = "amd64" if ctx.extra["arch"] == "x86_64" else "arm64"
    repo = (f"Types: deb\nURIs: https://download.docker.com/linux/{distro}\nSuites: {codename}\n"
            f"Components: stable\nArchitectures: {arch}\nSigned-By: /etc/apt/keyrings/docker.asc\n")
    await ex.run(sh(f"install -m 0755 -d /etc/apt/keyrings; curl -fsSL -o /etc/apt/keyrings/docker.asc "
                    f"https://download.docker.com/linux/{distro}/gpg; chmod 0644 /etc/apt/keyrings/docker.asc"),
                 timeout=120)
    await ex.run("tee /etc/apt/sources.list.d/docker.sources >/dev/null", stdin=repo.encode())
    await ex.run(sh("export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; "
                    "apt-get install -y -qq docker-ce docker-ce-cli containerd.io; "
                    "systemctl enable --now docker"), timeout=900)
    ctx.log("docker installed")


async def mgmt_user(ctx):
    name = ctx.options.get("mgmt_user", "wgoctopus")
    if name == "root" or not name.replace("-", "").replace("_", "").isalnum() or len(name) > 32:
        raise ProvisionError("invalid mgmt_user")
    candidate_keys = ctx.extra.get("pending_candidate")
    if not candidate_keys:
        raise ProvisionError("durable pending management identity is required")
    private_key, pub = candidate_keys
    ctx.secrets.append(private_key)
    await _install_user(ctx, name, restricted_authorized_keys(pub, ctx.node.agent_port))
    verifier = getattr(ctx.executor, "verify_management", None)
    if not callable(verifier) or not callable(ctx.commit_handoff) or not callable(ctx.crypto_encrypt):
        raise ProvisionError("management SSH verification and durable handoff are required")
    from types import SimpleNamespace
    candidate = SimpleNamespace(**vars(ctx.node))
    candidate.ssh_user = name
    candidate.ssh_private_key_enc = ctx.crypto_encrypt(private_key)
    approval = getattr(ctx.executor, "approval", None)
    if not isinstance(approval, ApprovedIdentitySnapshot):
        raise ProvisionError("approved node identity is required for handoff")
    await verifier(candidate, ctx.settings)
    ctx.commit_handoff(name, private_key, pub, approval)
    ctx.extra["ssh_private_key"] = private_key
    ctx.log(f"management user {name} verified; bootstrap cleanup pending")


def restricted_authorized_keys(pub, agent_port):
    """Restrict the management key: local forwarding to the agent port only; no pty/agent/X11; exec allowed."""
    pub = " ".join(pub.split())
    return f'restrict,port-forwarding,permitopen="127.0.0.1:{int(agent_port)}" {pub}\n'


def fail2ban_jail(extra_ignoreip=()):
    """Render the sshd jail; fail2ban's default ignore entries stay first, extras deduplicated."""
    entries = []  # "127.0.0.0/8" is the normalized form of the default 127.0.0.1/8
    for item in ("127.0.0.1/8", "::1", *extra_ignoreip):
        if item not in entries and item != "127.0.0.0/8":
            entries.append(item)
    return ("[sshd]\nenabled = true\nmaxretry = 5\nbantime = 1h\nfindtime = 10m\nbackend = systemd\n"
            f"ignoreip = {' '.join(entries)}\n")


async def fail2ban(ctx):
    if ctx.options.get("harden") is not True:
        ctx.log("fail2ban hardening disabled")
        return "skipped"
    if ctx.extra.get("distro") not in {"debian", "ubuntu"}:
        ctx.log("fail2ban hardening skipped: unsupported distribution")
        return "skipped"
    ex = ctx.executor
    await ex.run("DEBIAN_FRONTEND=noninteractive apt-get update", timeout=600)
    await ex.run("DEBIAN_FRONTEND=noninteractive apt-get install -y python3-systemd", timeout=600)
    await ex.run("DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban", timeout=600)
    jail = fail2ban_jail(getattr(ctx.settings, "fail2ban_ignoreip", ()))
    await ex.run("install -d -m 0755 /etc/fail2ban/jail.d")
    await ex.run("tee /etc/fail2ban/jail.d/wgoctopus.conf >/dev/null", stdin=jail.encode())
    await ex.run("fail2ban-client -t")
    await ex.run("systemctl enable --now fail2ban")
    ready = await ex.run(sh("for attempt in 1 2 3 4 5; do "
        "if timeout 3 fail2ban-client ping; then exit 0; fi; "
        "if [ $attempt -lt 5 ]; then sleep 1; fi; done; "
        "echo 'fail2ban server did not become ready for reload' >&2; exit 1"), check=False, timeout=30)
    if ready.rc:
        raise ProvisionError(f"fail2ban startup failed: {(ready.err or ready.out)[-500:]}")
    await ex.run("systemctl reload fail2ban", timeout=30)
    result = await ex.run(sh("for attempt in 1 2 3 4 5; do "
        "if systemctl is-active --quiet fail2ban && fail2ban-client status sshd; then exit 0; fi; "
        "if [ $attempt -lt 5 ]; then sleep 1; fi; done; "
        "echo 'fail2ban sshd jail not ready after reload' >&2; exit 1"), check=False, timeout=30)
    if result.rc:
        raise ProvisionError(f"fail2ban sshd jail verification failed: {(result.err or result.out)[-500:]}")
    ctx.log("fail2ban sshd jail active")


async def harden(ctx):
    """Retire a confirmed bootstrap key or fail closed without a transport."""
    if ctx.options.get("harden") is not True:
        ctx.log("security hardening disabled")
        return "skipped"
    transport = getattr(ctx, "cleanup_transport", None)
    if transport is not None:
        from .provision_cleanup_transaction import retire_bootstrap_key
        await retire_bootstrap_key(transport, ctx.node.id, harden=True)
        ctx.log("bootstrap key retirement completed")
        return
    bootstrap_user = getattr(ctx.executor, "bootstrap_user", None)
    if bootstrap_user:
        helper = Path(__file__).with_name("provision_cleanup_inspect.py").read_text()
        try:
            await ctx.executor.run(f"python3 -c {shlex.quote(helper)} {shlex.quote(bootstrap_user)}")
        except Exception as exc:
            raise ProvisionError("bootstrap authorized_keys inspection refused; manual action required") from exc
        ctx.log("bootstrap authorized_keys inspected; automatic retirement remains unavailable")
    raise ProvisionError("bootstrap cleanup pending; safe journaled retirement is not yet available")
    if ctx.extra.get("distro") not in {"debian", "ubuntu"}:
        ctx.log("security hardening skipped: unsupported distribution")
        return "skipped"
    ex = ctx.executor
    ssh_port = int(ctx.node.ssh_port)
    user = ctx.options.get("mgmt_user", "wgoctopus")
    config = (
        f"AllowUsers {user}\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "PubkeyAuthentication yes\n"
        "AllowTcpForwarding local\n"
        "X11Forwarding no\n"
        "MaxAuthTries 3\n"
        "LoginGraceTime 30\n"
    )
    await _harden_sshd(ctx, user, config)
    await ex.run("DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban iptables-persistent libpam-pwquality")
    jail = fail2ban_jail(getattr(ctx.settings, "fail2ban_ignoreip", ()))
    await ex.run("install -d -m 0755 /etc/fail2ban/jail.d")
    await ex.run("tee /etc/fail2ban/jail.d/wgoctopus.conf >/dev/null", stdin=jail.encode())
    await ex.run("systemctl enable --now fail2ban; systemctl reload fail2ban")
    ignore = "".join(f"iptables -A WGOCTOPUS-SSH -s {shlex.quote(ip)} -j RETURN\n"
                     for ip in getattr(ctx.settings, "fail2ban_ignoreip", ()) if ":" not in ip)
    firewall = (
        "#!/bin/sh\n"
        "iptables -N WGOCTOPUS-INPUT 2>/dev/null || true\n"
        "iptables -N WGOCTOPUS-SSH 2>/dev/null || true\n"
        "iptables -F WGOCTOPUS-INPUT\n"
        "iptables -F WGOCTOPUS-SSH\n"
        + ignore +
        "iptables -A WGOCTOPUS-SSH -m conntrack --ctstate NEW "
        "-m hashlimit --hashlimit-above 6/minute --hashlimit-burst 10 "
        "--hashlimit-mode srcip --hashlimit-name wgoctopus_ssh -j DROP\n"
        f"iptables -A WGOCTOPUS-INPUT -p tcp --dport {ssh_port} -j WGOCTOPUS-SSH\n"
        f"iptables -A WGOCTOPUS-INPUT -p tcp --dport {ctx.node.agent_port} ! -i lo -j DROP\n"
        "iptables -A WGOCTOPUS-INPUT -j RETURN\n"
        "iptables -C INPUT -j WGOCTOPUS-INPUT 2>/dev/null || iptables -I INPUT 1 -j WGOCTOPUS-INPUT\n"
    )
    await ex.run("install -d -m 0755 /usr/local/sbin")
    await ex.run("tee /usr/local/sbin/wgoctopus-iptables >/dev/null", stdin=firewall.encode())
    await ex.run("chmod 0755 /usr/local/sbin/wgoctopus-iptables; /usr/local/sbin/wgoctopus-iptables")
    await ex.run("tee /etc/systemd/system/wgoctopus-iptables.service >/dev/null", stdin=(
        b"[Unit]\nDescription=WGoctopus input firewall rules\nAfter=network-pre.target\n"
        b"Before=network.target\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/wgoctopus-iptables\n"
        b"RemainAfterExit=yes\n[Install]\nWantedBy=multi-user.target\n"))
    await ex.run("systemctl daemon-reload; systemctl enable wgoctopus-iptables")
    await ex.run("tee /etc/security/faillock.conf >/dev/null",
                 stdin=b"deny = 5\nunlock_time = 900\nfail_interval = 900\n")
    await ex.run("tee /etc/security/pwquality.conf >/dev/null", stdin=b"minlen = 14\n")
    await ex.run("grep -q 'pam_wheel.so.*group=sudo' /etc/pam.d/su || "
                 "printf '\\nauth required pam_wheel.so use_uid group=sudo\\n' >> /etc/pam.d/su")
    ctx.log("SSH, fail2ban, persistent firewall and PAM safeguards configured")


async def _harden_sshd(ctx, user, config):
    ex = ctx.executor
    if user == "root" or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", user):
        raise ProvisionError("invalid mgmt_user")
    backup = (await ex.run(sh("umask 077; mktemp -d /tmp/wgoctopus-sshd.XXXXXXXXXX"))).out.strip()
    if not re.fullmatch(r"/tmp/wgoctopus-sshd\.[A-Za-z0-9]+", backup):
        raise ProvisionError("could not create SSH configuration backup")
    policy = "/etc/ssh/wgoctopus-hardening.conf"
    legacy = "/etc/ssh/sshd_config.d/99-wgoctopus-hardening.conf"
    await ex.run(sh(f"cp -p /etc/ssh/sshd_config {backup}/main; "
                    f"if [ -e {policy} ]; then cp -p {policy} {backup}/policy; fi; "
                    f"if [ -e {legacy} ]; then cp -p {legacy} {backup}/legacy; fi"))
    try:
        script = r'''
main=/etc/ssh/sshd_config
tmp=$(mktemp /etc/ssh/.wgoctopus-config.XXXXXXXXXX)
trap 'rm -f "$tmp"' EXIT
printf '%s\n' 'Include /etc/ssh/wgoctopus-hardening.conf' > "$tmp"
awk 'tolower($1) == "include" && $2 == "/etc/ssh/wgoctopus-hardening.conf" && NF == 2 { next } { print }' "$main" >> "$tmp"
cat > /etc/ssh/wgoctopus-hardening.conf
chmod 0644 /etc/ssh/wgoctopus-hardening.conf
cat "$tmp" > "$main"
rm -f /etc/ssh/sshd_config.d/99-wgoctopus-hardening.conf
'''
        await ex.run(sh(script), stdin=config.encode())
        if (await ex.run("sshd -t", check=False)).rc:
            raise ProvisionError("sshd configuration validation failed")
        conn = getattr(ex, "conn", None)
        if conn:
            connection = (await conn.run("printf '%s' \"$SSH_CONNECTION\"", check=False)).stdout.split()
        else:
            connection = (await ex.run("printf '%s' \"$SSH_CONNECTION\"")).out.split()
        if len(connection) != 4:
            raise ProvisionError("cannot determine SSH connection context")
        address, _, local_address, local_port = connection
        context = f"user={user},host={address},addr={address},laddr={local_address},lport={local_port}"
        result = await ex.run(f"sshd -T -C {shlex.quote(context)}", check=False)
        effective = dict(line.split(None, 1) for line in result.out.splitlines() if len(line.split(None, 1)) == 2)
        expected = {"permitrootlogin": "no", "passwordauthentication": "no",
                    "kbdinteractiveauthentication": "no", "pubkeyauthentication": "yes",
                    "allowtcpforwarding": "local", "x11forwarding": "no",
                    "maxauthtries": "3", "logingracetime": "30"}
        if result.rc or any(effective.get(key) != value for key, value in expected.items()):
            raise ProvisionError("sshd effective configuration does not match hardening policy")
        allowusers = [entry for line in result.out.splitlines()
                      if line.startswith("allowusers ") for entry in line.split()[1:]]
        if set(allowusers) != {user}:
            raise ProvisionError("sshd effective AllowUsers differs from management user")
        root_context = context.replace(f"user={user},", "user=root,", 1)
        root_result = await ex.run(f"sshd -T -C {shlex.quote(root_context)}", check=False)
        if root_result.rc or "permitrootlogin no" not in root_result.out.splitlines():
            raise ProvisionError("sshd effective root login policy does not match")
        await ex.run("systemctl reload ssh 2>/dev/null || systemctl reload sshd")
        verifier = getattr(ex, "verify_management", None)
        if verifier is None:
            raise ProvisionError("management SSH verification unavailable")
        original_user = ctx.node.ssh_user
        ctx.node.ssh_user = user
        try:
            await verifier(ctx.node, ctx.settings)
        finally:
            ctx.node.ssh_user = original_user
    except BaseException:
        rollback = (f"cp -p {backup}/main /etc/ssh/sshd_config; "
                    f"if [ -f {backup}/policy ]; then cp -p {backup}/policy {policy}; "
                    f"else rm -f {policy}; fi; "
                    f"if [ -f {backup}/legacy ]; then cp -p {backup}/legacy {legacy}; "
                    f"else rm -f {legacy}; fi; "
                    "systemctl reload ssh 2>/dev/null || systemctl reload sshd")
        try:
            await asyncio.shield(ex.run(sh(rollback)))
        except Exception as error:
            raise ProvisionError(f"SSH rollback failed; backup retained at {backup}: {error}") from error
        raise
    await ex.run(sh(f"rm -f {backup}/main {backup}/policy {backup}/legacy; rmdir {backup}"))


async def _install_user(ctx, name, line):
    ex = ctx.executor
    q = shlex.quote(name)
    helper = Path(__file__).with_name("provision_key_install.py").read_text()
    await ex.run(f"python3 -c {shlex.quote(helper)} {q}", stdin=line.encode())
    await ex.run(sh(_sudoers_install_script(name)))


def _sudoers_install_script(name, directory="/etc/sudoers.d"):
    """Validate a temporary policy before publishing without replacing a collision."""
    destination = shlex.quote(f"{directory}/wgoctopus-{name}")
    template = shlex.quote(f"{directory}/.wgoctopus-XXXXXX")
    policy = shlex.quote(f"{name} ALL=(ALL) NOPASSWD:ALL")
    return (
        f"tmp=$(mktemp {template}); trap 'rm -f -- \"$tmp\"' EXIT HUP INT TERM; "
        f"printf '%s\n' {policy} > \"$tmp\"; chmod 0440 \"$tmp\"; "
        f"visudo -cf \"$tmp\"; ln -T -- \"$tmp\" {destination} || "
        "{ echo 'sudoers collision; inspect the existing policy and resolve it manually' >&2; exit 1; }"
    )


async def token(ctx):
    ex = ctx.executor
    await ex.run(f"install -d -m 0700 {AGENT_DIR}")
    want = ctx.token + "\n"
    cur = (await ex.run(f"cat {AGENT_DIR}/token 2>/dev/null", check=False)).out
    if cur == want:
        return "skipped"
    await ex.run(sh(f"umask 077; cat > {AGENT_DIR}/token.new; mv {AGENT_DIR}/token.new {AGENT_DIR}/token"),
                 stdin=want.encode())
    ctx.log("agent token installed")


async def pull_key(ctx):
    if ctx.node.mgmt_mode not in {"pull", "auto"}:
        return "skipped"
    ex = ctx.executor
    await ex.run(sh(f"test -f {AGENT_DIR}/nodekey || ssh-keygen -q -t ed25519 -N '' -C wgoctopus-{ctx.node.name} "
                    f"-f {AGENT_DIR}/nodekey; chmod 0600 {AGENT_DIR}/nodekey"))
    pub = (await ex.run(f"cat {AGENT_DIR}/nodekey.pub")).out.strip()
    ctx.extra["pull_public_key"] = " ".join(pub.split()[:2])
    ctx.log("node key ready")


async def image(ctx):
    ex = ctx.executor
    ref = ctx.options.get("image") or ctx.settings.agent_image
    ctx.extra["image"] = ref
    mode = ctx.options.get("delivery_mode") or (
        "push" if ctx.options.get("image_archive") else ctx.settings.agent_delivery_mode
    )
    if mode not in {"pull", "push"}:
        raise ProvisionError("delivery_mode must be pull or push")
    archive = ctx.options.get("image_archive") if mode == "push" else None
    expected_id = ctx.options.get("expected_image_id")
    digest_ref = ctx.options.get("image_digest") or (ref if "@sha256:" in ref else None)
    if digest_ref and not re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", digest_ref):
        raise ProvisionError("image digest must be repository@sha256:<64 lowercase hex>")
    expected_digest = digest_ref.rsplit("@", 1)[-1] if digest_ref else None
    inspect_id = f"docker image inspect --format '{{{{.Id}}}}' {shlex.quote(ref)}"
    async def record_image(image_id):
        version = ctx.options.get("agent_version")
        if not version:
            label = await ex.run(
                "docker image inspect --format '{{index .Config.Labels \"org.opencontainers.image.version\"}}' "
                + shlex.quote(ref), check=False,
            )
            version = label.out.strip()
            if version in {"", "<no value>", "<nil>"}:
                version = image_id
        ctx.extra.update(agent_image_id=image_id, agent_version=version, image_id=image_id)

    present_id = (await ex.run(inspect_id, check=False)).out.strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", present_id):
        present_id = ""
    if present_id and not ctx.options.get("force_image"):
        if expected_id and present_id == expected_id:
            await record_image(present_id)
            return "skipped"
        if not expected_id and not expected_digest:
            ctx.log(f"warning: no expected image digest configured; using existing image {present_id}")
            await record_image(present_id)
            return "skipped"
    if archive:
        if not Path(archive).is_file():
            raise ProvisionError("image archive not found on the orchestrator")
        await ex.run("docker load", stdin_path=Path(archive), timeout=1800)
        ctx.log("image uploaded")
    else:
        await ex.run(f"docker pull {shlex.quote(ref)}", timeout=900)
        ctx.log("image pulled")
    actual_id = (await ex.run(inspect_id)).out.strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", actual_id):
        raise ProvisionError("docker image inspect did not return a valid image ID")
    if expected_id and actual_id != expected_id:
        raise ProvisionError(f"agent image ID mismatch: expected {expected_id}, got {actual_id}")
    if expected_digest:
        repo_digests = (await ex.run(
            f"docker image inspect --format '{{{{join .RepoDigests \" \"}}}}' {shlex.quote(ref)}"
        )).out.split()
        if not any(item.endswith("@" + expected_digest) for item in repo_digests):
            raise ProvisionError(f"agent image digest mismatch: expected {digest_ref}")
    elif not expected_id:
        ctx.log(f"warning: no expected image digest configured; loaded image ID {actual_id}")
    await record_image(actual_id)


def agent_command(ctx):
    cmd = ["--listen", f"127.0.0.1:{ctx.node.agent_port}", "--token-file", "/run/token"]
    if ctx.node.kind == "hop":
        cmd.append("--hop-enabled")
    mounts = [f"{STATE_VOLUME}:/var/lib/wgoctopus", f"{AGENT_DIR}/token:/run/token:ro"]
    if ctx.node.mgmt_mode in {"pull", "auto"} and ctx.options.get("pull_server"):
        host_key = ctx.options.get("pull_host_key")
        if not host_key:
            raise ProvisionError("pull_host_key is required with pull_server")
        cmd += ["--pull-server", ctx.options["pull_server"], "--pull-user", ctx.node.name,
                "--pull-key-file", "/run/nodekey", "--pull-host-key", host_key]
        mounts.append(f"{AGENT_DIR}/nodekey:/run/nodekey:ro")
    elif ctx.node.mgmt_mode == "pull":
        raise ProvisionError("mgmt_mode pull requires the pull_server and pull_host_key options")
    return cmd, mounts


async def run_agent(ctx):
    ex = ctx.executor
    ref = ctx.extra["image"]
    cmd, mounts = agent_command(ctx)
    spec = hashlib.sha256(repr((ref, ctx.extra.get("image_id"), cmd, mounts,
                               hashlib.sha256(ctx.token.encode()).hexdigest())).encode()).hexdigest()
    cur = (await ex.run(f"docker inspect -f '{{{{.State.Running}}}} {{{{index .Config.Labels \"wgoctopus.spec\"}}}}' "
                        f"{CONTAINER} 2>/dev/null", check=False)).out.split()
    if cur == ["true", spec] and not ctx.options.get("agent_update"):
        return "skipped"
    args = ["docker", "run", "-d", "--name", CONTAINER, "--restart", "unless-stopped", "--network", "host",
            "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--label", f"wgoctopus.spec={spec}"]
    for m in mounts:
        args += ["-v", m]
    args += [ref, *cmd]
    await ex.run(f"docker rm -f {CONTAINER} >/dev/null 2>&1 || true")
    await ex.run(" ".join(shlex.quote(a) for a in args))
    ctx.log("agent container started")


async def wait_healthy(ctx):
    ex = ctx.executor
    url = f"http://127.0.0.1:{ctx.node.agent_port}/healthz"
    for _ in range(int(ctx.options.get("health_attempts", 30))):
        if (await ex.run(f"curl -fsS -m 3 {url}", check=False)).rc == 0:
            ctx.log("agent healthy")
            return
        await asyncio.sleep(ctx.options.get("health_interval", 1))
    raise ProvisionError("agent did not become healthy")


STEPS = [Step("detect", detect), Step("addresses", addresses), Step("hop network", hop_network), Step("packages", packages), Step("docker", docker),
         Step("management user", mgmt_user), Step("host security", harden), Step("fail2ban", fail2ban),
         Step("agent token", token), Step("node key", pull_key),
         Step("agent image", image), Step("agent container", run_agent), Step("health check", wait_healthy)]

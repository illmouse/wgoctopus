"""Install the orchestrator's node binaries as a systemd service."""
import json
from pathlib import Path

from .provision import ProvisionError
from .provision_steps import agent_command, sh


def unit_arg(value):
    # systemd expands percent specifiers even in quoted arguments.
    return json.dumps(str(value).replace('%', '%%').replace('$', '$$'), ensure_ascii=False)


async def run_systemd_agent(ctx):
    ex = ctx.executor
    if ctx.extra["distro"] not in {"debian", "ubuntu"}:
        raise ProvisionError("systemd provisioning requires Debian or Ubuntu")
    if (await ex.run("test -d /run/systemd/system && command -v systemctl >/dev/null", check=False)).rc:
        raise ProvisionError("systemd must be running on the node")
    conflict = await ex.run("command -v docker >/dev/null && docker inspect -f '{{.State.Running}}' wgoctopus-agent 2>/dev/null | grep -qx true", check=False)
    if conflict.rc == 0:
        raise ProvisionError("stop the existing Docker agent before systemd provisioning")
    cmd, _ = agent_command(ctx)
    paths = {"/run/token": "/etc/wgoctopus/token", "/run/nodekey": "/etc/wgoctopus/nodekey"}
    cmd = [paths.get(arg, arg) for arg in cmd]
    cmd += ["--state-dir", "/var/lib/wgoctopus"]
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[ctx.extra["arch"]]
    root = Path("/app/node-binaries") / arch
    artifacts = [(root / name, name) for name in ("wgoctopus-agent", "amneziawg-go")]
    if any(not path.is_file() for path, _ in artifacts):
        raise ProvisionError("node binaries for this architecture are missing from the orchestrator")
    unit = ("[Unit]\nDescription=WGoctopus node agent\nAfter=network-online.target\nWants=network-online.target\n\n"
            "[Service]\nType=simple\nUser=root\nExecStart=" +
            " ".join(unit_arg(arg) for arg in ["/usr/local/bin/wgoctopus-agent", *cmd]) +
            "\nEnvironment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
            "RestartPreventExitStatus=78\nRestart=on-failure\nRestartSec=3\n"
            "RuntimeDirectory=amneziawg\nRuntimeDirectoryMode=0700\n"
            "StateDirectory=wgoctopus\nStateDirectoryMode=0700\nUMask=0077\n\n"
            "[Install]\nWantedBy=multi-user.target\n")
    await ex.run(sh("install -d -m 0700 /var/lib/wgoctopus /etc/wgoctopus; install -d -m 0755 /usr/local/bin"))
    for path, name in artifacts:
        await ex.run(sh(f"umask 077; cat > /usr/local/bin/.{name}.wgoctopus-new; chmod 0755 /usr/local/bin/.{name}.wgoctopus-new"), stdin_path=path, timeout=600)
    loaded = await ex.run("systemctl show -p LoadState --value wgoctopus-agent.service", check=False)
    if loaded.out.strip() not in {"", "not-found"}:
        await ex.run("systemctl stop wgoctopus-agent.service")
    for _, name in artifacts:
        await ex.run(f"mv -f /usr/local/bin/.{name}.wgoctopus-new /usr/local/bin/{name}")
    await ex.run(sh("umask 022; cat > /etc/systemd/system/.wgoctopus-agent.service.new; chmod 0644 /etc/systemd/system/.wgoctopus-agent.service.new; mv -f /etc/systemd/system/.wgoctopus-agent.service.new /etc/systemd/system/wgoctopus-agent.service"), stdin=unit.encode())
    await ex.run("systemctl daemon-reload && systemctl enable --now wgoctopus-agent.service")
    ctx.log("agent systemd service started")

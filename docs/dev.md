# Local development

Agent development requires Go 1.24 and Docker for image builds.

## Prerequisites and checks

Install Make, Go 1.24, and Python 3. For schema validation, install Python `jsonschema`. Run:

```sh
make help
make schema-check
make agent-test
make agent-image
bash -n scripts/ship-image.sh
```

Without `jsonschema`, `schema-check` reports a warning and checks that the example is valid JSON only.

## Unit tests and lint

Run these sequentially. Each `*-test` and `*-lint` target runs in Docker (Python 3.12) except `agent-test`, which runs the Go smoke check and builds every package locally:

```sh
make agent-test   # Go: authenticated state read/apply smoke + build all packages
make orch-test    # orchestrator smoke: fresh migrations, readiness/auth, fake agent, bulk peer UI
make orch-lint
make bot-test     # bot smoke: startup wiring + mocked device create flow
make bot-lint
```

The component suites are smoke-only on purpose: they cover normal paths and the checks themselves finish in seconds once dependencies are installed, not exhaustive unit/integration coverage. Prometheus rule and dashboard checks are outside component CI; see [`../examples/monitoring/README.md`](../examples/monitoring/README.md) for the manual `promtool`/JSON checks.

## Web UI changes

Read and follow [ux-ui-guidelines.md](ux-ui-guidelines.md) before changing
templates, `static/app.css`, or `static/app.js`. Every UI change must pass its
test checklist at 320/768/1280 px and with a keyboard. Keep the server-rendered
Jinja2 + HTMX setup: do not add a Node build chain, a CDN, or inline script/style.
For agent roles, clean-clone setup, and the verified Tabler workflow, see
[the frontend workflow](tabler-frontend-workflow.md) and
[repo-owned frontend agent policy](frontend-agent-policy.md).

## Local orchestrator stand

Run `make orch-dev` (Python 3.12+; Docker is the fallback). It creates `orchestrator/.venv`, uses the SQLite database `orchestrator/.dev/dev.db`, applies migrations, seeds dev data, and starts Uvicorn with auto-reload on `http://127.0.0.1:8080`. To reset data, stop the server and delete `orchestrator/.dev/dev.db`.

Local accounts: `admin / dev-admin-password`, `operator / dev-operator-password`, `viewer / dev-viewer-password`. These secrets are fixed and unsafe for external access. OIDC and Telegram are not configured, and the stand does not run real SSH commands against test services or nodes.

## End-to-end agent test

Run `make e2e` to exercise the agent locally with Docker. To run against a dedicated test host, run `scripts/e2e.sh ssh user@test-host` (override `SSH_OPTS` if needed). The test starts and removes its own container, link, and owned firewall rules; use only a disposable test host.

## Orchestrator end-to-end test

Run `make e2e-orch HOST=root@<test-host>` to test the orchestrator against a real agent over SSH. The script builds missing images, ships the agent unless `E2E_SKIP_SHIP=1`, and cleans up its containers, `woct0`, owned firewall rules, and `/opt/woct-test`. It checks host firewall counts and container IDs before and after; use only the designated disposable test host.

## Manual image delivery

## Hop-mode end-to-end test

Run against a disposable test host only; it exercises iptables and removes its test state during cleanup:

```sh
make e2e-hop HOST=root@test-host
```

The target is supplied at invocation time. SSH uses `~/.ssh/id_rsa` and `StrictHostKeyChecking=accept-new` by default; set `SSH_OPTS` to override.

`make e2e-orch-hop HOST=root@<test-host>` exercises the orchestrator driving a real hop agent over SSH, including backend switching, restart persistence, and cleanup checks. Its legacy conntrack-flush assertion is obsolete and may fail: the agent preserves entries whose ownership it cannot establish. The script ships the agent image unless `E2E_SKIP_SHIP=1` and removes only uniquely named resources; use only a dedicated disposable host.

`make e2e-probe HOST=root@<test-host>` tests a client-mode peer handshake between two agents on one disposable host. It ships the image unless `E2E_SKIP_SHIP=1`; SSH options and protected container IDs can be set with `SSH_OPTS` and `E2E_PROTECTED_IDS`.

`make e2e-awg3` (or `make e2e-awg3 HOST=root@<test-host>`) checks AWG 3.x fields against the real daemon, including live UAPI values, dangerous-change acknowledgement, persistence, and cleanup. SSH defaults and image shipping follow the other E2E scripts; set `E2E_SKIP_SHIP=1` to use the image already on the host. Use only a disposable test host.

`make e2e-orch-probe HOST=root@<test-host>` validates the synthetic probe end to end through a real hop, including path break/restore and event transitions. It creates uniquely named test resources and removes them on exit; run only on a disposable test host.

`make e2e-orch-failover HOST=root@<test-host>` validates failover with confirmation end to end: hop, active and standby backends, a runner with a probe, and the orchestrator in `confirm` mode. It stops the active backend, waits for probe DOWN and a pending proposal, checks that nothing switches without confirmation, confirms via API, and verifies the hop DNAT moves to the standby, the probe returns UP and no duplicate proposals appear. Cleanup is verified against the iptables baseline.

## Manual image delivery

Build an image locally, then transfer and load it on a remote test host with Docker access and SSH access:

```sh
make ship IMAGE=example:tag HOST=user@host
```

Build with `make agent-image`, then run `make ship IMAGE=wgoctopus-agent:dev HOST=user@test-host`. The helper streams `docker save` over SSH into `docker load`; it does not deploy or start the image. Confirm image and target before use. This is a manual test workflow, not a release pipeline.

Production example (create `/etc/wgoctopus/token` securely before launch):

```sh
docker run -d --name wgoctopus-agent --restart unless-stopped \
  --network host --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 -v wgoctopus-state:/var/lib/wgoctopus \
  -v /etc/wgoctopus/token:/run/secrets/wgoctopus-token:ro \
  wgoctopus-agent:dev --listen 10.8.0.2:8080 \
  --token-file /run/secrets/wgoctopus-token
```

Compose equivalent:

```yaml
services:
  agent:
    image: wgoctopus-agent:dev
    restart: unless-stopped
    network_mode: host
    cap_add: [NET_ADMIN]
    devices: [/dev/net/tun:/dev/net/tun]
    sysctls: { net.ipv4.ip_forward: "1" }
    volumes:
      - wgoctopus-state:/var/lib/wgoctopus
      - /etc/wgoctopus/token:/run/secrets/wgoctopus-token:ro
    command: ["--listen", "10.8.0.2:8080", "--token-file", "/run/secrets/wgoctopus-token"]
volumes:
  wgoctopus-state:
```

## Pull-mode e2e

`make e2e-orch-provision HOST=root@host` needs an empty host with Docker installed: the local orchestrator provisions it over SSH (agent image delivered via `docker load` from an archive, restricted management user, token file, agent container), reconciles the node through the restricted user, checks that re-provisioning is idempotent (same container, steps skipped, login as the original `login_user`), and cleans the host.

`make e2e-orch-pull HOST=root@host` starts a local orchestrator with `WGOCTOPUS_PULL_LISTEN`, forwards that listener to the host with `ssh -R`, and runs a real agent there with `--pull-*` flags. It checks connect/deny, reconciliation only through the tunnel, reconnect after orchestrator and agent restarts, `auto` fallback from a closed SSH port, loss/recovery of the tunnel, and host cleanup (firewall baseline and containers unchanged).
# GitHub Container Registry images

GitHub Actions builds `ghcr.io/illmouse/wgoctopus-agent` and
`ghcr.io/illmouse/wgoctopus-orchestrator` for relevant agent/orchestrator changes
and `v*` version tags. Pull requests build without publishing; branch and version
tags are published to GHCR. Set each package's visibility to **Public** in its
GitHub package settings to allow unauthenticated pulls; private packages require
registry authentication.

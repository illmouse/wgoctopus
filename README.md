<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="img/logo_black.png">
    <img src="img/logo.png" alt="wgoctopus" width="240">
  </picture>
</p>

# wgoctopus

An orchestrator for fleets of AmneziaWG (AWG 3.1) nodes and UDP hop forwarders. It keeps the desired configuration centrally, renders and reconciles node state, monitors liveness, and fails instances over to standby nodes. Nodes are stateless: a fresh node receives its complete desired state from the orchestrator.

**Status: pre-production.** Local and staging use have been exercised; production readiness has not been established. Deployment is subject to an explicit operational decision.

## Components

- **Agent** — Go service colocated with `amneziawg-go`; manages multiple AWG interfaces through UAPI, runs the UDP hop forwarder (`--hop-enabled`), and exposes an authenticated management API. Supports push and pull management modes.
- **Orchestrator** — Python/FastAPI service with a SQLite store; owns configuration, rendering, reconciliation, health checks, synthetic probes, failover, alerts, the REST API (`/v1`), and the web UI.
- **Bot** — optional Telegram bot module (`bot/`, python-telegram-bot) for chat-based management.
- **Management** — over SSH, not a management WireGuard. The orchestrator pushes to agents through an SSH tunnel, or agents dial in with an outbound reverse tunnel (pull mode).
- **Hop** — UDP DNAT forwarder implemented in the agent (`internal/hop`), with backend switching controlled by the orchestrator.

```text
                     +---------------------------+
                     | Orchestrator              |
                     | API / store / reconciler  |
                     +-------------+-------------+
                                   | desired state (management network)
                  +----------------+----------------+
                  |                                 |
          +-------v--------+                 +------v-------+
          | Node: agent +  |                 | UDP hop      |
          | AWG daemon     |                 | forwarder    |
          +-------+--------+                 +------+-------+
                  |                                  |
                  +--------- client UDP path --------+
```

## Development

Requirements: Make, Python 3, and optionally `jsonschema` for schema validation. See [docs/dev.md](docs/dev.md). All web UI changes must follow [docs/ux-ui-guidelines.md](docs/ux-ui-guidelines.md).

```sh
make help
make schema-check
make agent-test
make orch-test
make orch-dev                    # local orchestrator on http://127.0.0.1:8080
make agent-image
make orchestrator-image
make ship IMAGE=example:tag HOST=user@host
```

## Repository layout

- `agent/` — agent Dockerfile and README; Go sources are in `cmd/` and `internal/`
- `orchestrator/` — FastAPI control plane, web UI, migrations, and tests
- `bot/` — Telegram bot module
- `schema/` — desired-state contract and example
- `docs/` — architecture, schema, local development (`dev.md`), and roadmap
- `deploy/` — bootstrap example and deployment notes (no manifests shipped; deploy as you like)
- `scripts/` — local development helpers

## License

MIT; see [LICENSE](LICENSE).

## Credits

The AWG parameter generator (algorithms, I1–I5 profiles, parameter descriptions) is adapted from
[Any-Tech-ARCHITECT](https://github.com/VAIPROG/Any-Tech-ARCHITECT) by VAI_PROG (Vadim), MIT License.
See [NOTICE](NOTICE) and [docs/third-party-awg-generator.md](docs/third-party-awg-generator.md).

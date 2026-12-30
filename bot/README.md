# wgoctopus-bot

Telegram peer-management bot; it communicates only with the orchestrator REST API. Configure `BOT_TOKEN`, `ORCH_URL`, `ORCH_TOKEN`, and `BOT_INSTANCE`. Credentials may alternatively use `_FILE` variables. Seed `ADMIN_USERNAMES` and `USERNAMES` as comma-separated lowercase Telegram usernames before start; the bot service itself does not have a separate initialization API bootstrap yet. Admins see only their own device list in this stage because the API has no all-devices endpoint.

Build with `make bot-image`; run tests with `make bot-test` and lint with `make bot-lint`.

## Failover confirmation (single bot)

The orchestrator only *sends* failover proposals (with Confirm/Reject inline buttons, `WGOCTOPUS_TELEGRAM_FAILOVER_BUTTONS`); it must NOT poll the same token (`WGOCTOPUS_TELEGRAM_BUTTONS=false`). This bot receives the `fo:c:<id>` / `fo:r:<id>` callbacks, allows them for admins only and calls `POST /v1/failovers/{id}/confirm|reject` with `by=telegram` and the admin's username. Set `WGOCTOPUS_TELEGRAM_CHAT_ID` to the admins' chat ids (comma-separated) and use the same `BOT_TOKEN`.

### Coordinated upgrade for instance-specific limit requests

The limit-request API requires an explicit `instance_id`. Stop the bot during
a maintenance window, back up the database, upgrade and migrate the
orchestrator, deploy the matching bot, then restart it. Old bots cannot submit
limit requests to the new API; new bots must not submit them to an old
orchestrator, which may ignore the instance and change the default limit.
Never select an instance automatically. Decline pending legacy requests without
an instance and ask users to submit new requests for the intended instance.

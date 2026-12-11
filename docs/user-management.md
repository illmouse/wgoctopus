# User management UI

All users live in one `users` table (migration `0017_unified_users`), which merges former web accounts and bot users. A user has a role, a `config_limit`, an optional web login (local password or OIDC), and an optional Telegram identity (`tg_username`, `tg_id`). Per-instance access is stored in `user_instance_access` (migration `0018_user_instance_access`), with an optional `device_limit` per user and instance (`-1` or greater).

Roles, highest to lowest: `admin`, `operator`, `viewer`, `user`.

- **admin** — creates, updates (role, status, limit, language), enables/disables, and deletes users; resets web passwords; grants instance access; reassigns device owners.
- **operator** — can open the Users and Accounts pages, read-only.
- **viewer** — cannot open the Users or Devices pages.
- **user** — sees only its own devices on instances it can access.

Rules:

- Creating a user with the admin role requires a linked identity: a Telegram ID or an enabled web login.
- Deleting a user removes that user's devices (peers) through the service layer. The last admin cannot be deleted.
- The last enabled local admin cannot be demoted, disabled, or deleted. Admins cannot demote, disable, or turn off web access for, or delete, their own account.
- Every mutation form requires the session CSRF token.

## Approval notifications

Approving an access request schedules one Telegram message in `telegram_notifications` (migration `0029_telegram_notifications`) in the same transaction as the approval. The bot claims due rows with `POST /v1/bot/notifications/claim` (one row per claim) over its authenticated API channel, sends the localized "access granted" message, and acknowledges with the lease generation. A conditional claim and ACK (`id` + `status=sending` + `attempts`) mean a stale or concurrent worker cannot acknowledge a newer lease. Transient failures retry with backoff (at most five attempts); Telegram rejections such as a blocked bot are closed as `failed` so later recipients continue to be delivered.

Delivery is **at-least-once**, not exactly-once: a crash after Telegram accepts a message but before the ACK commits can produce a duplicate. There is no automatic replay of historic approvals.

Approvals handled inside the bot send `X-WGOCTOPUS-NOTIFY: 0` because the callback already sends the message directly. New API callers can request a notification with `X-WGOCTOPUS-NOTIFY: 1`. For legacy API calls without the header, supplying a Telegram admin id keeps the old bot's inline behavior without a duplicate. Web UI notifications require both the updated orchestrator to queue them and the updated bot to deliver them.

A single missed **Web UI** approval can be queued once with the replay endpoint. It requires the request to be an approved access request with no Telegram admin id, matching `web.request_approve` audit evidence around the decision timestamp, and an active Telegram user whose username matches the request. It is idempotent: an existing row is returned, including a terminal `failed` row. Replay never resets `attempts` or retries a terminal delivery, so a stale ACK cannot match a re-used generation.

```bash
curl -X POST "$ORCH_URL/v1/bot/notifications/replay" \
  -H "Authorization: Bearer $ORCH_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"request_id": 123}'
```

Replay returns an error when the audit evidence is missing, for example after event retention prunes an older approval (7 days by default).

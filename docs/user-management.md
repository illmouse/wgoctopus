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

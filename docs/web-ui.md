# Admin web UI, bootstrap and host provisioning (stage 7)

## User journey

1. Deploy the orchestrator in your own environment (k3s, Docker).
2. Either open the web UI and log in, or provide a single `bootstrap.yaml` (plus secret env vars / files) for an unattended setup.
3. Describe instances, hosts and placements; trigger provisioning of new hosts. The orchestrator installs Docker and the agent over SSH and then manages the host through the agent.

The UI supports administrators and operators, plus scoped end-user access to granted instances and owned devices.

Administrators can manage verified agent image archives at `/ui/agent-images`
and choose pull/push delivery per node provisioning. The global default is
`WGOCTOPUS_AGENT_DELIVERY_MODE=pull`; archive files are stored under
`WGOCTOPUS_AGENT_IMAGE_STORE_DIR` (default `./agent-images`), which should be
persisted with the orchestrator data. Node details show the installed agent
version and provide an admin-only Update agent action. It recreates the agent
container while retaining its named state volume; pinning node configuration
does not prevent an independent agent update.

## Decisions

| Topic | Decision |
|---|---|
| Frontend | Server-rendered Jinja2 templates + HTMX served by the orchestrator itself. No Node build chain, one image. The REST API stays the single source of behaviour; pages call the same service layer. |
| Authentication | Local admin accounts (password hash stored in the DB, scrypt) and OIDC login (authorization code + PKCE). The static admin bearer token stays for the bot and automation, API only. |
| OIDC authorization | Users are provisioned on first login. Groups from a configurable claim map to roles via config: `admin`, `operator`, `viewer`. No match => access denied. Roles are re-evaluated on every login. |
| Sessions | Signed, HttpOnly, SameSite=Lax cookie with server-side session id; CSRF token on every state-changing form/HTMX request. |
| Host provisioning | The orchestrator installs everything itself over SSH (asyncssh), as idempotent steps, executed as a background job with a persisted log. |
| Bootstrap | One declarative YAML, applied at start and on demand; upsert by name, no deletion unless `prune: true`. |

## Roles

- `viewer`: read everything except secrets.
- `operator`: viewer + manage peers, switch active node, confirm failover, trigger reconcile.
- `admin`: operator + manage instances, nodes, hops, users, provisioning and bootstrap apply.
- `user`: dashboard plus only granted instances and their own devices; administrators grant/revoke instance access and configure the per-instance device limit from Users or Instance details.

### Dashboard and profile

The dashboard starts with orchestrator readiness and the latest recorded
successful configuration sync, when available. **Needs attention** links to
failover proposals awaiting a decision for operators and admins, followed by
pending access and device-limit requests for admins. Instance and node tables
show status within the user's access. Nodes show connection and configuration
status separately. Readiness and pending decisions refresh in place; the
inventory is a snapshot from page load.

On data tables, use the column headings to sort, or the sort control on
narrow screens. Search and filters run across all matching records on
paginated pages and return you to the first page of results.

Open **Profile** from the user menu to change the theme or display time zone.
Every signed-in role can use the browser time zone or choose an IANA zone.
Preferences are stored in the browser; timestamps keep a canonical UTC
`datetime` attribute and the server-rendered UTC fallback.

Device actions are shown for operators/admins and for users on their own
devices. Peer tables use horizontal scrolling at wider widths and a labelled
card layout below 576px.

Node details include revision history and redacted diffs with the previous revision. Administrators can restore a snapshot (which creates a new revision and pins the node) or Unpin to publish staged changes. Pinned nodes are badged in the node list; automatic reconcile is blocked until unpinned.

Devices and instance peer tables show persisted online state, handshake age, and cumulative received/sent traffic in human-readable units. At wider widths tables scroll inside the card and long cells wrap; below 576px they become labelled cards. Snapshots refresh from the active node when older than 15 seconds; unavailable scrapes leave totals intact and display the snapshot as stale.

Secrets (private keys, tokens, SSH keys) are never rendered in the UI; the peer client config download is an explicit audited action (already an event).

On **New instance**, set **Client DNS** before creating the instance. On an existing instance, **Disconnect** detaches a node placement while keeping the node and peer configurations.

## Local authentication

`POST /auth/login` accepts `{username,password}` and sets the `wgoctopus_session` cookie; `GET /auth/me` reports the current identity and CSRF token, and `POST /auth/logout` requires `X-CSRF-Token`. Sessions use absolute and idle expiry. `/v1` continues to require its static bearer token; web-account API routes remain compatible. The admin-only `/ui/users` page manages unified users, Telegram links and optional web access; `/ui/accounts` redirects there. Bootstrap the first local admin with `WGOCTOPUS_WEB_ADMIN_PASSWORD` or `_FILE` (file takes precedence), optionally set `WGOCTOPUS_WEB_ADMIN_USERNAME`. While that password is set the admin account is env-managed: a changed env value is re-applied at start (WARNING in the log), and changing that account's password through the UI or `PATCH /v1/web-accounts/{username}` is refused with 409 `password_locked_by_env`. Without the env password the UI owns it.

### First-run setup page

With no admin and no configured admin password (and the web UI on) the app shows `/setup`: token (from the log or `<data_dir>/setup.token`), username, password, confirm. Success creates the first admin, signs the browser in and closes setup permanently. Details, limits and the recovery CLI (`reset-admin`, `reset-token`): [configuration.md](configuration.md#zero-env-start-setup-mode-and-recovery-8a3-stages-3-4).


### SSH keys

Admin page `/ui/ssh-keys` (**Settings → Administration → SSH keys**): table (name, public key, fingerprint, source, created, default, delete with confirmation), a generate form (ed25519, name only), an import form (name, private key, optional passphrase; validated, encrypted, never shown again, never echoed back on errors) and "make default"/"clear default" buttons. The button "Import from key file" appears only when `WGOCTOPUS_SSH_KEY_FILE` is set and the file exists, and copies the file into the database only when clicked. While `WGOCTOPUS_SSH_KEY_FILE` is set it takes precedence and the default cannot be changed (the page says so). Deleting the default key or a key referenced by a node is refused. The node create form has an "SSH key" select ("Default (global key)" or a stored key); the key's public key must already be in the host's `authorized_keys`. The "SSH user" field has no default: it is required for push/auto and ignored (together with the other SSH fields, which the page hides) for pull nodes. REST and resolution order: [configuration.md](configuration.md#ssh-keys-in-the-database-8a4-part-2-implemented).

### Events

Admin-only page `/ui/events` (**Settings → Administration → Events**) shows
the retained audit history, newest first by default, with translated event
descriptions and links to subjects when available. It does not render raw event
payloads. A period selector offers the last 24 hours, 7 days, 30
days, or whole retention; the page states the current retention. Search and
sorting apply to all matching retained events. Pagination uses an opaque
keyset cursor with the active sort column and event ID as the tie-breaker.
The default time sort uses the `(ts, id)` index. Empty periods show
the shared empty state. The page is admin-only because it exposes the full
audit trail, and it is served with `Cache-Control: no-store` like every UI page.
Retention is configurable in **Settings → retention**
(`events_retention_days`, default 7); see
[configuration.md](configuration.md#event-retention-implemented).

### Settings
Open `/ui/settings` from **Settings** in the sidebar. Section tabs stay visible
while you work in one section. **Administration** groups Bootstrap, API Tokens,
Events, and SSH Keys. A link is shown only when your role can open it.
Viewers and operators see only the Administration section.

Admins can edit settings one key at a time. Each key shows its source, allowed
values, and help; environment-managed keys are locked and changes requiring a
restart are marked. Secret fields can replace the stored value without
displaying it. **Revert to default** removes the stored value. See
[configuration.md](configuration.md#settings-api-and-ui-8a5-implemented) for
source precedence and validation.

### API tokens

Admin page `/ui/api-tokens` (**Settings → Administration → API tokens**): table (name, prefix, created, last used, expiry, status, source; the env token appears as a locked entry), create form (name, optional expiry in days) and a revoke button with confirmation. The creation response renders the page once with the plaintext token (`Cache-Control: no-store`, no redirect, never in a URL, flash or log); reloading never shows it again. REST: `GET /v1/api-tokens`, `POST /v1/api-tokens` `{name, expires_in_days?}` (201, plaintext in `token` once), `DELETE /v1/api-tokens/{id}` (revoke, idempotent; 409 `last_token` for the last active token without an env token). Details: [configuration.md](configuration.md#api-token-without-env).

## Bootstrap YAML

Mounted as a file (`WGOCTOPUS_BOOTSTRAP_FILE`). Applied on start when `WGOCTOPUS_BOOTSTRAP_APPLY=true` (default) and via `POST /v1/bootstrap/apply` (supports `dry_run`). Secrets are referenced, never inlined: `{env: NAME}` or `{file: /path}`.

`settings.values` seeds application settings by registry key (for example `reconcile_interval`, `failover_mode`, `telegram_chat_id`). Each key is inserted only if the database has no value for it, so edits made later in the UI/API are never overwritten and a re-apply changes nothing; keys set by the environment are skipped with a warning. Unknown keys, environment-only keys, invalid values and literal secrets are validation errors; secret keys (`telegram_token`, `web_admin_password`, `oidc_client_secret`, ...) take `{env: NAME}` or `{file: PATH}`. `prune` does not remove seeded settings. See [configuration.md](configuration.md).

```yaml
version: 1
settings:
  prune: false              # delete objects missing from the file (default false)
  values:                   # seed-once application settings (registry keys; never overwrite UI edits)
    reconcile_interval: 60
    failover_mode: confirm
    telegram_token: {env: TELEGRAM_BOT_TOKEN}   # secrets only by reference: {env: NAME} or {file: PATH}
instances:
  - name: awg-main
    listen_port: 13440
    address: 10.100.0.1/24
    awg_version: "3.1"      # generation settings used only at creation
    cps_profile: quic_initial
    endpoint_host: vpn.example.org
    mtu: 1280
nodes:
  - name: node-1
    kind: awg               # awg | hop
    mgmt_mode: push         # push | pull | auto
    ssh: {host: 203.0.113.10, port: 22, user: root}
    backend_ip: 203.0.113.10
  - name: hop-1
    kind: hop
    wan_interface: eth0
    hop_ip: 198.51.100.5
    ssh: {host: 198.51.100.5, user: root}
placements:
  - {instance: awg-main, node: node-1, role: active}
hop_links:
  - {hop: hop-1, instance: awg-main}
users:                      # bot users
  - {username: alice, role: admin}
```

Rules: strict schema validation runs before writes; re-applying unchanged data is a no-op; imported private keys are only accepted through the offline import CLI. Node entries also accept `protected: true` and `provision: {...}` (options listed in api.md, `auto: true` provisions the node at start). The SSH key used by the orchestrator is global (`WGOCTOPUS_SSH_KEY_FILE` or the default key in `/ui/ssh-keys`, host keys via known_hosts or `WGOCTOPUS_SSH_TOFU`); the agent image comes from `WGOCTOPUS_AGENT_IMAGE` or the `image`/`image_archive` options.

## Host provisioning over SSH

Input: node record with SSH access (host, port, user, key reference). Steps (each idempotent, each logged, stop on first failure, resumable by re-run):

1. connect, TOFU/pinned host key, detect OS (Debian/Ubuntu supported), check root or passwordless sudo;
2. base packages and sysctl (`ip_forward=1`);
3. Docker engine (official repo) if missing;
4. management user and authorized key for the orchestrator (`restrict,port-forwarding,permitopen="127.0.0.1:18080"`), so day-2 control does not need root;
5. agent token file (generated, stored encrypted in the DB), agent image: pull from the registry by default, or choose an uploaded and digest-verified compressed archive for push delivery;
6. run the agent container (hop flag for hops, pull flags for pull mode);
7. wait for `/healthz`, switch the node to normal reconcile.

After provisioning the root key is no longer needed. Jobs are stored in the DB (`provision_jobs`, `provision_steps`), visible in the UI with live log, and never log secrets. Production hosts can be protected with `protected: true` in the node record; provisioning them requires explicit confirmation.

The node card has an "IP addresses" section (admin can add/delete addresses: address, prefix, interface, static/dynamic mode, optional gateway; badges for mode and state) and an "Egress source IP (SNAT)" dropdown (Auto or a registered address). A current unregistered override remains selected, including when the registry is empty, with a warning: registry absence does not prove host absence; explicitly run Check addresses (Check IP), review the results and add the address if appropriate. No registration or host change is automatic. A node override takes precedence over the instance default; Auto inherits that default, and the agent uses MASQUERADE when neither is set. The node create form has an "Additional IPs" textarea (one per line, optional `/prefix`). The "Check addresses" button re-scans the node over SSH (no host changes), refreshes the state badges, warns about DHCP (dynamic) addresses and lists addresses "found on node, not registered" with an Add button (registers them as `source=discovered`). Routes (admin, CSRF): `POST /ui/nodes/{id}/addresses/scan`, `POST /ui/nodes/{id}/addresses/discovered`, `POST /ui/nodes/{id}/addresses`, `POST /ui/nodes/{id}/addresses/{addr_id}/delete`, `POST /ui/nodes/{id}/snat`. Instance defaults can be edited in the instance network settings.

Egress (secondary IP, policy routing) stays an optional step driven by node fields (`egress_interface`, `snat_ip`, `gateway`).

## Stages

7.1 bootstrap YAML (schema, loader, API, tests); 7.2 SSH provisioning + e2e on the test host; 7.3 web authentication (7.3 done); 7.4 web UI pages in chunks (7.4a skeleton: done; 7.4b nodes + provisioning with live log: done; 7.4c instances + peers: done; 7.4d failover + requests + bootstrap: done); backups (see roadmap, Stage 8). Deployment manifests are out of scope.

## UI skeleton (7.4a)

`webui.py` mounts the pages when `WGOCTOPUS_WEB_ENABLED` is true (otherwise `/`, `/login`, `/ui/` and `/static` are 404). Templates and static files live inside the package (`templates/`, `static/`, shipped as package data); `htmx.min.js` 2.0.4 is vendored, there is no CDN or build chain. Routes: `GET /` (redirect), `GET /login` (local form, SSO button when OIDC is enabled), `GET /ui/` (dashboard: instances, peers, nodes by state, recent events), `GET /ui/fragments/status` (HTMX refresh every 10 s, 401 without a session). Pages read the session cookie only; the bearer token does not open them and the session cookie does not open `/v1`. Every page response carries a strict CSP (`default-src 'self'`, no inline script), `X-Frame-Options: DENY`, `nosniff` and `no-store`; HTMX requests get `X-CSRF-Token` from a `<meta>` tag via `htmx:configRequest`. Jinja2 autoescape is on.


## OIDC login

Authorization code flow with PKCE (S256). Enabled when `WGOCTOPUS_OIDC_ISSUER`, `_CLIENT_ID`, `_REDIRECT_URL` (the public URL of `/auth/oidc/callback`) and `_ROLE_MAP` are set.

| Variable | Default | Meaning |
|---|---|---|
| `WGOCTOPUS_OIDC_ISSUER` | - | Issuer URL; endpoints come from `/.well-known/openid-configuration` and must share its scheme and `issuer` value. |
| `WGOCTOPUS_OIDC_CLIENT_ID`, `WGOCTOPUS_OIDC_CLIENT_SECRET[_FILE]` | - | Confidential client credentials (secret via `client_secret_post`; file wins). |
| `WGOCTOPUS_OIDC_REDIRECT_URL` | - | Registered redirect URI. |
| `WGOCTOPUS_OIDC_SCOPES` | `openid profile email groups` | Requested scopes. |
| `WGOCTOPUS_OIDC_GROUPS_CLAIM` | `groups` | ID-token claim with the group list. |
| `WGOCTOPUS_OIDC_USERNAME_CLAIM` | `preferred_username` | Account name; falls back to `email`, then `sub`. |
| `WGOCTOPUS_OIDC_ROLE_MAP` | - | `group=role` pairs, e.g. `wg-admins=admin,wg-ops=operator`; highest matching role wins; no match = denied. |

Endpoints: `GET /auth/methods`, `GET /auth/oidc/login` (303 to the IdP, state bound to a short-lived HttpOnly cookie), `GET /auth/oidc/callback` (verifies state, exchanges the code with the PKCE verifier, validates the ID token: RS/ES/PS algorithms only, signature via JWKS with one refetch on unknown key, `iss`, `aud`, `exp`, `iat`, `nonce`; then creates a session and redirects to `/`). Accounts are provisioned at the first login (`source=oidc`, no password) and the role is re-evaluated on every login. A disabled account, a name already used by another account, or a missing group mapping is denied (event `web.login_denied` with a reason, no tokens or claims logged). Failures return generic `oidc_denied` (403) or 502 for IdP/network errors.

## Nodes and provisioning pages (7.4b)

- `GET /ui/nodes` (viewer): table of nodes with reconciler state, health, last seen and applied/desired revision; `GET /ui/fragments/nodes` refreshes it every 10 s.
- `GET /ui/nodes/{id}` (viewer): node details (never the agent token or private keys), recent provisioning jobs, and for admins on SSH-managed nodes a **Provision** button. Protected nodes show a danger button that asks for browser confirmation and posts `?confirm=true`; without it the server answers `confirmation required`.
- `POST /ui/nodes/{id}/provision` (admin, CSRF): creates the job from the node's stored provision options (the `auto` flag is dropped), starts it in the background, audits `web.provision_start`, and answers `HX-Redirect` to the job page. Business errors (already in progress, confirmation required) come back as an inline message.
- `GET /ui/jobs/{id}` and `GET /ui/fragments/jobs/{id}` (admin only, logs can contain host details): steps with state and log; the fragment re-polls every 2 s only while the job is `queued` or `running`. `POST /ui/jobs/{id}/cancel` (admin, CSRF) cancels a running job and audits `web.provision_cancel`.
- Operators and viewers see job states on the node page but cannot open logs or start jobs (403 page / bare 403 for fragments).

## Instances and peers pages (7.4c)

- `GET /ui/instances` and `GET /ui/instances/{id}` (viewer): instance parameters (public key, endpoint, MTU, egress; obfuscation is summarised, the header protection key only as "set"), placements with roles, and a paginated peer table (50 per page, `?offset=`).
- Operator actions (CSRF, audited with the actor name): `POST /ui/instances/{id}/switch?node_id=` (event `web.switch`), `POST /ui/instances/{id}/peers` (form body `name`, optional `owner`; `web.peer_add`), `POST /ui/peers/{id}/enabled?value=true|false` (`web.peer_enabled`), `POST /ui/peers/{id}/delete` (`web.peer_delete`, browser confirmation), and the instance peer table's multi-select bulk delete `POST /ui/instances/{id}/peers/delete` (repeated `peer_ids` field, one `web.peer_delete` event per peer, browser confirmation; selection is limited to the current page and every id is checked against the instance before anything is removed). Successful actions answer `HX-Refresh`; failures render inline. The bulk delete commits one transaction, then reconciles the instance's nodes.
- `GET /ui/peers/{id}/config` (operator): the explicit client-config download, `text/plain` attachment, `no-store`, recorded as `peer.config_issued` with `{"by": username}`.
- The handlers call the same functions as `/v1` (`add_peer_op`, `peer_enabled_op`, `peer_remove_op`, `peer_config_op`, `switch_op` in `api.py`), so validation and reconciler kicks are identical.
- Admins can create instances, nodes, and placements from the list/detail pages. Forms use the same `service.create_instance`, `service.create_node`, and `service.place` operations as the API; invalid/conflicting input is rejected and generated agent credentials are never shown. Editing and deletion remain API/bootstrap-only.

## Failover, requests and bootstrap pages (7.4d)

- `GET /ui/failover` (viewer): failover settings, pending proposals (instance, hop, from/to node, reason, expiry; refreshed every 10 s by `GET /ui/fragments/failover`) and a paginated history (`?state=`, `?offset=`, 50 per page). Operators get Confirm/Reject: `POST /ui/failovers/{id}/confirm|reject` (CSRF). The decision is recorded with `decided_by = "web"` and `actor = <username>` in the `failover.executed`/`failover.rejected` event, plus a `web.failover_confirm|reject` audit event. Engine errors (`expired`, `stale`, `no_candidate`, `not_pending`, `disabled`) are shown inline.
- `GET /ui/requests` (viewer, `?status=pending|approved|declined|all`, default pending, paginated): access and device-limit requests from the bot. Approving or declining creates or changes users, so `POST /ui/requests/{id}/approve` (form fields `instance_ids` and `default_limit`, default 3, `-1` unlimited; instance checkboxes are required for access requests and ignored for limit requests) and `POST /ui/requests/{id}/decline` are admin-only (`web.request_approve|decline`). Web admins have no Telegram identity, so `admin_id`/`admin_username` stay empty on the request row and the decision is attributed in the audit event. The bot's original Telegram notification messages are not edited.
- `GET /ui/bootstrap` (viewer): whether a file is configured (base name only), apply-on-start flag and the last apply summary. Admins can run `POST /ui/bootstrap/apply?dry_run=true|false`; it always applies the configured file (the UI never accepts a document) and renders names of created/updated/unchanged/pruned objects, never values. Validation errors list the offending paths. Audited as `web.bootstrap_apply`.
- The failover, approve/decline and bootstrap operations are shared with `/v1` (`failover_op`, `approve_request`/`decline_request`, `bootstrap_run` in `api.py`).

## Local UI stand

`scripts/ui-stand.sh up` starts the orchestrator from the working tree in Docker on http://127.0.0.1:18080/ with demo data and no real hosts (node agents point at an unreachable address, so provisioning and agent calls fail fast). Accounts: `admin`, `ops` (operator), `view` (viewer), password `stand-password-1`.

- `restart` picks up template and Python changes (the repo is mounted); `reset` then `up` restores the demo data; `logs`, `down`.
- Data lives in `/tmp/wgoctopus-ui-stand`; override with `UI_STAND_DIR` and `UI_STAND_PORT`.
- Seeded: 63 peers (more than one page), failover proposals in every state, access and limit requests (one with HTML in the name to check escaping).
- The failover evaluator cancels seeded pending proposals on its first pass, so `up` tops up two pending ones (`scripts/ui-stand/pending.py`) after startup; the evaluator interval is set to a day to keep them.

## AWG generator attribution

The Generate section on `/ui/instances/new` is based on [Any-Tech-ARCHITECT](https://github.com/VAIPROG/Any-Tech-ARCHITECT) (VAI_PROG, MIT) and links to it; see [third-party-awg-generator.md](third-party-awg-generator.md).


## Multi-IP nodes

Provisioning has an `addresses` step (after `detect`, skipped when the node has no registered addresses). It reads `ip -j addr show` (falls back to `ip -o addr show`) and, for every registered address:

- present on any interface: state `present`, empty `interface`/`prefix_len` are filled in. If the kernel marks it dynamic (DHCP / finite lifetime) the row becomes `mode=dynamic` and the step log warns that it will not be managed.
- absent and `mode=static`: added persistently, then verified; state `added` (or `missing` and a failed step if it is still absent). The interface is `interface` or the default-route interface; the prefix is `prefix_len`, else the prefix of the first static global address of that family on the interface, else `/32` (`/128`).
- absent and `dynamic`/`unknown`: state `missing`, nothing is changed.

The manager is detected in order: netplan, systemd-networkd, ifupdown, NetworkManager. Only files owned by wgoctopus are written: `/etc/netplan/90-wgoctopus-addresses.yaml` (0600, `netplan generate` then `netplan apply`, rolled back if generate fails, only for interfaces already defined in other netplan files), `/etc/systemd/network/<matching>.network.d/90-wgoctopus.conf` (+ `networkctl reload`), `/etc/network/interfaces.d/wgoctopus-addresses` (alias stanzas with `up ip addr add ... || true` / `down ip addr del ... || true`), or `nmcli connection modify <con> +ipv4.addresses ...` + `nmcli device reapply`. Every address is also added live with `ip addr add` (an existing address is not an error). If no manager is detected or no safe persistent route exists, the address is added live only and the log says it will NOT survive reboot.

It never removes or edits an existing address, route, DHCP setting or foreign config file, and only ever adds addresses on the interface that carries the SSH management address. Limits: netplan entries are written under `ethernets` only (bridges, bonds and VLAN definitions fall back to live-only), and a networkd `.network` file must match the interface by an exact `Name=`.

### Source routing for a secondary SNAT address

When an interface has `snat_ip` and that address is not the primary (first non-secondary global) address of the egress interface, plain SNAT is not enough: the NAT rewrite happens in POSTROUTING, after the routing decision, so forwarded client packets would still leave through the main-table default route and carry a source the upstream may drop. The agent therefore keeps, per interface:

- table `T = 10000 + fnv32a(<interface name>) % 10000` with `default via <gateway> dev <egress iface>`; the gateway is `egress_gateway` (rendered from the registered address' `gateway`), else the main-table default route of the egress interface. With no gateway the route is skipped, a warning is logged and nothing is installed.
- rules for both the client subnet (forwarded traffic) and `<snat_ip>/32` (locally generated and return traffic): `from <src> lookup main suppress_prefixlength 0` at priority `P = 20000 + 2*(T-10000)`, then `from <src> lookup T` at `P+1`. The suppress rule keeps connected and specific routes of main in effect and only bypasses its default route.

Equivalent commands:

```
ip route replace default via GW dev ETH table T
ip rule add from CLIENT_SUBNET lookup main suppress_prefixlength 0 priority P
ip rule add from CLIENT_SUBNET lookup T priority P+1
ip rule add from SNAT_IP/32 lookup main suppress_prefixlength 0 priority P
ip rule add from SNAT_IP/32 lookup T priority P+1
```

They are reconciled on every apply (no duplicates; stale rules are deleted when `snat_ip`/`egress_gateway`/subnet change) and removed when `snat_ip` is cleared, becomes the primary address, or the interface is removed. Table ids 10000-19999 and rule priorities 20000-39999 are reserved for wgoctopus. Inspect with `ip rule` and `ip route show table T`. Name hash collisions between two interfaces are not detected.

### Backend IP override and hop forwarding

The AWG node create/edit forms accept an optional Backend IP override. Leaving
it empty uses the SSH host if it is a usable unicast IPv4 address. The node
card shows the effective backend and whether it comes from SSH or an explicit
override. Clearing the override restores the default; it does not erase the
SSH host or alter SNAT. DNS names are not resolved for this purpose, IPv6 is
not supported by the hop forwarder, and pull nodes without a usable SSH IPv4
need an explicit Backend IP. The operator must choose an address reachable
from the hop.

Instance placements show the destination/source and include it in activation
confirmation for hop-linked instances. The instance and Failover pages show
separate hop forwarding readiness, including the target node and missing
backend reasons. Invalid active placement, switching, hop-link creation or
active backend edits are rejected by the server, not just the UI.
`Applied` / `IN_SYNC` means configuration delivery, not a successful handshake;
route readiness likewise does not replace probes or traffic verification.

Node provisioning protection can be changed by an admin on the node detail page. Protected nodes require explicit provisioning confirmation and are skipped by unattended startup provisioning. Protection does not stop reconciliation, routing, or other changes; changing it only updates the flag and audit event and does not start provisioning or reconciliation.

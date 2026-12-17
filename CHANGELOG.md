# Changelog

Notable changes are documented using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Earlier development history is available in Git.

## [Unreleased]

## [0.1.4-beta.7] - 2026-12-17

### Fixed

- Import a single classic AWG 1.0 or 2.0 SERVER.conf through the WebUI, preserving supported server and peer keys, preshared keys, client parameters, MTU and peer host routes. Imports reject unrepresentable configurations without partial writes.

### Upgrade

- Plain WireGuard configurations are excluded from this import; support is deferred to a separate change. Prerelease images do not update stable latest tags.

## [0.1.4-beta.6] - 2026-12-16

### Added

- Provision Fail2ban for SSH only when hardening is explicitly enabled, after management access is bound. Refresh apt indexes before installing its dependencies, bound startup readiness retries, and verify the actual SSH jail after reload.

### Upgrade

- Existing provisioning handoff and SSH cleanup requirements remain in effect. Prerelease images do not update stable latest tags.

## [0.1.4-beta.5] - 2026-12-16

### Fixed

- Preserve the hidden CSRF token when submitting the peer rename form.
- Return a controlled HTTP 400 response for malformed UTF-8 form data.

## [0.1.4-beta.4] - 2026-12-16

### Fixed

- Prevent changes to node SSH identity or management mode while provisioning is queued or running. Revalidate completed handoff identity and its encrypted cleanup recovery evidence before provisioning, before each step, and before reporting success, failing closed on drift or unverifiable evidence.

### Upgrade

- Completed legacy handoffs without a valid cleanup intent or recovery payload require manual reconciliation before reprovisioning. Authorized management key rotation also invalidates the recorded handoff evidence and requires manual reconciliation; do not erase cleanup intents to force retries. See `docs/provisioning-access.md` for recovery and trust boundaries.
- The migration 0032 backup, downgrade, bootstrap policy and operational limitations documented for 0.1.4-beta.3 still apply. Prerelease images do not update stable latest tags.

## [0.1.4-beta.3] - 2026-12-16

### Fixed

- Repair release-test fixtures for group-writable CI workspace ancestors and separate container filesystems without weakening production trust checks. Preserve Docker test exit status and upload failure logs.

- Preserve existing administrator accounts, authorized keys and sudoers files during provisioning; refuse unproven account or filesystem collisions.
- Verify independent management SSH and sudo access and commit the handoff before bootstrap key retirement. Reuse committed credentials and durable recovery state after partial failures without repeating a confirmed key removal.
- Keep bootstrap access with harden disabled; fail closed on ambiguous authentication, unsupported policies, target drift and unknown cleanup outcomes.
- Include pending provisioning keys and encrypted cleanup recovery payloads in data-key rotation.

### Added

- Guarded root public-key-only bootstrap retirement with encrypted durable intent, bounded SSH transport and a target-side recovery journal.
- SQLite multiprocess claim and bundled-engine AsyncSSH loopback regression coverage; provisioning tests in the Python 3.12 release gate.

### Upgrade

- Back up the database and retain its encryption key before migration 0032_provision_handoff. Downgrading drops pending candidates, handoffs and cleanup recovery state; resolve pending operations first.
- harden true now means only supported exact bootstrap-key retirement, not global SSH, firewall, PAM or fail2ban hardening. It requires explicit bootstrap_auth_policy keyonly and supported root-owned paths and effective sshd policy. Other cases fail closed.
- Process crashes can leave a running claim requiring operator investigation. Do not erase intents to force retries. See docs/provisioning-access.md for recovery and trust boundaries.
- PostgreSQL, live target provisioning and disposable-root permission scenarios have not been verified. Remaining fail2ban, rename-form, Amnezia parser and multi-IP reply-source issues are not included.
- Prerelease images do not update stable latest tags. Bot and agent publication does not automatically update deployed workloads.

## [0.1.4-beta.2] - 2026-12-16

### Fixed

- Preserve existing administrator accounts, authorized keys and sudoers files during provisioning; refuse unproven account or filesystem collisions.
- Verify independent management SSH and sudo access and commit the handoff before bootstrap key retirement. Reuse committed credentials and durable recovery state after partial failures without repeating a confirmed key removal.
- Keep bootstrap access with harden disabled; fail closed on ambiguous authentication, unsupported policies, target drift and unknown cleanup outcomes.
- Include pending provisioning keys and encrypted cleanup recovery payloads in data-key rotation.

### Added

- Guarded root public-key-only bootstrap retirement with encrypted durable intent, bounded SSH transport and a target-side recovery journal.
- SQLite multiprocess claim and bundled-engine AsyncSSH loopback regression coverage; provisioning tests in the Python 3.12 release gate.

### Upgrade

- Back up the database and retain its encryption key before migration 0032_provision_handoff. Downgrading drops pending candidates, handoffs and cleanup recovery state; resolve pending operations first.
- harden true now means only supported exact bootstrap-key retirement, not global SSH, firewall, PAM or fail2ban hardening. It requires explicit bootstrap_auth_policy keyonly and supported root-owned paths and effective sshd policy. Other cases fail closed.
- Process crashes can leave a running claim requiring operator investigation. Do not erase intents to force retries. See docs/provisioning-access.md for recovery and trust boundaries.
- PostgreSQL, live target provisioning and disposable-root permission scenarios have not been verified. Remaining fail2ban, rename-form, Amnezia parser and multi-IP reply-source issues are not included.
- Prerelease images do not update stable latest tags. Bot and agent publication does not automatically update deployed workloads.

## [0.1.4-beta.1] - 2026-12-15

### Added

- Allow administrators to change node protection in the WebUI with CSRF validation, audit events, and an explanation of the protection boundaries.

### Fixed

- Show the administrator Check IP action even when the node address registry is empty.
- Commit successful CLI legacy imports and roll back failed imports without deleting existing data.
- Keep ordinary peers visible when the system account is missing, and safely restore the disabled system account during startup and probe creation or import.
- Display and preserve an existing SNAT address outside the registry; distinguish omitted form values from an explicit switch to Auto without automatic network changes.

### Upgrade

- No database schema migration is introduced. Back up the database before production acceptance.
- Startup refuses a conflicting existing identity named system rather than changing its privileges; resolve such a conflict before upgrading.
- This prerelease does not include the unfinished provisioning and SSH-handoff changes or lossless Amnezia parser improvements. Existing provisioning behavior is unchanged.
- Prerelease images do not update stable latest tags.

## [0.1.3] - 2026-12-13

### Added

- Notify administrators when a Telegram user requests a limit change, and notify the requester of WebUI approval or decline.
- Support an optional Telegram topic using `telegram_message_thread_id` for orchestrator Telegram alerts. Configure it through Settings or `WGOCTOPUS_TELEGRAM_MESSAGE_THREAD_ID`; leave it blank to disable topic routing. Changes require an orchestrator restart.

### Upgrade

- Upgrade the bot before the orchestrator: older bots misclassify the new notification types. No database migration is expected.

## [0.1.2] - 2026-12-13

### Fixed

- Fix Telegram bot limit requests by including required nullable name fields, with regression test coverage.

## [0.1.1] - 2026-12-13

### Fixed

- Preserve wg-easy IPv4 client AWG defaults and per-peer overrides in generated configurations without changing server settings.

### Upgrade

- Upgrade the database to migration `0031_client_parameters`. Downgrading the schema discards imported client defaults and overrides; restore a matching database backup when rolling back.

## [0.1.0] - 2026-12-13

### Added

- Initial coordinated release of the orchestrator, agent, and optional Telegram bot.
- Central desired-state management, reconciliation, monitoring, failover, REST API, and web interface for AmneziaWG nodes and UDP hop forwarders.
- Agent support for AWG interfaces, UDP forwarding, and push or pull management over SSH.
- Tag-driven image publishing and a release manifest with immutable image digests for GitOps promotion.

### Notes

- This release is pre-production; production readiness has not been established. Restore drills and live monitoring verification remain operational work.

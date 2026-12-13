# Changelog

Notable changes are documented using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Earlier development history is available in Git.

## [Unreleased]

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

# Changelog

Notable changes are documented using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Earlier development history is available in Git.

## [Unreleased]

## [0.1.0] - 2026-12-13

### Added

- Initial coordinated release of the orchestrator, agent, and optional Telegram bot.
- Central desired-state management, reconciliation, monitoring, failover, REST API, and web interface for AmneziaWG nodes and UDP hop forwarders.
- Agent support for AWG interfaces, UDP forwarding, and push or pull management over SSH.
- Tag-driven image publishing and a release manifest with immutable image digests for GitOps promotion.

### Notes

- This release is pre-production; production readiness has not been established. Restore drills and live monitoring verification remain operational work.

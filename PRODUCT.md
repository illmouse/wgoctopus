# Product
<!-- impeccable:product-schema 1 -->
## Platform
web
## Users
Primary users are VPN operators and administrators who need to quickly identify problems, decide whether to fail over, handle user requests, and manage nodes and instances.
## Product Purpose
wgoctopus centrally manages fleets of AmneziaWG nodes and UDP hop forwarders. It reconciles desired configuration, monitors liveness, and supports instance failover to standby nodes. Success means operators can understand fleet health and act on operational issues from one control plane.
## Positioning
The orchestrator owns desired state and coordinates node configuration, health checks, and failover; agents remain stateless and receive their complete desired state from the orchestrator.
## Operating Context
The web UI is served by the orchestrator. Operators and administrators use it to inspect dashboard health and pending decisions, manage instances and nodes, review events, and respond to access/device requests. Administration and routine operation are role-scoped. The REST API remains the behavior source used by the pages.
## Capabilities and Constraints
- The UI uses server-rendered Jinja2 templates and HTMX; it has no Node build chain or CDN dependency.
- Local administrator accounts and OIDC are supported. UI sessions use a signed, HttpOnly cookie and state-changing requests require CSRF protection. The static admin bearer token is for API clients, not browser UI login.
- Roles include admin, operator, viewer, and scoped user access. Operators can manage peers, switch active nodes, confirm failover, and trigger reconciliation; admins also manage instances, nodes, users, provisioning, and bootstrap.
- Secrets are not rendered in the UI.
- Preserve established Tabler/Jinja/HTMX conventions and follow [docs/ux-ui-guidelines.md](docs/ux-ui-guidelines.md) as the authoritative UI implementation guidance.
- Deployment status is intentionally not recorded here.
## Brand Commitments
The existing product name is wgoctopus. Preserve the established UI patterns and the authoritative guidance in [docs/ux-ui-guidelines.md](docs/ux-ui-guidelines.md).
## Evidence on Hand
- [README.md](README.md): project purpose and component overview.
- [docs/web-ui.md](docs/web-ui.md): UI roles, workflows, and frontend/authentication decisions.
- [docs/ux-ui-guidelines.md](docs/ux-ui-guidelines.md): authoritative implementation guidance for web UI changes.
## Product Principles
- Make operational problems and pending decisions quick to identify.
- Support deliberate, role-appropriate failover and request handling.
- Keep desired state and fleet management centralized in the orchestrator.
- Preserve server-rendered behavior and established project UI conventions.
- Keep secrets out of rendered UI.

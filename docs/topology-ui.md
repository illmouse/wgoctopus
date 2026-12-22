# Dashboard topology and local acceptance

The dashboard `/ui/` embeds a compact topology card for session viewer,
operator and admin roles only. Ordinary users retain their scoped dashboard
with no graph, snapshot, graph assets or global data in HTML.
`/ui/topology` is a role-checked compatibility redirect to `/ui/#topology`;
there is no separate navigation entry. `/ui/topology/snapshot` retains its
session-only viewer/operator/admin authorization, security headers and CSP.

The card uses shared Tabler 1.7.5 components, existing typography and theme
tokens. All instances and shared physical nodes stay visible. Selection
highlights configured routes only. Independent hops are parallel, placement
membership is static and never forwarding, and unknown health stays unknown.
Refresh, zoom, fit and pause are accessible buttons; nodes can be dragged and
the background panned or wheel-zoomed. There is no inspector, click diagnosis,
node button list or expanded diagnostic section. A concise placement list is
server rendered and hidden only after successful graph initialization, so
no-JS and initialization failures retain meaningful accessible content.
No graph timestamps remain; dashboard timestamps retain the shared formatter.

The card is outside the dashboard's ten-second status fragment. Those swaps
do not remount/refetch the graph or lose selection. The existing status focus
guard now uses an external HTMX beforeRequest listener rather than an eval
trigger filter, preserving the strict CSP. Snapshot polling remains 15 seconds
after completion, with a ten-second timeout, no overlap and 30/60/120-second
backoff. Hidden documents stop motion and polling; returning refreshes. Pause
and reduced motion stop animation, not refresh. A 401/403 stops both. HTMX
cleanup disposes requests/timers/observers and canvases; persisted pagehide
suspends and pageshow resumes the same graph. Stable edge IDs use Cytoscape
move to reconnect failover endpoints.

## Disposable fixture

From `orchestrator/`, with project dev dependencies installed:

```sh
PYTHONPATH=src python dev/topology_fixture.py
```

This binds only `127.0.0.1:18766`, clears inherited WGOCTOPUS configuration,
creates a fresh temporary database and encryption key, and uses an inert
state-waiting reconciler (`await stop.wait()`). Health/failover/reconcile
network work is not started. It never uses real infrastructure. Restart
resets the fixture. The unrelated prototype on 18765 is not managed here.

Open http://127.0.0.1:18766/ui/ and log in as `fixture-viewer`, password
`synthetic-only-password`. A `fixture-admin` account with the same synthetic
password exists solely for acceptance-test mutations. These are fixture-only
credentials, not application defaults. Keep authentication on. Never bind
publicly or copy real secrets. Workstation access can use a loopback tunnel:

```sh
ssh -N -L 127.0.0.1:18766:127.0.0.1:18766 bastion@YOUR_BASTION
```

## Acceptance

Use Node and Playwright >=1.45 outside the checkout; no build chain is added.

```sh
PLAYWRIGHT_MODULE=/absolute/path/to/playwright node tests/topology_browser.cjs
ruff check src tests dev/topology_fixture.py
pytest -q tests/test_backend.py tests/test_smoke.py tests/test_topology.py tests/test_topology_ui.py
```

Browser evidence defaults to `dev/topology-evidence/dashboard-minimal`; use
`TOPOLOGY_EVIDENCE_DIR` to override. Prior evidence is not overwritten.
The script runs against the disposable fixture only and mutates synthetic
instances through authenticated CSRF-protected routes. It captures
1440/390/320 light/dark screenshots and a 320 no-JS screenshot, then writes
results.json on success. It checks configured-only motion, shared graph
counts, pause/reduced motion, selection persistence/removal fallback, real
refresh/create/delete and active-backend switching with stable ingress IDs
and actual Cytoscape endpoints, zoom/fit/pan/wheel, no inspection UI, status
fragment isolation, repeated HTMX cleanup/remount, non-overlap, timeout abort,
30/60/120-second backoff, 401/403 stop, real logout/401 and canvas disposal.

Visibility and persisted restoration use simulated browser API events, not
OS backgrounding or real back/forward-cache admission. Retry/timeout delays
use Playwright's virtual clock. Expected injected HTTP failure console
messages are recorded separately; unexpected browser errors fail.

Vendored Cytoscape pin, license, source and SHA-256 are in
`orchestrator/src/wgoctopus_orch/static/vendor/cytoscape/PROVENANCE.md`.
The wheel includes partials, translations, JS/CSS and vendor notices.
Acceptance does not establish real health, large-inventory performance,
screen-reader usability, Firefox/WebKit compatibility or production readiness.
No commit, push or deployment is part of this work; state-waiting remains.

## Readable v2 flow

The dashboard renders five left-to-right stages: conceptual clients with the
exact configured endpoint as entrance text, independent ingress hops, shared
AWG physical nodes, instance-scoped SNAT/MASQUERADE, and conceptual Internet.
Endpoint candidates remain dashed unknown associations without motion. Placement
edges are omitted from this minimal view; the selected instance's standby role
is dimmed and never creates forwarding. All physical nodes are deduplicated.
Only the v2 configured endpoint, explicit ingress/backend, and effective SNAT
allowlist is displayed. A configured source is not an observed public address;
MASQUERADE's dynamic source remains unknown. Icons are same-origin SVG assets
under the unchanged CSP. The instance selector and buttons are 44px high.

Acceptance evidence is in `orchestrator/dev/topology-evidence/readable-flow/`.
The local inert synthetic fixture is `http://127.0.0.1:18766/ui/`; it makes no
network probes. Mobile keeps labels legible and exposes the wide flow through
pan/zoom rather than overflowing the page. Persisted lifecycle/visibility tests
use simulated browser events, not proven BFCache admission.

## Local ELK comparison experiment

The accessible 44px Layout select offers **Readable flow** (unchanged default)
and **ELK layered**. Both use the same schema-2 graph, labels, icons, addresses,
selection, route classes, and deduplicated physical nodes. ELK uses layered RIGHT,
includes label dimensions and spacing, and never animates node placement. Selection
does not change layout. Explicit layout changes deliberately fit the graph; refresh
only recalculates when topology or label dimensions change, preserving pan/zoom.
Unchanged fifteen-second polls do not relayout. Errors/timeouts restore readable
flow with a translated live announcement and allow retry. Rapid toggles, data
changes and HTMX disposal cancel old writes through a generation guard and
the patched adapter cancellation check. There are no extra canvases or inspectors.

Reference inspected: https://cytoscape.org/cytoscape.js-elk/?demo=compound and
its demo-compound.js, current demo markup, pinned 2.3.0 adapter source/README,
elkjs 0.9.3 API and Tabler forms documentation (checked against installed 1.7.5).
The current upstream compound demo includes newer route rendering than 2.3.0.
This experiment intentionally uses plain layered layout, not fabricated compound
ownership: shared AWG/hop nodes belong to multiple routes and cannot be children
of several instance groups. Grouping disconnected conceptual clients/SNAT/Internet
would imply a misleading enclosure around shared infrastructure. Existing bezier
edges remain unchanged; this is a node placement comparison, not a claim to have
ported the newer demo's orthogonal edge route renderer. No route is removed or
serial forwarding invented.

Pins: Cytoscape 3.34.2 MIT, cytoscape-elk 2.3.0 MIT, elkjs 0.9.3 EPL-2.0.
Assets, notices and SHA-256 are in the existing vendor/cytoscape directory and
PROVENANCE.md. All are self-hosted under the unchanged CSP; no build chain.
The engine runs asynchronously through an in-process shim; cancellation prevents
stale commits but cannot preempt synchronous CPU work. Large inventories need
separate performance assessment. EPL source is available at the pinned upstream
source URL in provenance; elkjs itself is unmodified.

Read-only comparison acceptance: `PLAYWRIGHT_MODULE=/path/to/playwright node
tests/topology_elk_browser.cjs` from orchestrator. It freezes the same seeded
snapshot for readable/ELK screenshots in `dev/topology-evidence/elk-comparison`,
with no fixture DB mutation, restart or infrastructure calls. The original suite
mutates synthetic data and must only be run after the fixture owner finishes.
Local URL remains http://127.0.0.1:18766/ui/. This is not a production deployment.
Upstream main was c10c19a83abf7d94dcb39d4f26a939f9da28b72d when checked via
Gitea's read-only branch API; local HEAD/tracking main was 92909aa. No fetch,
merge, commit, push or Gitea mutation was performed.

### Resumed comparison verification

The read-only ELK harness now rejects through the adapter's actual engine by
requesting an unsupported algorithm, rather than patching a possibly replaced
global constructor after HTMX swaps. It additionally exercises the real ten-second
layout watchdog, unchanged fifteen-second polling, seeded explicit source addresses
and an intercepted unknown-source case. No fixture records are changed.

Important runtime gap: the existing fixture process predates the ELK Python catalog.
Its current layout controls display raw translation keys and failure announces the
old generic Unknown fallback. The harness records this separately as
PASS_WITH_RUNTIME_TRANSLATION_GAP, not a clean UI pass; it verifies the served
announcement contract without injecting translations or ignoring browser errors.
Fresh-process Python rendering tests verify the new labels. The fixture was not
restarted because preserving its seeded state was required. A separately authorized
fresh runtime is needed to verify translated browser labels and failure prose.

Twelve same-data screenshots compare readable/ELK at 1440, 390 and 320 pixels in
light/dark. Readable retains predictable instance rows; ELK separates the selected
parallel ingress branches but reorders disconnected components. Keep readable as
the default. Mobile intentionally shows a pannable client-side slice rather than
shrinking all labels to fit. Endpoint ports can wrap across lines in both layouts.
These screenshots do not prove full-route visibility on mobile or superior ELK
readability. Results and command exit logs are under
`orchestrator/dev/topology-evidence/elk-comparison/`; prior runs are preserved.

The resumed wheel build uses PEP 517 build isolation (the runtime venv lacks
setuptools); no project dependency/configuration change was needed. Wheel contents
are compared byte-for-byte with graph assets, translations, templates and vendor
licenses/provenance. The original mutation-heavy browser suite was not rerun, to
preserve fixture records; its read-only comparisons and lifecycle cases are covered
by the ELK harness, not a claim of renewed create/delete acceptance.

## Approved circle presentation

The owner-approved presentation supersedes the earlier five-stage view above.
All visible entities are circles with soft fills, contrasting rims and original
same-origin SVGs inside: people/groups, ingress routers, an original A-in-shield
(not official AmneziaWG branding), and Internet globes. Client subtitles contain
only the instance name. Physical labels show name, kind and configured ingress
or backend addresses. Internet is labelled only Internet; backend unknown public
address information remains truthful but is not drawn.

The schema-2 backend is unchanged. The frontend suppresses the SNAT entity and
projects each stable egress:<instance> edge directly from its configured AWG
source to its instance Internet node. Its label always begins SNAT, followed by
the explicit configured source, MASQUERADE for a dynamic method, or Source IP
unknown when genuinely unknown. It never substitutes ingress or an inferred
public IP. Stable edge.move reconnects failover sources and refreshes source text.
Endpoint address:port remains exact configuration on the client-to-entry edge,
with an explicit Endpoint label and source anchoring to separate shared-hop
entrances. No endpoint node or client address subtitle is introduced.

Both readable and ELK layouts consume this identical projection. Existing
configured-only motion, independent parallel hops, deduplication, selection,
44px controls and cancellation/security/lifecycle behavior remain intact.
Original icon provenance is in static/TOPOLOGY-ICONS.md. No dependency pins,
backend semantics, CSP, real probes, deployment or owner state are changed.
Fresh local acceptance evidence is under
orchestrator/dev/topology-evidence/approved-circles; initial and intermediate
screenshots are retained separately rather than presented as final acceptance.

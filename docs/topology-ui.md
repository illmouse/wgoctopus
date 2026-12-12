# Dashboard topology

The dashboard `/ui/` embeds topology for session viewer, operator and admin
roles. Scoped users receive their ordinary dashboard without graph assets,
snapshot data or global infrastructure details. `/ui/topology` is a
role-checked redirect to `/ui/#topology`; `/ui/topology/snapshot` requires a
viewer-or-higher session cookie. API bearer tokens do not grant UI access.
Security headers, strict same-origin CSP and no-store behavior are preserved.

## Graph contract

Schema version 2 describes configured topology, not observed traffic. All
instances remain visible, physical AWG and hop nodes are shared and deduplicated,
and independent ingress hops remain parallel. Standby membership never implies
forwarding. Endpoint address and port are displayed exactly as configured; DNS
is not resolved and unknown associations remain unknown. Convergence is separate
from health. Timestamped probe evidence is required before reporting runtime
health; the current UI snapshot supplies none. Snapshot construction reads the
database without network probes, secret decryption or client inventory.

Visible entities are circles: conceptual clients/groups, physical ingress hops
and AWG nodes, and conceptual Internet. Clients show the instance name, physical
nodes show their name, kind and configured ingress/backend addresses, and Internet
is labelled Internet. Original duotone icons have light/dark variants; they are
project drawings rather than official AmneziaWG branding. See
`orchestrator/src/wgoctopus_orch/static/TOPOLOGY-ICONS.md` for origin and hashes.

The frontend projects the schema's SNAT record onto a stable `egress:<instance>`
AWG-to-Internet edge. There is no visible SNAT node. The edge label starts with
SNAT and shows the explicit configured source, MASQUERADE for a dynamic method,
or Source IP unknown. A configured source is never presented as an observed
public IP. Node-level SNAT takes precedence over instance configuration. Stable
edge IDs reconnect after active-node switches using Cytoscape `move`.

## Interaction and layouts

The card uses Tabler 1.7.5, shared typography, theme tokens and translated text.
The 44px controls select an instance or layout, refresh, zoom, fit and pause.
Selection highlights configured routes without hiding other instances. Nodes
can be dragged; the background supports pan and wheel zoom. Readable flow is
the default; ELK layered offers rightward placement of the identical graph.
Neither layout creates compound ownership or serial forwarding. Explicit layout
changes fit the graph; selection and unchanged polling preserve positions.
Mobile exposes a pannable slice rather than shrinking labels to fit.

ELK errors and the ten-second watchdog restore readable flow with a translated
announcement and allow retry. Generation guards and the vendored adapter's
cancellation patch suppress stale writes after toggles, refresh or disposal.
The engine uses an in-process shim; cancellation cannot preempt synchronous CPU
work. Large-inventory performance requires separate assessment.

The graph is outside the dashboard's ten-second status fragment. Fragment swaps
preserve graph state. The paired status focus guard uses the external HTMX
`beforeRequest` listener, avoiding an eval-based trigger filter under CSP.
Snapshot polls run fifteen seconds after completion, with no overlap, a ten-second
timeout and 30/60/120-second retry backoff. Hidden documents suspend polling and
motion, returning refreshes, and 401/403 stops both. Pause and reduced motion stop
animation, not refresh. HTMX cleanup disposes requests, timers, observers and
canvases. Persisted pagehide/pageshow suspends and resumes the same graph.

A server-rendered placement list remains available without JavaScript or when
initialization fails. No inspector, click diagnosis or expanded diagnostic UI is
provided. Shared dashboard timestamp formatting remains unchanged.

## Disposable development fixture

From `orchestrator/`, with project dev dependencies installed:

```sh
TOPOLOGY_FIXTURE_PORT=18876 PYTHONPATH=src python dev/topology_fixture.py
```

The fixture binds only loopback, uses a fresh temporary database and encryption
key, clears inherited WGOCTOPUS configuration and runs an inert reconciler. It
does not start health, failover or reconcile network work. The default port is
18766; choose an unused port for an independent run. Restarting creates new state.
Accounts `fixture-viewer` and `fixture-admin` use `synthetic-only-password` solely
for disposable acceptance. Never run mutation acceptance against shared fixture
state or real infrastructure.

## Verification

Node and Playwright >=1.45 are development-only tools; no application build
chain or runtime package installation is required. Set `PLAYWRIGHT_MODULE` to
your installed module when it is outside normal Node resolution. Use the same
loopback URL as the dedicated fixture and put evidence outside the checkout:

```sh
TOPOLOGY_BASE_URL=http://127.0.0.1:18876 TOPOLOGY_EVIDENCE_DIR=/tmp/topology-browser PLAYWRIGHT_MODULE=/path/to/playwright node tests/topology_browser.cjs
TOPOLOGY_BASE_URL=http://127.0.0.1:18876 TOPOLOGY_EVIDENCE_DIR=/tmp/topology-elk PLAYWRIGHT_MODULE=/path/to/playwright node tests/topology_elk_browser.cjs
PYTHONPATH=src python -m pytest -q
ruff check src tests dev/topology_fixture.py
```

The main browser harness mutates only synthetic records and checks real
create/delete/refresh, active switches, selection, configured motion, pause and
reduced motion, status-fragment isolation, pan/zoom, cleanup/remount, polling,
backoff, timeout, logout, denial and disposal. It captures desktop/mobile,
light/dark and no-JavaScript views. The ELK harness freezes a seeded snapshot
for same-data layout comparisons and checks icon decoding, rightward edges,
unchanged refresh, cancellation, failure fallback, watchdog and retry. Both
require actual application assets and translated fresh-process labels.

Visibility and persisted restoration checks simulate browser events; they do
not prove OS backgrounding or real back/forward-cache admission. These tests
do not establish real infrastructure health, screen-reader usability,
Firefox/WebKit compatibility or production readiness. Evidence is not packaged.

Cytoscape 3.34.2 (MIT), cytoscape-elk 2.3.0 (MIT, lifecycle patch) and elkjs
0.9.3 (EPL-2.0, unmodified) are vendored with notices, pinned source URLs and
hashes in `static/vendor/cytoscape/PROVENANCE.md`. Package data includes graph
partials, translations, JS/CSS, eight SVGs and vendor files.

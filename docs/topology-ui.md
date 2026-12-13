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
forwarding. Instance IDs on HopLinks and placements define configured routes;
the active placement follows renderer selection. Endpoint address and port are
display metadata, not proof of association, and DNS is not resolved. Convergence is separate
from health. Timestamped probe evidence is required before reporting runtime
health; the current UI snapshot supplies none. Snapshot construction reads the
database without network probes, secret decryption or client inventory.

Visible entities are circles: conceptual clients/groups, physical ingress hops
and AWG nodes, and conceptual Internet. Clients show the instance name, physical
nodes show their name and configured ingress/backend addresses, and Internet
is labelled Internet. Original duotone icons have light/dark variants; they are
project drawings rather than official AmneziaWG branding. See
`orchestrator/src/wgoctopus_orch/static/TOPOLOGY-ICONS.md` for origin and hashes.

The frontend projects the schema's SNAT record onto a stable `egress:<instance>`
AWG-to-Internet edge. There is no visible SNAT node. Exit shows node SNAT, then
instance SNAT, otherwise a validated selected AWG SSH hostname or IP marked
estimated, with its source. Missing or invalid values show Unknown. NAT method is
a separate detail; neither configured nor estimated address is measured outbound
traffic or a verified public IP. Stable
edge IDs reconnect after active-node switches using Cytoscape `move`.

## Interaction and layouts

The card uses Tabler 1.7.5, shared typography, theme tokens and translated text.
The 44px controls select an instance, refresh, zoom, fit and pause.
Selection highlights configured routes without hiding other instances. Nodes
can be dragged; the background supports pan and wheel zoom. Readable flow places independent routes in columns. Standby-only AWG nodes occupy an upper band; an AWG active for any instance remains in the main flow, and unplaced nodes stay outside the standby band. Selection and unchanged polling preserve positions, including manual drags. Curved standby memberships do not indicate forwarding; crossings cannot generally be eliminated. Mobile exposes a pannable slice rather than shrinking labels to fit.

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
PYTHONPATH=src python -m pytest -q
ruff check src tests dev/topology_fixture.py
```

The main browser harness mutates only synthetic records and checks real
create/delete/refresh, active switches, selection, configured motion, pause and
reduced motion, status-fragment isolation, pan/zoom, cleanup/remount, polling,
backoff, timeout, logout, denial and disposal. It captures desktop/mobile,
light/dark and no-JavaScript views. The synthetic fixture includes shared and single-instance standby-only nodes, mixed active/standby nodes and unplaced nodes; browser assertions cover band bounds, a one-reserve case and a representative ingress-hop clearance.

Visibility and persisted restoration checks simulate browser events; they do
not prove OS backgrounding or real back/forward-cache admission. These tests
do not establish real infrastructure health, screen-reader usability,
Firefox/WebKit compatibility or production readiness. Evidence is not packaged.

Cytoscape 3.34.2 (MIT) is vendored with notices and hashes in `static/vendor/cytoscape/PROVENANCE.md`.

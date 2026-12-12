# Topology icon provenance

Owner-approved option B (filled duotone with fully inset bottom plaques) is
copied byte-for-byte from the project topology icon-concepts design collection
(option B). The collection records origin; it is not an application or test dependency.
For each role clients, hop, awg, internet, `b-ROLE-light.svg` becomes
`topology-icon-ROLE.svg`; `b-ROLE-dark.svg` becomes `topology-icon-ROLE-dark.svg`.

Original design references in the design collection: `comparison.html`,
`option-b.png`, `README.md`, `create_mockups.py`, `check_geometry.py`, and
`geometry-contrast.json`. The comparison board is not shipped in the app.
These are original/reinterpreted project drawings, not official new WGoctopus
or AmneziaWG logos; the A-shield is not the official AmneziaWG mark. Original
drawings are offered under the project's existing MIT LICENSE, as recorded
by the source README. No third-party icon pack is included.

Each self-contained vector SVG has a 100 by 100 viewport and includes its
own circle. The renderer fills the 68px circular node with the entire SVG
(no 42px image slot, extra base fill, or duplicate base rim). At 48px the
38%-wide role plaque is still fully inset. Selection membership uses a separate
external outline without obscuring the original rim or plaque. Existing
control focus/hover states and standby opacity are preserved. Light/dark
variants are selected by the existing theme observer's stylesheet update;
node data, positions, and layout semantics do not change on theme changes.

Assets are same-origin, local, vector-only, without external references,
fonts, scripts, or raster embeddings. CSP is unchanged. Clients represent
people/groups, not device inventories or online counts.
Only the eight consumed role/theme SVGs are shipped. SNAT remains an
output-edge annotation, not an entity; no SNAT icon is required.

## Shipped asset SHA-256

- `topology-icon-awg-dark.svg`: `bd6177b493b3f951c56d00b79c45491d6ec00b81526a0aa570a6ccf9cc5355ba`
- `topology-icon-awg.svg`: `48a8cf5f11fa98054291391674140e97f747330c1877aa7d0ff21f034cc5e937`
- `topology-icon-clients-dark.svg`: `12e346c2f65f18376290fd5bff22690be439fade6cde33e6e5b9b7cf03f780f8`
- `topology-icon-clients.svg`: `baacd6a1d9ae3cf95d57682b1890d25aa1c0edd799f8d73ab7cac037bf279f98`
- `topology-icon-hop-dark.svg`: `a70809cb7ad727d9900ac8ca98e40e7818d023a9e91d90d35ccb9a4fecb6d17d`
- `topology-icon-hop.svg`: `c9edccb7e5df0b0fe85edc6e59d6271cf898e9b8d6933bd3566508dac32059e0`
- `topology-icon-internet-dark.svg`: `c152167a6e312ac706aabee1be5a8b2aba21b7283726528be9eb0a2f37e69293`
- `topology-icon-internet.svg`: `96542d440d3d6d99c3da0ddfcc60f0a38bbabf7543112bd5325cf469cf0c2b6f`

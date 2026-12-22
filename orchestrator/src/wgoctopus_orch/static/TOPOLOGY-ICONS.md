# Topology icon provenance

Owner-approved option B (filled duotone with fully inset bottom plaques) is
copied byte-for-byte from `/home/bastion/git/wgoctopus-topology-icon-concepts`.
For each role clients, hop, awg, internet, `b-ROLE-light.svg` becomes
`topology-icon-ROLE.svg`; `b-ROLE-dark.svg` becomes `topology-icon-ROLE-dark.svg`.

Original design references in that preserved directory: `comparison.html`,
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
The earlier topology-icon-snat.svg is retained for compatibility but is not
used in the graph: SNAT remains an output-edge annotation, not an entity.

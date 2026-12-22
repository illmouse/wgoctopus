# Cytoscape.js 3.34.2

Upstream: https://github.com/cytoscape/cytoscape.js/tree/v3.34.2
Distribution: https://registry.npmjs.org/cytoscape/-/cytoscape-3.34.2.tgz
Vendored files: package/dist/cytoscape.min.js (renamed
cytoscape-3.34.2.min.js) and package/LICENSE, MIT license.
No runtime CDN, npm install, or build step.

SHA-256:

- cytoscape-3.34.2.min.js: b85c213252b880cbb2d86c10dc537f673560e82494da4330f1ccc18fbcb5f145
- LICENSE: eb319c6e6f233607f71e8e2f450391751883cfc0eeb3ca7ef574c13d1d9c2203

The template supplies the stylesheet ownership ID expected by this pinned
release; topology.css supplies container positioning externally so Cytoscape
does not inject an inline stylesheet. CSP is not relaxed. Canvas positioning
uses Cytoscape's normal DOM API. The adapter resolves Tabler's modern CSS
colors to sRGB for Cytoscape's color parser and uses the existing local font.
Package data includes static/vendor/cytoscape/*, including these notices.

## Optional ELK comparison

cytoscape-elk 2.3.0 (MIT): https://registry.npmjs.org/cytoscape-elk/-/cytoscape-elk-2.3.0.tgz
(package/dist/cytoscape-elk.js). elkjs 0.9.3 (EPL-2.0):
https://registry.npmjs.org/elkjs/-/elkjs-0.9.3.tgz (package/lib/elk.bundled.js).
Adapter dependencies: Cytoscape ^3.2.0 and elkjs ^0.9.3. Source:
https://github.com/cytoscape/cytoscape.js-elk and https://github.com/kieler/elkjs/tree/0.9.3.

Local adapter lifecycle patch: retain/release engine, mark stop/destroy cancelled,
ignore late results/destroyed cores, catch rejected promises through onError.
Upstream stop/destroy are no-ops and rejection is unhandled. Algorithm unchanged.
The bundled engine uses an in-process worker shim, no workerUrl/blob/eval/runtime
fetch/CSP expansion. Its shim lacks terminate(), so do not call terminateWorker().
Cancellation suppresses late writes, not synchronous CPU work. Pending data is
reclaimed after calculation settles. No build step. Existing package-data glob
static/vendor/cytoscape/* includes assets and notices. elkjs is unmodified.

SHA-256 (adapter hash is intentionally local):

- cytoscape-elk-2.3.0.js: 35d77d2680c9885af9b6254056efcf4e3f309a765e6930b97327756ce7e22c83
- elk-0.9.3.bundled.js: b0745abd7f23cd91690a1587e377edbe19fd7233c783300290936720546216d4
- ELK-LICENSE.md: 89591d4578fb1ebd91501312a3d25f021bd865a2e436641c1cf7b1bc7e3c1617
- CYTOSCAPE-ELK-LICENSE: 0ce4ff4d3a334ae70cf389e0e9095b6ea6ef7110b27d2728a32bb5a7f84ed064

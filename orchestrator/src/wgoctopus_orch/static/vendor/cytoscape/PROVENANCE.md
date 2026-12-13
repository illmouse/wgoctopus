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

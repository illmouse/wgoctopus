# Repo-owned frontend agent policy

This is the durable source of frontend agent policy for clean clones; local
`.opencode/agents/frontend-interface.md` and
`.opencode/skills/project-ui-consistency/SKILL.md` are untracked checkout
copies and must not be assumed present. See [the workflow](tabler-frontend-workflow.md)
and [UI guidelines](ux-ui-guidelines.md) for additional authoritative detail.

## Agent routing

At the start of every UI task, invoke `project-ui-consistency` and
`frontend-design`. Consistency is the default check; creative advice applies
only to new or explicitly reopened visual patterns, with project conventions
taking precedence. For Tabler work also invoke `tabler`, check the vendored
version/source, and consult official docs for that version. Repository-approved
macros/patterns and installed CSS take precedence over external examples,
latest-version docs, and Impeccable. Use `impeccable` only on explicit request.
For reviews, additionally invoke `web-design-guidelines`; read its bundled
reference offline and keep general findings distinct from project consistency
findings. Review-only means read-only.

Before implementation, inspect existing implementations and every consumer.
Use approved shared macros/styles rather than per-page duplication. Preserve
Jinja/HTMX, role/access control, CSP, responsive/accessibility behavior and
translations. Do not edit outside requested UI scope; never commit, push, or
deploy. Verify relevant interaction behavior in a browser when available and
state exact evidence and any gaps.

## Project consistency checklist

- Inspect shared macros, styles/scripts, docs, and all current consumers before
  editing. Existing implementations define allowed variants; do not invent
  unapproved design mandates.
- Extend shared components once instead of duplicating behavior. Numeric table
  alignment must be controlled by one declaration for both `th` and `td`;
  preserve tabular figures and mobile `data-label` conventions.
- Reuse `data_table`, `form_field`, `form_actions`, existing tab/button,
  tooltip, and unsaved-change conventions as applicable.
- Follow `docs/ui-guidelines.md`, `docs/ux-ui-guidelines.md`, and
  `docs/web-ui.md`; keep text translated and honor CSP, responsive/accessibility,
  and progressive-enhancement behavior.
- Compare all affected consumers at desktop and mobile widths and verify the
  relevant interaction (e.g. tab persistence, tooltips, form dirty state, or
  table sorting). Report any unverified comparison or behavior.

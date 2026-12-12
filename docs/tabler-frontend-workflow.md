# Tabler frontend workflow

This is the repeatable workflow for changes to the server-rendered Jinja/Tabler UI. The authoritative project rules remain [UX/UI guidelines](ux-ui-guidelines.md), [UI guidelines](ui-guidelines.md), and the shared component macros. This document records the successful shared-first rollout at `314c78f`; it does not authorize exceptions to those rules.

## Roles and order

1. For a rollout with independent workstreams, assign one `frontend-interface` agent to the shared shell/macros/CSS and a second to the pages. Keep ownership separate, coordinate shared contracts first, and integrate/test together. For a focused change, one agent can handle both.
2. At task start, use `project-ui-consistency` and `frontend-design`. Consistency is authoritative; creative advice applies only to new or explicitly reopened patterns.
3. For Tabler work, also use local `tabler`. Check vendored version/source first, then consult the official docs/demo for the matching component and version. Existing approved patterns/macros and installed CSS outrank external examples.
4. `Impeccable` is opt-in only when explicitly requested. `web-design-guidelines` is for review tasks, not an automatic implementation step.

## Implementation and verification

- Inspect existing instances/consumers and approval patterns before proposing a pattern. Extend shared macros/styles once; don't duplicate per-page behavior.
- Keep server-rendered Jinja + HTMX, role authorization, CSRF, translation, progressive enhancement, and strict CSP intact. No inline script/style, CDN, or new build chain.
- Measure concrete behavior and visual outcomes. Compare all affected consumers desktop/mobile and relevant dark/light states. Check functional flows, accessible/responsive behavior, lint, and focused smoke tests.
- At `314c78f`, two agents delivered the shared shell/macros/CSS and the page rollout. Verification included 11 orchestrator smoke tests, lint, and before/after Playwright checks in Chromium at desktop and mobile widths, in dark mode, and as a viewer. The right insets of the Peers header and values went from 125/20 px to 20/20 px. Vercel and Impeccable were available for separate review work and were not part of this rollout's validation.

## Clean-clone reproducibility

Use [the frontend agent policy](frontend-agent-policy.md) as the `frontend-interface` instructions and its consistency checklist as the project skill. In OpenCode, the corresponding locations are `.opencode/agents/frontend-interface.md` and `.opencode/skills/project-ui-consistency/SKILL.md`. Add the third-party skills to the agent host's skill directories, preserving the upstream file names and notices:

| Skill | Verified source used in the setup |
|---|---|
| `tabler` | [Official skill](https://docs.tabler.io/.well-known/agent-skills/tabler/SKILL.md), SHA-256 `fd9d72a75531ae691f86b9cc4904d0bcfd86430d575f228131de7bfd7ae9153a`. The orchestrator vendors Tabler 1.7.5; check examples against the installed version. |
| `frontend-design` | [Anthropic skill and license](https://github.com/anthropics/skills/tree/41bbe19d1a1a7eaab5e7bb9050a417e5c6cffc8f/skills/frontend-design). |
| `web-design-guidelines` | [Vercel skill and bundled offline reference](https://github.com/vercel-labs/agent-skills/tree/53b6e3ddf96b3fa83af97b1783ed805b582ad3a7/skills/web-design-guidelines), with the [reference license](https://github.com/vercel-labs/web-interface-guidelines/blob/434b7f91364665f2f733b310ec54809bf8f37937/LICENSE). |
| `impeccable` | Optional [official setup](https://impeccable.style/docs/setup): `npx --yes impeccable@4.13.8 install --providers=opencode --scope=project --yes`. The tested OpenCode setup used on-demand invocations; automatic hooks and Live were not configured. |

The local `.opencode/` configuration is not assumed to ship with a clone. The optional ignored `.dev/tabler-workflow/` export contains the native and portable prompts, skill files, notices, and copy/install instructions.

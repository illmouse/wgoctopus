# UX/UI guidelines

Normative for every change to the orchestrator web UI (Jinja templates, CSS,
HTMX fragments, shared macros). This is a documentation baseline: the runtime
was not changed when it was written.

Related: [component macros](ui-guidelines.md), [web UI architecture](web-ui.md),
[local development](dev.md), [Tabler frontend workflow](tabler-frontend-workflow.md).

## Stack and constraints

- Server-rendered Jinja2 + HTMX 2.0.4, Tabler 1.7.5 (Bootstrap 5.3), Inter,
  all served by the orchestrator. No Node build chain and no CDN.
- Strict CSP (`default-src 'self'`): no inline `<script>` and no inline
  `style=""`. Put behaviour in `static/app.js` and styles in `static/app.css`.
- Use the shared macros in `_components.html` (`page_header`, `card`,
  `data_table`, `form_field`, `form_actions`, `modal`, `badge`, `empty_state`)
  before writing one-off markup.
- Check the [Tabler component docs](https://docs.tabler.io/llms.txt) and
  [demo](https://preview.tabler.io/) for the closest pattern. Use Tabler's
  layout, spacing, and color utilities before adding CSS, and verify that
  the documented classes exist in the bundled version. Apply visual changes
  to shared components so the same control looks and behaves the same across
  pages.
- Prefer native HTML (`<table>`, `<dialog>`, `<details>`, `<time>`) and
  progressive enhancement. Pages must remain readable with JavaScript off.

## Tables

### Semantics

- Use a real `<table>`. Never fake a table with divs.
- Give each column header `<th scope="col">`; use `<th scope="row">` when the
  first cell identifies the row. `data_table` already does the column part.
- Give every table an accessible name: a visible `<caption>` where it helps,
  otherwise `aria-label`/`aria-labelledby` on the table or its labelled region.
  Do not rely on the surrounding card title alone.
- Do not use an empty header for an action column. Use a translated
  `Actions` label; it may be visually hidden on wide screens if the design
  requires it. The same applies to status-only columns.
- `colspan` empty-state rows must not invent a `data-label`.

### Alignment and number formatting

| Content | Alignment | Notes |
|---|---|---|
| Names, labels, descriptions | left | normal wrapping |
| Dates and timestamps | left | one format everywhere; see below |
| Comparable counts, sizes, limits, traffic, durations, percentages | **right** | use `text-end` and `font-variant-numeric: tabular-nums` |
| IPs, prefixes, ports, IDs, versions, phone/AS numbers | left | identifiers, not quantities to compare |
| Actions | right | header matches the cell alignment |

- Align the header and its values the same way. A right-aligned numeric column
  with a left-aligned header is a defect.
- Use tabular numerals for any column users scan or compare. Reserve
  proportional figures for prose.
- Keep units consistent within a column: either put the unit in the header
  (`Size (MiB)`) or on every value, never both. Use the existing `|bytes`
  filter for byte quantities; do not print raw byte integers.
- Show missing values as `—` (em dash), not `0`, `-`, or blank.
- Do not add thousands separators unless the whole column uses the same locale
  and format.

### Header/value consistency

- The visible header, the cell content type, and the mobile `data-label` must
  describe the same thing. Use the same translated string; do not hand-write a
  shorter label in one place.
- Keep column order stable across list pages and their empty states.
- Use the `t()` catalogue for every header, `data-label`, badge, and tooltip.
  Literal English in a template is a defect.

### Sorting, search, and filtering

- Use `data_table` for every table. Sorting and filtering live in the shared
  component and shared script; extend them once instead of cloning per-page
  behaviour.
- Put search and filters in one shared toolbar directly above the table, in a
  stable order and spacing. Use a labelled `type="search"` input for free
  text and selects/checkboxes for enumerated filters. Use a GET form for
  server-side controls so they still work without JavaScript.
- Search matches the visible text of the row. A filter uses typed values
  (state, period, role, owner), not free-form guesses, and its selected value
  is visible.
- Sort only meaningful columns: names, timestamps, counts, sizes, states.
  Never make actions, selection, or menu columns sortable. Sort by the real
  data type (numeric, date/time, defined enum order), not by the rendered
  string, and use a deterministic tie-breaker.
- Put the sort control inside its `<th>` as a button or link. Set
  `aria-sort="ascending"` or `aria-sort="descending"` only on the currently
  sorted header; unsorted headers carry no `aria-sort`. Announce the new
  order after an HTMX swap and keep focus on the sort control.
- Sort and filter the **whole dataset before pagination**: apply `WHERE` and
  `ORDER BY` to the server query before `LIMIT`/`OFFSET` or the keyset cursor.
  Never sort or filter only the rows on the current page. A table with no
  pagination may sort/filter locally in the browser, provided the
  server-rendered table remains complete without JavaScript.
- For paginated tables, keep `q`, filters, sort, direction, and page/cursor in
  the URL. Changing a search or filter returns to the first page; changing sort
  keeps the filters. Back/forward restores the same view.
- Translate every toolbar label and announcement. Empty results show a
  translated “no matches” state with a way to clear the search and filters.

## Responsive tables, overflow, and row actions

- Wrap wide tables in `.table-responsive` (the `data_table` macro does this).
  At `>= 576px` the table scrolls horizontally inside the card; it must not
  force the page body to scroll.
- A horizontally scrollable region must be keyboard reachable: add
  `tabindex="0"` to the scroll container and give it an accessible name
  (for example `aria-label="… table, scrollable"`). Add a visible focus style.
- Below `576px`, `.data-table` becomes a card list: `thead` is visually hidden
  and each `td::before` prints its `data-label`. Therefore every non-empty
  `td` needs a translated `data-label`, including action/status cells. Keep
  labels out of `colspan` cells.
- When column headers are visually hidden, offer the same sort columns and
  direction in the visible toolbar. Keep the hidden header controls out of the
  tab order at that breakpoint.
- The card layout sets `display:block` on table elements. That can remove
  native table semantics in some browsers. Our `thead` is clipped, never
  `display:none`, and Chromium's accessibility tree still exposes `table`,
  `rowgroup`, `row`, `columnheader`, and `cell` roles (verified in the browser
  check). Re-check the tree in other engines if this layout changes; do not
  hide headers with `display:none`.
- Long values (keys, fingerprints, image references, error text) must wrap:
  `overflow-wrap:anywhere`, `text-break`, or a `<code>` block. Never rely on
  clipping.
- Row actions:
  - Keep one primary action visible and put the rest in the kebab
    `<details class="row-menu">`. Do not let buttons wrap into a second line.
  - On desktop the action column may be sticky on the right; its background
    must match the row, and the open menu must stay above other sticky cells.
  - The kebab summary and every menu item must be keyboard operable and have a
    visible focus ring. `Escape` closes the menu and returns focus to the
    summary; clicking outside closes it.
  - Destructive actions use `btn-outline-danger` plus a confirmation. A red
    filled button is reserved for the final confirmation, not for routine row
    actions.
  - Touch targets must be at least 24×24 CSS px (WCAG 2.5.8); 44×44 is the
    practical target for primary mobile actions.
- A table that intentionally stays horizontally scrollable on mobile is an
  exception: document it next to the table and still make the scroller
  keyboard reachable.

## Timestamps and time zones

- Store UTC. The server always renders a UTC fallback, and the canonical
  machine value is UTC: `datetime="{{ value|iso_utc }}"` (ending in `Z`).
- Users see the browser's default time zone unless they choose another zone in
  **Profile**. The choice is an IANA zone name stored only in
  `localStorage` (`wgoctopus.timezone`); it is not a database or account
  setting. The control must be available to every signed-in user, including
  non-admins, without exposing admin forms.
- Every timestamp cell must use the shared `timestamp()` macro, which emits:

  ```html
  <time datetime="{{ value|iso_utc }}" title="{{ value|ts }}">{{ value|ts }}</time>
  ```

  The server text is the no-JavaScript fallback and includes `UTC`. `app.js`
  formats the visible text and title in the selected zone, adds the zone
  abbreviation, and re-runs after HTMX swaps (including SSE-style fragment
  updates). Never emit a bare `<time>` without `datetime`.
- Show the selected zone in the UI (Profile and its current-zone label)
  and include a zone abbreviation in formatted timestamps. Do not append
  `UTC` by hand to a `|ts` value; the filter already includes it. Do not show
  an ambiguous local time.
- Profile offers **Browser default** plus explicit IANA zones. If the
  stored zone is invalid or unavailable, fall back to the browser zone and then
  UTC. The preference applies immediately, including after navigation and
  fragment refreshes.
- Use one timestamp format per screen. Missing timestamps are `—`. Dates used
  for ordering or filtering need a machine-readable `datetime` even when the
  visible text is human-readable.
- Relative times are optional supporting text; they must not replace the
  canonical timestamp.

## Cards, help, links, focus, and forms

- On the dashboard, surface tasks the signed-in user can act on before
  routine inventory. Keep detailed counts and audit history on their own
  pages. Use a short empty state when no action is needed.

- Heading order: one `h1` from `page_header`; cards use the next level (`h2`
  in page sections). Do not skip levels.
- Cards group related content; use a heading, not colour alone, to identify
  them. Do not nest cards just to draw borders.
- Help text:
  - Visible inline hints use `form-hint` or `text-secondary`.
  - Reuse the Settings parameter trigger: the `.info-tip` ⓘ with the same
    appearance and behavior everywhere. Give the focusable control an
    accessible name and associate it with the tooltip text. Use a button
    when the trigger toggles the tooltip on tap.
  - The trigger must show the same translated text on hover, keyboard focus,
    and tap, and dismiss on blur, `Escape`, or a tap elsewhere. Its bubble
    must not be clipped by the card or table scroll container, and the focus
    indicator stays visible. Moving the pointer from the trigger to the
    tooltip keeps it open.
  - Tooltip prose belongs in the trigger. Do not move it into a summary
    card’s body, add it as a second line under the value, or turn it into a
    permanent paragraph. Summary cards stay label + value + action.
  - Explanations must be translated and must not contain secrets.
- Links navigate; buttons perform actions. Do not attach `hx-post` to an `<a>`.
  Link text must describe the destination (“Open peer details”, not “here”).
- A card with a single destination is one link. Do not nest another link or
  button inside it unless it is a clearly separate action. Use the whole-card
  border/shadow/focus ring for hover affordance; do not underline the card
  label, value, or action text on hover or focus.
- Focus: never remove outlines. Every interactive element needs a visible
  focus indicator with at least 3:1 contrast against its surroundings. After
  an HTMX swap, keep focus on the triggering control or move it to the new
  content; after closing a dialog, return focus to the opener.
- Dialogs: native `<dialog>`; label with `aria-labelledby`, close on `Escape`
  and on the close button, and keep focus inside while open.
- Forms: every control has a `<label for>`; errors use `role="alert"` and are
  associated with the field; do not clear user input on error. Required fields
  are marked in text, not only with colour/asterisk.
- Contrast: body text 4.5:1, large text 3:1, UI boundaries, icons, and focus
  rings 3:1. Badges must carry text, not colour alone. Verify both light and
  dark themes.
- Motion: respect `prefers-reduced-motion` for spinners, shimmer, and
  transitions.
- Toasts are `aria-live="polite"` and must not steal focus. Errors must also
  be announced.

## Dependency assessment (baseline measured 2026-12-11)

Bytes from `stat`; gzip from `gzip -9`, so these are payload estimates, not
wire guarantees. All assets are vendored; no runtime package manager.

| Asset | Raw | gzip | Role |
|---|---:|---:|---|
| `vendor/tabler/tabler.min.css` | 683,730 | 85,018 | Tabler + Bootstrap 5 components and utilities |
| `vendor/tabler/tabler.min.js` | 151,907 | 43,454 | Mostly the mobile sidebar collapse; native dialog and `<details>` cover the rest |
| `htmx.min.js` | 50,917 | 16,326 | Partial page updates |
| `app.css` | 10,986 | 3,316 | Project layout, tables, dialogs, buttons |
| `app.js` | 20,832 | 5,988 | Menus, bulk selection, toasts, relative time, theme |
| `vendor/inter/inter-latin-wght-normal.woff2` | 48,256 | 48,282 | Latin variable font (Cyrillic font adds 18,748 when needed) |
| **Initial total (Latin)** | **~967 KB** | **~202 KB** | CSS + JS + one font |

Tabler is roughly 86% of the raw and 64% of the gzipped initial payload; its
CSS alone is 42% gzipped.
There are ~206 distinct class tokens in the templates, but a large part of
Tabler's CSS is unused (unused components, themes, RTL, print).

Migration trade-off:

- **Keep Tabler for the visual-fix phase (recommended).** Zero template churn,
  a known component set, and no build chain. Spend the effort on the
  table/date/action defects above.
- **Replace with a small custom stylesheet.** Could plausibly cut CSS to
  single-digit or low-tens of KB gzip, but requires reimplementing tables,
  forms, buttons, cards, dialogs, navbar collapse, responsive cards, dark
  theme, and focus states across 28 templates. This is a high-risk rewrite, not
  a visual tweak; estimate and test it separately.
- **Adopt a Tailwind build.** Compiled, self-hosted CSS works with the current
  CSP and can reduce unused styles. It adds a CSS build step and requires
  auditing Jinja templates for classes assembled at runtime so the build
  includes them. Revisit only if the expected savings justify that toolchain.
- **Drop `tabler.min.js` first.** It is 43 KB gzip for little more than the
  sidebar collapse; a native `<details>` or a few lines of JS can replace it
  with far less risk than replacing the CSS.

Decision: do not swap the UI framework as part of routine visual fixes. Revisit
only against a measured budget (for example “initial CSS+JS+font <= 150 KB
gzip”) or a concrete maintenance problem.

## Test checklist

Run through this for every UI change; `make orch-dev` gives a real screen at
`http://127.0.0.1:8080`.

- [ ] Table has `<th scope="col">`; row headers use `scope="row"`; a caption or
      accessible name exists.
- [ ] Header and values share alignment; comparable numbers are right-aligned
      and use tabular numerals; units are consistent.
- [ ] Every non-empty cell has a translated `data-label` matching its header;
      the action column is labelled.
- [ ] At 320 px and 200% zoom: no page-level horizontal scroll; table cards
      show labels; actions remain reachable; menus are not clipped.
- [ ] Keyboard only: tab through nav, table scroller, row menu, dialog; focus is
      always visible; `Escape` closes menus/dialogs and returns focus.
- [ ] Sort a numeric and a timestamp column in both directions. Search for a
      match originally on a later page. Change filters, paginate, and use
      Back; the controls and results agree with the URL.
- [ ] The same info tooltip opens on hover, focus, and tap; it remains
      readable near viewport edges and closes with Escape.
- [ ] A dashboard review link opens the exact pending item. Read-only
      accounts do not see decisions they cannot make.
- [ ] Settings tabs fit on mobile, the active tab survives a save, and
      theme and time-zone preferences survive a page reload.
- [ ] Screen reader: table announces column headers and the table name; in the
      mobile card layout the table/row/columnheader/cell roles and clipped
      headers still appear in the accessibility tree; action headers are not
      unnamed; toasts/errors are announced.
- [ ] Timestamps render canonical UTC in `<time datetime>`; the visible text
      follows the browser or selected IANA zone and shows the zone; no
      duplicated “UTC UTC”; HTMX swaps re-format new fragments.
- [ ] Text contrast >= 4.5:1, UI/focus >= 3:1 in light and dark themes; colour
      is not the only signal.
- [ ] Touch targets >= 24 px, preferably 44 px on mobile.
- [ ] No inline `style`/`script`, no CDN, no new build step; CSP unchanged.
- [ ] All labels/tooltips use `t()`; no literal English.
- [ ] HTMX flows preserve focus, announce errors, and work when JavaScript is
      unavailable for read-only content.
- [ ] Empty, loading, stale, and error states are checked with long values.

## Implementation status

The visual-fix pass now uses the shared components and fixed the baseline
findings:

- `data_table` accepts `label`/`caption`, renders `scope="col"`, and wraps the
  table in a labelled, keyboard-reachable scroll region.
- Comparable numeric columns are right-aligned with tabular figures; raw image
  byte counts use the `bytes` filter.
- Every non-empty body cell has a translated `data-label`; action headers are
  labelled instead of blank.
- `timestamp()` is used everywhere and emits canonical UTC `datetime` plus the
  server fallback; browser/selected-zone formatting happens in `app.js`.
- The old failover inline style is gone and the explanation is a native
  disclosure with numbered steps. Failover From/To labels are translated.
- Card headings use `h2`, and clickable cards have a real destination.

Baseline verification in Chromium 1140 covered card keyboard focus and the
failover disclosure; table labels and scopes on desktop
and mobile; mobile card accessibility tree (`table`, `rowgroup`, `row`,
`columnheader`, `cell`); browser, selected-zone, reload, no-JavaScript, invalid
zone, and storage-failure timezone paths; DNS create through the normal UI and
`POST /v1/instances`; disconnect wording and confirmation.

Remaining checks are the browser matrix above. Re-run the checklist after any
template, CSS, or HTMX change, then reassess dependencies only against measured
payload and maintenance data.

## References

- W3C WAI, [Tables tutorial](https://www.w3.org/WAI/tutorials/tables/) and
  [tables with one/two headers](https://www.w3.org/WAI/tutorials/tables/two-headers/).
- W3C WAI ARIA APG, [Sortable Table Example](https://www.w3.org/WAI/ARIA/apg/patterns/table/examples/sortable-table/)
  (interactive headers, `aria-sort`, and focus).
- GOV.UK Design System, [Table component](https://design-system.service.gov.uk/components/table/)
  (scope, captions, right-aligned numbers).
- U.S. Web Design System, [Table component](https://designsystem.digital.gov/components/table/)
  (right-aligned tabular numbers, scrollable-region focus, sorting announcements).
- WCAG 2.2: [Info and Relationships](https://www.w3.org/WAI/WCAG22/Understanding/info-and-relationships.html),
  [Contrast (Minimum)](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html),
  [Non-text Contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html),
  [Content on Hover or Focus](https://www.w3.org/WAI/WCAG22/Understanding/content-on-hover-or-focus.html),
  [Focus Visible](https://www.w3.org/WAI/WCAG22/Understanding/focus-visible.html),
  [Focus Not Obscured (Minimum)](https://www.w3.org/WAI/WCAG22/Understanding/focus-not-obscured-minimum.html),
  [Target Size (Minimum)](https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html),
  [Reflow](https://www.w3.org/WAI/WCAG22/Understanding/reflow.html).
- MDN, [`<time>`](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/time)
  and [HTML table accessibility](https://developer.mozilla.org/en-US/docs/Learn_web_development/Core/Structuring_content/Table_accessibility).
- MDN, [CSS `display` accessibility note](https://developer.mozilla.org/en-US/docs/Web/CSS/display#accessibility)
  (changing table display can affect semantics).
- Bootstrap 5.3, [Tables](https://getbootstrap.com/docs/5.3/content/tables/).
- Tabler, [documentation](https://tabler.io/docs).

# UI guidelines

Normative UX/UI rules (tables, alignment, dates, responsive behaviour,
accessibility, dependencies, test checklist) are in
[ux-ui-guidelines.md](ux-ui-guidelines.md). This page only summarises the
shared component macros.

Use Tabler 1.7.5 and Bootstrap 5.3 classes for UI markup. Prefer shared
`_components.html` macros: `page_header`, `card`, `data_table`,
`form_field`, `form_actions`, `modal`, `badge`, and `empty_state`.

- Put tables in `data_table(columns, body_id=none)`; every non-empty body cell
  needs a translated `data-label` for mobile cards, and action columns need a
  translated header. See the normative table rules.
- Use `form_field` and `form_actions` for forms. Controls use `form-control`,
  `form-select`, and `form-check`.
- Buttons: `btn btn-primary` for primary actions, `btn` for default actions,
  and `btn btn-outline-danger` for destructive actions.
- Use Bootstrap spacing utilities such as `mb-3` and `gap-2`; do not use
  `style=""` attributes.
- Macro content is supplied through Jinja `{% call %}` blocks. `empty_state`
  may accept trusted template markup in `action_html`.

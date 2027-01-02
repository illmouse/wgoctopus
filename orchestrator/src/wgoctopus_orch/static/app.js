"use strict";
const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
const root = document.documentElement;
const toast = (message) => {
  const region = document.querySelector(".toast-region");
  if (!region) return;
  const item = document.createElement("div");
  item.className = "toast";
  item.setAttribute("role", "status");
  item.textContent = message;
  region.append(item);
  setTimeout(() => item.remove(), 3200);
};
// Times: UTC stays the canonical <time datetime> value; the browser formats the
// visible text in the browser default zone or an explicit IANA zone.
const TZ_KEY = "wgoctopus.timezone";
const THEME_KEY = "wgoctopus-theme";
let timeZoneOverride = null;
const timeZonePreference = () => {
  if (timeZoneOverride) return timeZoneOverride;
  try { return localStorage.getItem(TZ_KEY) || "browser"; } catch (_) { return "browser"; }
};
let cachedBrowserZone = null;
const browserTimeZone = () => {
  if (cachedBrowserZone) return cachedBrowserZone;
  try { cachedBrowserZone = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"; } catch (_) { cachedBrowserZone = "UTC"; }
  return cachedBrowserZone;
};
const timeZoneValidity = new Map();
const validTimeZone = (zone) => {
  if (typeof zone !== "string" || !zone) return false;
  if (timeZoneValidity.has(zone)) return timeZoneValidity.get(zone);
  let valid = true;
  try { new Intl.DateTimeFormat("en-US", { timeZone: zone }).format(0); } catch (_) { valid = false; }
  timeZoneValidity.set(zone, valid);
  return valid;
};
const activeTimeZone = () => {
  const pref = timeZonePreference();
  return pref === "browser" || !validTimeZone(pref) ? browserTimeZone() : pref;
};
const timeFormatters = new Map();
const formatterFor = (zone) => {
  let formatter = timeFormatters.get(zone);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat(undefined, {
      year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
      timeZone: zone, timeZoneName: "short",
    });
    timeFormatters.set(zone, formatter);
  }
  return formatter;
};
const formatInTimeZone = (date, zone) => formatterFor(zone).format(date);
const applyTimeZones = (root = document) => {
  const zone = activeTimeZone();
  root.querySelectorAll("time[datetime]").forEach((element) => {
    const date = new Date(element.getAttribute("datetime"));
    if (Number.isNaN(date.valueOf())) return;
    const text = formatInTimeZone(date, zone);
    element.textContent = text;
    element.title = text;
    element.dataset.timezone = zone;
  });
  document.querySelectorAll("[data-timezone-label]").forEach((element) => { element.textContent = zone; });
};
const initTimeZoneControls = () => {
  const select = document.querySelector("[data-timezone-select]");
  if (!select) { applyTimeZones(); return; }
  if (!select.dataset.bound) {
    const zones = new Set([browserTimeZone(), "UTC"]);
    try { Intl.supportedValuesOf("timeZone").forEach((zone) => zones.add(zone)); } catch (_) { /* older browser */ }
    const browserLabel = select.dataset.browserLabel || "Browser default";
    select.replaceChildren(new Option(`${browserLabel} (${browserTimeZone()})`, "browser"));
    [...zones].sort().forEach((zone) => select.add(new Option(zone, zone)));
    select.addEventListener("change", () => {
      try {
        localStorage.setItem(TZ_KEY, select.value);
        timeZoneOverride = null;
      } catch (_) {
        // Private mode or storage disabled: keep the chosen zone for this page.
        timeZoneOverride = select.value;
      }
      const zone = activeTimeZone();
      applyTimeZones();
      const status = document.querySelector("[data-timezone-status]");
      const message = (select.dataset.timezoneChanged || "Times now show in __ZONE__.").replace("__ZONE__", zone);
      if (status) status.textContent = message;
      toast(message);
    });
    select.dataset.bound = "1";
  }
  let pref = timeZonePreference();
  if (pref !== "browser" && !validTimeZone(pref)) {
    pref = "browser";
    try {
      localStorage.setItem(TZ_KEY, "browser");
      timeZoneOverride = null;
    } catch (_) {
      timeZoneOverride = "browser";
    }
  }
  if (pref !== "browser" && ![...select.options].some((option) => option.value === pref)) select.add(new Option(pref, pref));
  select.value = pref;
  applyTimeZones();
};
const syncTableScrollers = (root = document) => {
  root.querySelectorAll("[data-table-scroll]").forEach((element) => {
    element.tabIndex = element.scrollWidth > element.clientWidth + 1 ? 0 : -1;
  });
};
const effectiveTheme = (preference) => preference === "light" || preference === "dark"
  ? preference
  : (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
const initThemeControls = () => {
  const select = document.querySelector("[data-theme-select]");
  if (!select) return;
  let preference = "system";
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark") preference = saved;
  } catch (_) { /* storage unavailable: system default for this page */ }
  select.value = preference;
  root.setAttribute("data-bs-theme", effectiveTheme(preference));
  if (!select.dataset.bound) {
    select.addEventListener("change", () => {
      const value = select.value === "light" || select.value === "dark" ? select.value : "system";
      try {
        if (value === "system") localStorage.removeItem(THEME_KEY);
        else localStorage.setItem(THEME_KEY, value);
      } catch (_) { /* keep the choice for this page only */ }
      root.setAttribute("data-bs-theme", effectiveTheme(value));
      const label = select.options[select.selectedIndex]?.textContent || value;
      const message = (select.dataset.themeChanged || "Theme changed to __THEME__.").replace("__THEME__", label);
      const status = document.querySelector("[data-theme-status]");
      if (status) status.textContent = message;
      toast(message);
    });
    select.dataset.bound = "1";
  }
};
initTimeZoneControls();
initThemeControls();
syncTableScrollers();
addEventListener("load", () => syncTableScrollers());
addEventListener("resize", () => syncTableScrollers());
addEventListener("storage", (event) => {
  if (event.key === TZ_KEY) initTimeZoneControls();
  if (event.key === THEME_KEY) initThemeControls();
});
const bulkUpdate = (form) => {
  const boxes = [...form.querySelectorAll("input[data-row-select]")];
  const visible = boxes.filter((box) => !box.closest("tr").hidden);
  const selected = boxes.filter((box) => box.checked).length;
  const count = form.querySelector("[data-selection-count]");
  if (count && form.dataset.selectionTemplate) count.textContent = form.dataset.selectionTemplate.replace("__COUNT__", selected);
  const button = form.querySelector("[data-bulk-delete]");
  if (button) button.disabled = selected === 0;
  const all = form.querySelector("[data-select-all]");
  if (all) {
    all.checked = visible.length > 0 && visible.every((box) => box.checked);
    all.indeterminate = visible.some((box) => box.checked) && !all.checked;
  }
  if (form.dataset.confirmTemplate) form.dataset.confirmForm = form.dataset.confirmTemplate.replace("__COUNT__", selected);
};
const initPeerBulk = (root = document) => {
  root.querySelectorAll("[data-peer-bulk]").forEach((form) => {
    const body = form.querySelector("tbody");
    if (body && !form.dataset.peerBulkObserved) {
      new MutationObserver(() => bulkUpdate(form)).observe(body, { childList: true });
      form.dataset.peerBulkObserved = "1";
    }
    bulkUpdate(form);
  });
};
initPeerBulk();
document.addEventListener("htmx:afterSwap", () => initPeerBulk());
document.addEventListener("htmx:afterSettle", () => { initPeerBulk(); initTimeZoneControls(); syncTableScrollers(); });
document.addEventListener("htmx:load", () => { initTimeZoneControls(); syncTableScrollers(); });
document.addEventListener("htmx:afterRequest", () => initPeerBulk());
document.addEventListener("change", (event) => {
  const form = event.target.closest("[data-peer-bulk]");
  if (!form) return;
  if (event.target.matches("[data-select-all]")) {
    form.querySelectorAll("input[data-row-select]").forEach((box) => {
      if (!box.closest("tr").hidden) box.checked = event.target.checked;
    });
  }
  bulkUpdate(form);
});
/* shared help: one fixed bubble serves every .info-tip, so cards and table scrollers cannot clip it */
const tooltipBubble = (() => {
  let bubble = document.getElementById("app-tooltip");
  if (!bubble) {
    bubble = document.createElement("div");
    bubble.id = "app-tooltip";
    bubble.className = "help-tip-bubble";
    bubble.setAttribute("role", "tooltip");
    bubble.hidden = true;
    document.body.append(bubble);
  }
  return bubble;
})();
let tooltipTimer = null;
let tooltipTrigger = null;
const hideTip = () => {
  clearTimeout(tooltipTimer);
  tooltipBubble.hidden = true;
  tooltipTrigger = null;
};
const placeTip = (trigger) => {
  tooltipBubble.textContent = trigger.dataset.tip || "";
  tooltipBubble.hidden = false;
  const rect = trigger.getBoundingClientRect();
  const box = tooltipBubble.getBoundingClientRect();
  let top = rect.bottom + 8;
  if (top + box.height > innerHeight - 8) top = Math.max(8, rect.top - box.height - 8);
  let left = rect.left;
  left = Math.max(8, Math.min(left, innerWidth - box.width - 8));
  tooltipBubble.style.top = `${top}px`;
  tooltipBubble.style.left = `${left}px`;
  tooltipTrigger = trigger;
};
const showTip = (trigger) => {
  if (!trigger?.dataset.tip) return;
  clearTimeout(tooltipTimer);
  placeTip(trigger);
};
const scheduleHide = (trigger) => {
  clearTimeout(tooltipTimer);
  tooltipTimer = setTimeout(() => {
    if (tooltipTrigger === trigger && document.activeElement !== trigger) hideTip();
  }, 140);
};
tooltipBubble.addEventListener("pointerenter", () => clearTimeout(tooltipTimer));
tooltipBubble.addEventListener("pointerleave", () => { if (document.activeElement !== tooltipTrigger) hideTip(); });
document.addEventListener("pointerover", (event) => {
  const trigger = event.target.closest(".info-tip");
  if (trigger) showTip(trigger);
});
document.addEventListener("pointerout", (event) => {
  const trigger = event.target.closest(".info-tip");
  if (trigger && !trigger.contains(event.relatedTarget)) scheduleHide(trigger);
});
document.addEventListener("focusin", (event) => {
  const trigger = event.target.closest(".info-tip");
  if (trigger) showTip(trigger);
});
document.addEventListener("focusout", (event) => {
  const trigger = event.target.closest(".info-tip");
  if (trigger && !trigger.contains(event.relatedTarget) && event.relatedTarget !== tooltipBubble) hideTip();
});
document.addEventListener("click", (event) => {
  const trigger = event.target.closest(".info-tip");
  if (trigger) {
    event.preventDefault();
    showTip(trigger);
    return;
  }
  if (!event.target.closest(".help-tip-bubble")) hideTip();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !tooltipBubble.hidden) hideTip();
});
addEventListener("scroll", () => hideTip(), true);
addEventListener("resize", () => hideTip());

/* tables: shared toolbar + local sort/filter for complete unpaginated lists.
   Server-paged tables keep their GET form and links; sorting/filtering happens in the query. */
const tableParam = (prefix, name) => (prefix ? `${prefix}.${name}` : name);
const tableValue = (cell, type) => {
  if (!cell) return "";
  let raw = cell.dataset.sortValue;
  if (raw === undefined) {
    if (type === "date") {
      const time = cell.querySelector("time[datetime]");
      raw = time ? time.getAttribute("datetime") : cell.textContent;
    } else {
      raw = cell.textContent;
    }
  }
  if (type === "number") {
    const number = parseFloat(String(raw).replace(/[^0-9.+-]/g, ""));
    return Number.isNaN(number) ? 0 : number;
  }
  if (type === "date") {
    const stamp = Date.parse(raw);
    return Number.isNaN(stamp) ? 0 : stamp;
  }
  if (type === "enum" && /^[-+]?\d+(\.\d+)?$/.test(String(raw).trim())) return Number(raw);
  return String(raw).trim();
};
const compareTableValues = (left, right, type) => {
  if (typeof left === "number" && typeof right === "number") return left - right;
  return String(left).localeCompare(String(right), undefined, { numeric: true, sensitivity: "base" });
};
const tableRows = (table) => [...table.tBodies[0].rows].filter((row) => !row.matches("[data-table-empty]"));
const tableFilterSelects = (form) => [...form.querySelectorAll("select")].filter((select) => !select.matches("[data-table-sort-select], [data-table-dir-select]"));
const tableIsLocal = (form) => form.dataset.tableMode !== "server";

const sortLocalTable = (form, table, key, direction) => {
  const headers = [...table.querySelectorAll("th[data-sort-column]")];
  const header = headers.find((item) => item.dataset.sortColumn === key);
  const button = header?.querySelector("[data-sort-key]");
  if (!header || !button) return;
  const index = Number(button.dataset.sortIndex);
  const type = button.dataset.sortType || "text";
  const rows = tableRows(table);
  const pinned = rows.filter((row) => row.matches("[data-table-static]"));
  const sortable = rows.filter((row) => !row.matches("[data-table-static]"));
  const original = new Map(sortable.map((row, position) => [row, position]));
  sortable.sort((left, right) => {
    const result = compareTableValues(
      tableValue(left.cells[index], type),
      tableValue(right.cells[index], type),
      type,
    );
    if (result !== 0) return direction === "desc" ? -result : result;
    return original.get(left) - original.get(right);
  });
  table.tBodies[0].append(...pinned, ...sortable);
  headers.forEach((item) => {
    if (item === header) item.setAttribute("aria-sort", direction === "desc" ? "descending" : "ascending");
    else item.removeAttribute("aria-sort");
  });
  table.dataset.sortKey = key;
  table.dataset.sortDir = direction;
};

const announceLocalSort = (form, table, key, direction) => {
  const region = form.querySelector("[data-table-announce]");
  if (!table || !region || !form.dataset.tableSortedTemplate) return;
  const button = table.querySelector(`th[data-sort-column="${CSS.escape(key)}"] .table-sort`);
  const label = button ? button.textContent.trim() : key;
  const directionLabel = direction === "desc" ? form.dataset.tableDescending : form.dataset.tableAscending;
  region.textContent = form.dataset.tableSortedTemplate
    .replace("__COLUMN__", label)
    .replace("__DIRECTION__", directionLabel);
};

const applyLocalTable = (form) => {
  const target = document.querySelector(form.dataset.tableTarget);
  const table = target?.matches("table") ? target : target?.closest("table");
  if (!table) return;
  const search = form.querySelector('input[type="search"]');
  const query = (search?.value || "").trim().toLocaleLowerCase();
  const filters = tableFilterSelects(form).filter((select) => select.value !== "");
  const sortSelect = form.querySelector("[data-table-sort-select]");
  const dirSelect = form.querySelector("[data-table-dir-select]");
  const key = sortSelect?.value || table.dataset.sortKey || "";
  const direction = dirSelect?.value === "desc" ? "desc" : "asc";
  let visible = 0;
  tableRows(table).forEach((row) => {
    let matches = !query || row.textContent.toLocaleLowerCase().includes(query);
    if (matches) {
      matches = filters.every((select) => (row.dataset[select.name.replace(/^.*\./, "")] ?? "") === select.value);
    }
    row.hidden = !matches;
    if (matches) visible += 1;
    else {
      const box = row.querySelector("input[data-row-select]");
      if (box) box.checked = false;
    }
  });
  if (key) sortLocalTable(form, table, key, direction);
  const count = form.querySelector("[data-table-status]");
  if (count && form.dataset.tableCountTemplate) {
    count.textContent = form.dataset.tableCountTemplate.replace("__COUNT__", visible);
  }
  const empty = form.nextElementSibling?.matches("[data-table-none]") ? form.nextElementSibling : form.parentElement?.querySelector("[data-table-none]");
  if (empty) empty.hidden = !(visible === 0 && tableRows(table).length > 0 && (query || filters.length));
  document.querySelectorAll("[data-peer-bulk]").forEach(bulkUpdate);
};

const syncLocalTableUrl = (form) => {
  const url = new URL(location.href);
  const prefix = form.dataset.tablePrefix || "";
  const search = form.querySelector('input[type="search"]');
  const set = (name, value) => {
    const param = tableParam(prefix, name);
    if (value) url.searchParams.set(param, value);
    else url.searchParams.delete(param);
  };
  set("q", (search?.value || "").trim());
  tableFilterSelects(form).forEach((select) => set(select.name.replace(/^.*\./, ""), select.value));
  const sortSelect = form.querySelector("[data-table-sort-select]");
  const dirSelect = form.querySelector("[data-table-dir-select]");
  set("sort", sortSelect?.value || "");
  set("dir", dirSelect?.value === "desc" ? "desc" : "");
  history.replaceState(null, "", url);
};

const readLocalTableUrl = (form) => {
  const params = new URLSearchParams(location.search);
  const prefix = form.dataset.tablePrefix || "";
  const search = form.querySelector('input[type="search"]');
  if (search) search.value = params.get(tableParam(prefix, "q")) || "";
  tableFilterSelects(form).forEach((select) => {
    const name = select.name.replace(/^.*\./, "");
    const value = params.get(tableParam(prefix, name));
    if (value !== null) select.value = value;
  });
  const sortSelect = form.querySelector("[data-table-sort-select]");
  const dirSelect = form.querySelector("[data-table-dir-select]");
  if (sortSelect) {
    const value = params.get(tableParam(prefix, "sort"));
    if (value && [...sortSelect.options].some((option) => option.value === value)) sortSelect.value = value;
  }
  if (dirSelect) {
    const value = params.get(tableParam(prefix, "dir"));
    if (value === "desc" || value === "asc") dirSelect.value = value;
  }
};

const clearLocalTable = (form) => {
  const search = form.querySelector('input[type="search"]');
  if (search) search.value = "";
  tableFilterSelects(form).forEach((select) => { select.value = ""; });
  const sortSelect = form.querySelector("[data-table-sort-select]");
  const dirSelect = form.querySelector("[data-table-dir-select]");
  if (sortSelect?.options.length) sortSelect.selectedIndex = 0;
  if (dirSelect) dirSelect.value = "asc";
  applyLocalTable(form, true);
  syncLocalTableUrl(form);
};

const initTables = (root = document) => {
  root.querySelectorAll("[data-table-toolbar]").forEach((form) => {
    const target = document.querySelector(form.dataset.tableTarget);
    const table = target?.matches("table") ? target : target?.closest("table");
    table?.querySelectorAll("[data-sort-link]").forEach((link) => {
      if (link.dataset.tableFocusBound) return;
      link.addEventListener("click", () => {
        try { sessionStorage.setItem("wgoctopus.tableFocus", link.dataset.sortKey || ""); } catch (_) { /* storage blocked */ }
      });
      link.dataset.tableFocusBound = "1";
    });
    if (!tableIsLocal(form)) {
      if (!form.dataset.tableServerBound) {
        form.querySelector("[data-table-sort-select]")?.addEventListener("change", () => form.requestSubmit());
        form.querySelector("[data-table-dir-select]")?.addEventListener("change", () => form.requestSubmit());
        form.dataset.tableServerBound = "1";
      }
      return;
    }
    if (!form.dataset.tableBound) {
      readLocalTableUrl(form);
      form.addEventListener("submit", (event) => { event.preventDefault(); applyLocalTable(form); syncLocalTableUrl(form); });
      form.querySelector('input[type="search"]')?.addEventListener("input", () => { applyLocalTable(form); syncLocalTableUrl(form); });
      tableFilterSelects(form).forEach((select) => select.addEventListener("change", () => { applyLocalTable(form); syncLocalTableUrl(form); }));
      form.querySelector("[data-table-sort-select]")?.addEventListener("change", () => {
        applyLocalTable(form); announceLocalSort(form, document.querySelector(form.dataset.tableTarget)?.closest("table") || document.querySelector(form.dataset.tableTarget), form.querySelector("[data-table-sort-select]").value, form.querySelector("[data-table-dir-select]")?.value || "asc"); syncLocalTableUrl(form);
      });
      form.querySelector("[data-table-dir-select]")?.addEventListener("change", () => {
        const current = form.querySelector("[data-table-sort-select]")?.value || "";
        applyLocalTable(form); announceLocalSort(form, document.querySelector(form.dataset.tableTarget)?.closest("table") || document.querySelector(form.dataset.tableTarget), current, form.querySelector("[data-table-dir-select]").value); syncLocalTableUrl(form);
      });
      form.querySelectorAll("[data-table-clear]").forEach((button) => button.addEventListener("click", (event) => { event.preventDefault(); clearLocalTable(form); }));
      form.dataset.tableBound = "1";
    }
    if (table && !table.dataset.tableSortBound) {
      table.addEventListener("click", (event) => {
        const button = event.target.closest(".table-sort[data-sort-key]");
        if (!button) return;
        const sortSelect = form.querySelector("[data-table-sort-select]");
        const dirSelect = form.querySelector("[data-table-dir-select]");
        const same = sortSelect?.value === button.dataset.sortKey;
        if (sortSelect) sortSelect.value = button.dataset.sortKey;
        if (dirSelect) dirSelect.value = same && dirSelect.value === "asc" ? "desc" : "asc";
        applyLocalTable(form);
        announceLocalSort(form, table, button.dataset.sortKey, dirSelect?.value || "asc");
        syncLocalTableUrl(form);
      });
      table.dataset.tableSortBound = "1";
    }
    applyLocalTable(form);
  });
};
const restoreTableFocus = () => {
  try {
    const key = sessionStorage.getItem("wgoctopus.tableFocus");
    if (!key) return;
    sessionStorage.removeItem("wgoctopus.tableFocus");
    const link = document.querySelector(`a[data-sort-link][data-sort-key="${CSS.escape(key)}"]`);
    if (link) {
      link.focus({ preventScroll: true });
      link.scrollIntoView({ block: "nearest" });
    }
  } catch (_) { /* storage blocked */ }
};
let swappedTableFocus = null;
document.addEventListener("htmx:beforeSwap", () => {
  const button = document.activeElement?.closest?.(".table-sort[data-sort-key]");
  if (!button) { swappedTableFocus = null; return; }
  const table = button.closest("table");
  const form = [...document.querySelectorAll("[data-table-toolbar]")].find((item) => {
    const target = document.querySelector(item.dataset.tableTarget);
    return (target?.matches("table") ? target : target?.closest("table")) === table;
  });
  swappedTableFocus = { target: form?.dataset.tableTarget, key: button.dataset.sortKey };
});
document.addEventListener("htmx:afterSettle", () => {
  if (!swappedTableFocus) return;
  const target = document.querySelector(swappedTableFocus.target || "");
  const table = target?.matches("table") ? target : target?.closest("table");
  const button = table?.querySelector(`.table-sort[data-sort-key="${CSS.escape(swappedTableFocus.key)}"]`);
  swappedTableFocus = null;
  if (button) button.focus({ preventScroll: true });
});
initTables();
addEventListener("load", () => { initTables(); restoreTableFocus(); });
document.addEventListener("htmx:afterSwap", () => initTables());
document.addEventListener("htmx:afterSettle", () => { initTables(); syncTableScrollers(); });
document.addEventListener("htmx:load", () => { initTables(); syncTableScrollers(); });
function selectTab(name, updateUrl = true) {
  const tab = [...document.querySelectorAll("[data-ui-tab]")].find((item) => item.dataset.uiTab === name);
  if (!tab) return;
  document.querySelectorAll("[data-ui-tab]").forEach((item) => { item.setAttribute("aria-selected", String(item === tab)); item.classList.toggle("btn-primary", item === tab); });
  document.querySelectorAll("[data-ui-panel]").forEach((panel) => { panel.hidden = panel.dataset.uiPanel !== name; });
  if (updateUrl) history.replaceState(null, "", `#${name}`);
}
if (document.querySelector("[data-ui-tab]")) {
  selectTab(location.hash.slice(1) || new URLSearchParams(location.search).get("tab") || "overview", false);
  addEventListener("hashchange", () => selectTab(location.hash.slice(1), false));
}
document.addEventListener("click", async (event) => {
  const themeToggle = event.target.closest("[data-theme-toggle]");
  if (themeToggle) {
    const next = root.getAttribute("data-bs-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-bs-theme", next);
    try { localStorage.setItem(THEME_KEY, next); } catch (_) { /* storage blocked: keep for this page */ }
    return;
  }
  const tab = event.target.closest("[data-ui-tab]");
  if (tab) { selectTab(tab.dataset.uiTab); return; }
  if (event.target.closest("[data-logout]")) {
    await fetch("/auth/logout", { method: "POST", headers: { "X-CSRF-Token": csrf() } });
    location.href = "/login";
    return;
  }
  const openDialog = event.target.closest("[data-open-dialog]");
  if (openDialog) {
    const dialog = document.getElementById(openDialog.dataset.openDialog);
    if (dialog) dialog.showModal();
  }
  const closeDialog = event.target.closest("[data-close-dialog]");
  if (closeDialog) closeDialog.closest("dialog")?.close();
  if (event.target.matches("dialog")) {
    const bounds = event.target.getBoundingClientRect();
    if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) event.target.close();
  }
  const qrButton = event.target.closest("[data-show-qr]");
  if (qrButton) {
    document.getElementById("qr-image").src = qrButton.dataset.showQr;
    document.getElementById("qr-dialog").showModal();
    return;
  }
  const button = event.target.closest("[data-copy], [data-copy-config]");
  if (!button) return;
  try {
    let value = button.dataset.copy;
    if (button.dataset.copyConfig) {
      const response = await fetch(button.dataset.copyConfig);
      if (!response.ok) throw new Error("Could not load config");
      value = await response.text();
    }
    await navigator.clipboard.writeText(value);
    toast("Copied to clipboard");
  } catch (_) { toast("Copy failed — check clipboard permissions"); }
});
document.addEventListener("submit", (event) => {
  const form = event.target.closest("[data-confirm-form]");
  if (!form || form.dataset.confirmed === "yes") { if (form) delete form.dataset.confirmed; return; }
  event.preventDefault();
  const dialog = document.getElementById("confirm-dialog");
  dialog.querySelector("#confirm-question").textContent = form.dataset.confirmForm;
  dialog.showModal();
  dialog.addEventListener("close", function decide() {
    dialog.removeEventListener("close", decide);
    if (dialog.returnValue === "confirm") {
      form.dataset.confirmed = "yes";
      form.requestSubmit(event.submitter);
    }
  });
});
document.addEventListener("htmx:beforeRequest", (event) => {
  // Keep the dashboard focus guard CSP-safe: HTMX trigger filters use eval.
  if (event.detail.elt.id === "status" && document.activeElement?.closest("#status")) {
    event.preventDefault();
    return;
  }
  event.target.classList.add("is-loading");
  const activeForm = document.activeElement.closest("form");
  window.pendingToast = activeForm?.dataset.toastSuccess
    || activeForm?.closest("dialog")?.dataset.toastSuccess
    || document.querySelector("dialog[open]")?.dataset.toastSuccess || null;
});
document.addEventListener("htmx:afterRequest", (event) => {
  event.target.classList.remove("is-loading");
  if (!event.detail.successful) delete window.pendingToast;
});
document.addEventListener("htmx:afterSwap", (event) => {
  if (event.detail.target === document.body && document.querySelector("[data-ui-tab]")) {
    selectTab(location.hash.slice(1) || new URLSearchParams(location.search).get("tab") || "overview", false);
  }
  if (event.detail.target === document.body && window.pendingToast) {
    toast(window.pendingToast);
    delete window.pendingToast;
  }
  const error = event.detail.target?.querySelector(".error,[role='alert']");
  if (error) event.detail.target.closest("dialog")?.querySelector("input,select,textarea")?.focus();
});
document.addEventListener("htmx:afterRequest", (event) => {
  const elt = event.detail.elt;
  const form = elt.matches("form") ? elt : elt.closest("form");
  const dialog = document.querySelector("dialog[open]") || elt.closest("dialog");
  const message = elt.dataset.toastSuccess || form?.dataset.toastSuccess || dialog?.dataset.toastSuccess;
  if (!message || !event.detail.successful) return;
  if (event.detail.target === document.body) window.pendingToast = message;
  else { delete window.pendingToast; dialog?.close(); toast(message); }
});
document.addEventListener("htmx:confirm", (event) => {
  if (!event.detail.question) return;
  event.preventDefault();
  const dialog = document.getElementById("confirm-dialog");
  dialog.querySelector("#confirm-question").textContent = event.detail.question;
  dialog.showModal();
  dialog.addEventListener("close", function decide() {
    dialog.removeEventListener("close", decide);
    if (dialog.returnValue === "confirm") event.detail.issueRequest(true);
  });
});

document.addEventListener("htmx:configRequest", (e) => { e.detail.headers["X-CSRF-Token"] = csrf(); });
document.addEventListener("htmx:responseError", (e) => {
  if (e.detail.xhr.status === 401) location.href = "/login";
  else {
    const form = e.detail.elt.closest("form");
    const errors = form?.querySelector(".form-errors") || document.querySelector("dialog[open] .form-errors");
    if (errors && e.detail.xhr.status >= 400 && e.detail.xhr.status < 500) {
      const parsed = new DOMParser().parseFromString(e.detail.xhr.responseText, "text/html");
      errors.textContent = parsed.querySelector(".narrow p, .error, [role='alert']")?.textContent.trim()
        || (e.detail.xhr.status === 403 ? "You are not allowed to perform this action." : "Check the form and try again.");
      return;
    }
    toast(e.detail.xhr.status === 403 ? "You are not allowed to perform this action." : "The request could not be completed.");
  }
});

document.getElementById("login-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = e.target, err = document.getElementById("login-error");
  err.hidden = true;
  const res = await fetch("/auth/login", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: form.username.value, password: form.password.value }),
  });
  if (res.ok) { location.href = "/"; return; }
  err.textContent = res.status === 429 ? "Too many attempts, try again later." : "Invalid username or password.";
  err.hidden = false;
});

const generator = document.getElementById("awg-generator");
if (generator) {
  const params = document.getElementById("awg-obfuscation");
  const findings = document.getElementById("awg-findings");
  const showFindings = (items) => {
    findings.replaceChildren(...items.map((item) => {
      const li = document.createElement("li");
      li.textContent = `${item.severity}: ${item.message}`;
      li.className = item.severity;
      return li;
    }));
  };
  const hStatus = (values) => {
    const ranges = [1, 2, 3, 4].map((i) => {
      const parts = String(values[`h${i}`] || "").split("-").map(Number);
      return parts.length === 1 ? [parts[0], parts[0]] : parts;
    });
    const clash = ranges.some(([lo, hi], i) => ranges.slice(i + 1).some(([a, b]) => Math.max(lo, a) <= Math.min(hi, b)));
    document.getElementById("awg-h-status").textContent = clash ? "clash — overlapping H ranges" : "ok — ranges do not overlap";
    document.getElementById("awg-h-status").className = clash ? "bad" : "ok";
  };
  document.querySelectorAll("[data-awg-tab]").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll("[data-awg-tab]").forEach((item) => item.setAttribute("aria-selected", String(item === tab)));
      document.querySelectorAll("[data-awg-panel]").forEach((panel) => { panel.hidden = panel.dataset.awgPanel !== tab.dataset.awgTab; });
    });
  });
  generator.elements.awg_version.addEventListener("change", (event) => {
    generator.elements.mtu.value = event.target.value === "2.0" ? 1500 : 1280;
  });
  const requestValidate = async () => {
    const values = JSON.parse(params.value);
    const form = new FormData(generator);
    const response = await fetch("/ui/instances/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: JSON.stringify({ awg_version: form.get("awg_version"), mtu: Number(form.get("mtu")), obfuscation: values }),
    });
    const result = await response.json();
    showFindings(result.findings || []);
    hStatus(values);
    return response.ok;
  };
  generator.elements.junk_level.addEventListener("input", (event) => {
    generator.elements.junk_level.nextElementSibling.value = event.target.value;
  });
  generator.elements.junk_preset.addEventListener("change", (event) => {
    if (event.target.value !== "") {
      generator.elements.junk_level.value = event.target.value;
      generator.elements.junk_level.nextElementSibling.value = event.target.value;
    }
  });
  generator.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = new FormData(generator);
    const body = Object.fromEntries(form.entries());
    delete body.junk_preset;
    body.mtu = Number(body.mtu);
    body.junk_level = Number(body.junk_level);
    body.mimic_host = body.mimic_host || null;
    for (const key of ["s1", "s2", "s3", "s4"]) body[key] = body[key] ? Number(body[key]) : null;
    for (const key of ["narrow_h", "header_protection", "content_padding", "random_timings",
      "random_trailers", "disable_cookies", "disable_h", "unite_s"]) body[key] = form.has(key);
    try {
      const response = await fetch("/ui/instances/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
        body: JSON.stringify(body),
      });
      const result = await response.json();
      if (result.obfuscation) params.value = JSON.stringify(result.obfuscation, null, 2);
      showFindings(result.findings || []);
      if (result.obfuscation) hStatus(result.obfuscation);
    } catch (_) {
      showFindings([{ severity: "error", message: "Generation request failed." }]);
    }
  });
  document.getElementById("awg-validate").addEventListener("click", async () => {
    try { await requestValidate(); }
    catch (_) { showFindings([{ severity: "error", message: "Enter valid JSON parameters." }]); }
  });
  document.getElementById("instance-create").addEventListener("submit", (event) => {
    const form = event.currentTarget;
    const generatorForm = new FormData(generator);
    form.elements.obfuscation_json.value = params.value === "{}" ? "" : params.value;
    form.elements.awg_version.value = generatorForm.get("awg_version");
    form.elements.mtu.value = generatorForm.get("mtu");
  });
}

// row action menus: <details class="row-menu"> with a fixed-position panel so table-responsive cannot clip it
const closeMenus = (except) => document.querySelectorAll("details.row-menu[open]").forEach((menu) => { if (menu !== except) menu.open = false; });
document.addEventListener("toggle", (event) => {
  const menu = event.target;
  if (!menu.matches?.("details.row-menu")) return;
  if (!menu.open) { delete menu.dataset.placed; return; }
  closeMenus(menu);
  const rect = menu.querySelector("summary").getBoundingClientRect();
  const panel = menu.querySelector(".row-menu-panel");
  panel.style.top = `${Math.min(rect.bottom + 4, innerHeight - panel.offsetHeight - 8)}px`;
  panel.style.left = `${Math.max(8, Math.min(rect.right - panel.offsetWidth, innerWidth - panel.offsetWidth - 8))}px`;
  menu.dataset.placed = "1"; // toggle fires after first paint; panel stays hidden until positioned
}, true);
document.addEventListener("click", (event) => {
  const inside = event.target.closest("details.row-menu");
  if (!inside || event.target.closest(".row-menu-panel")) closeMenus(inside && event.target.closest(".row-menu-panel") ? null : inside);
});
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  const open = document.querySelector("details.row-menu[open]");
  if (open) { open.open = false; open.querySelector("summary").focus(); }
  document.querySelectorAll("details.user-menu[open]").forEach((menu) => {
    menu.open = false;
    menu.querySelector("summary")?.focus();
  });
});
// sidebar account menu: one open at a time, close on outside click
document.addEventListener("click", (event) => {
  const inside = event.target.closest("details.user-menu");
  document.querySelectorAll("details.user-menu[open]").forEach((menu) => { if (menu !== inside) menu.open = false; });
});
addEventListener("scroll", () => closeMenus(), true);
addEventListener("resize", () => closeMenus());

/* settings: page-wide unsaved-changes bar. data-orig (set on error re-render) holds the stored value when the field shows rejected input. */
(() => {
  const bar = document.getElementById("settings-bar");
  const form = document.getElementById("settings-form");
  if (!bar || !form) return;
  let dirty = false;
  let leaving = false;
  const changed = (f) => {
    const o = f.dataset.orig;
    if (f.type === "checkbox") return f.checked !== (o !== undefined ? o === "1" : f.defaultChecked);
    if (f.tagName === "SELECT" && o === undefined) return f.selectedIndex !== Math.max(0, [...f.options].findIndex((x) => x.defaultSelected));
    return f.value !== (o !== undefined ? o : f.defaultValue);
  };
  const fields = () => [...form.elements].filter((f) => f.name && f.name !== "_csrf" && f.type !== "hidden" && f.type !== "submit");
  const render = () => {
    const rows = new Set();
    let n;
    fields().forEach((f) => { if (changed(f)) rows.add(f.closest("tr")); });
    form.querySelectorAll('input[name^="revert."]:not(:disabled)').forEach((h) => rows.add(h.closest("tr")));
    n = rows.size;
    dirty = n > 0;
    form.querySelectorAll("tr.is-dirty").forEach((r) => { if (!rows.has(r)) r.classList.remove("is-dirty"); });
    rows.forEach((r) => r && r.classList.add("is-dirty"));
    bar.querySelector(".settings-bar-text").textContent = (n === 1 ? bar.dataset.one : bar.dataset.many).replace("{n}", n);
    bar.hidden = n === 0;
  };
  window.addEventListener("beforeunload", (event) => {
    if (!dirty || leaving) return;
    event.preventDefault();
    event.returnValue = "";
  });
  window.addEventListener("pageshow", () => { leaving = false; });
  form.addEventListener("submit", (event) => {
    leaving = true;
    queueMicrotask(() => { if (event.defaultPrevented) leaving = false; });
  });
  document.addEventListener("click", (event) => {
    const target = event.target.closest("a[href], [data-logout]");
    if (!target || !dirty || leaving || event.defaultPrevented || event.button !== 0
        || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    if (target.matches("a")) {
      if (target.hasAttribute("download") || (target.target && target.target !== "_self")) return;
      const url = new URL(target.href, location.href);
      if (!["http:", "https:"].includes(url.protocol)) return;
      if (url.origin === location.origin && url.pathname === location.pathname
          && url.search === location.search && url.hash) return;
    }
    event.preventDefault();
    event.stopImmediatePropagation();
    const dialog = document.getElementById("confirm-dialog");
    if (dialog.open) return;
    dialog.querySelector("#confirm-question").textContent = form.dataset.confirmLeave;
    // Escape and Close must not reuse a previous confirmation.
    dialog.returnValue = "";
    dialog.addEventListener("close", () => {
      if (dialog.returnValue !== "confirm") return;
      leaving = true;
      target.click();
    }, { once: true });
    dialog.showModal();
  }, true);
  const pending = (row) => row.querySelector('input[name^="revert."]');
  const edited = (e) => { // a manual edit cancels a pending revert on that row
    if (!form.contains(e.target)) return;
    const h = pending(e.target.closest("tr") || form);
    if (h) h.disabled = true;
    render();
  };
  document.addEventListener("input", edited);
  document.addEventListener("change", edited);
  // "Revert to default": show the default in the field and queue the revert; nothing is applied until Save.
  form.addEventListener("click", (e) => {
    const b = e.target.closest("[data-revert]");
    if (!b) return;
    const row = b.closest("tr"), d = b.dataset.revert;
    row.querySelectorAll("[name^='v.']").forEach((f) => {
      if (f.type === "hidden") return;
      if (f.type === "checkbox") f.checked = f.name === "v.alert_kinds" ? d.split(",").includes(f.value) : d === "1";
      else f.value = d;
    });
    pending(row).disabled = false;
    render();
  });
  bar.addEventListener("click", (e) => {
    const act = e.target.closest("[data-act]");
    if (!act) return;
    if (act.dataset.act === "save") form.requestSubmit();
    else {
      form.reset();
      form.querySelectorAll('input[name^="revert."]').forEach((h) => { h.disabled = true; });
      fields().forEach((f) => {
        const o = f.dataset.orig;
        if (o === undefined) return;
        if (f.type === "checkbox") f.checked = o === "1"; else f.value = o;
      });
      render();
    }
  });
  render();
})();

// Node create form: SSH fields do not apply to pull-mode nodes.
(() => {
  const mode = document.getElementById("mgmt_mode");
  if (!mode || !document.getElementById("ssh_user")) return;
  const ids = ["ssh_host", "ssh_user", "ssh_port", "ssh_key_id"];
  const key = document.getElementById("ssh_key_id");
  const custom = document.getElementById("ssh_custom");
  const harden = document.getElementById("harden");
  const sync = () => {
    const pull = mode.value === "pull";
    ids.forEach((id) => {
      const input = document.getElementById(id);
      const row = input.closest(".form-field") || input.parentElement;
      row.hidden = pull;
      input.disabled = pull;
    });
    // a stored key makes per-node credentials redundant
    const hideCustom = pull || key.value !== "";
    custom.hidden = hideCustom;
    custom.querySelectorAll("input,textarea").forEach((el) => { el.disabled = hideCustom; });
    [harden, document.getElementById("harden_note")].forEach((el) => { (el.closest("label") || el).hidden = pull; });
    harden.disabled = pull;
  };
  const kind = document.getElementById("kind");
  const syncKind = () => {
    const hop = kind.value === "hop";
    [["hop_fields", hop], ["awg_fields", !hop]].forEach(([id, show]) => {
      const box = document.getElementById(id);
      box.hidden = !show;
      box.querySelectorAll("input").forEach((el) => { el.disabled = !show; });
    });
  };
  kind.addEventListener("change", syncKind);
  syncKind();
  mode.addEventListener("change", sync);
  key.addEventListener("change", sync);
  sync();
})();

// Image delivery settings apply only to Docker provisioning.
(() => {
  const method = document.querySelector("#provision-form [name=method]");
  const options = document.getElementById("docker-options");
  if (!method || !options) return;
  const sync = () => {
    const docker = method.value === "docker";
    options.hidden = !docker;
    options.querySelectorAll("select").forEach((input) => { input.disabled = !docker; });
    document.getElementById("docker-images-link").hidden = !docker;
  };
  method.addEventListener("change", sync);
  sync();
})();

// Diagnostic data is observational and never authorizes an apply.
document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-diagnostic-request]");
  if (!button || button.disabled) return;
  const panel = button.closest("[data-plan-diagnostic]");
  const status = panel.querySelector("[data-diagnostic-status]");
  const result = panel.querySelector("[data-diagnostic-result]");
  result.replaceChildren();
  status.textContent = panel.dataset.loading;
  button.disabled = true;
  panel.setAttribute("aria-busy", "true");
  try {
    const response = await fetch(panel.dataset.url, {method: "POST", credentials: "same-origin", cache: "no-store", headers: {"X-CSRF-Token": csrf(), "Accept": "application/json"}});
    if (!response.ok) {
      status.textContent = response.status === 409 ? panel.dataset.stale : response.status === 503 ? panel.dataset.unavailable : panel.dataset.error;
      return;
    }
    const data = await response.json();
    if (!data.diagnostic || !Array.isArray(data.diagnostic.domains) || !Array.isArray(data.diagnostic.interfaces)) throw new Error("Invalid diagnostic");
    status.textContent = "";
    const add = (parent, tag, text, className) => {
      const element = document.createElement(tag);
      element.textContent = text;
      if (className) element.className = className;
      parent.appendChild(element);
      return element;
    };
    const show = (value) => value == null || value === "" ? panel.dataset.none : typeof value === "object" ? JSON.stringify(value, null, 2) : String(value);
    const d = data.diagnostic;
    const metadata = {node_id: data.node_id, actor: data.actor, status: data.status, approval_available: data.approval_available, complete: d.complete, authoritative: d.authoritative, desired_revision: d.desired_revision, desired_checksum: d.desired_checksum, observed_revision: d.observed_revision, observed_checksum: d.observed_checksum, connection: data.connection};
    for (const [key, value] of Object.entries(metadata)) {
      const line = add(result, "p", "", "mb-1 text-break");
      add(line, "strong", key + ": ");
      add(line, "span", show(value));
    }
    for (const domain of d.domains) {
      const section = add(result, "section", "", "mt-3");
      add(section, "h3", show(domain.domain));
      add(section, "p", domain.complete === true ? panel.dataset.complete : panel.dataset.incomplete, "text-warning");
      for (const [label, values] of [[panel.dataset.reasons, domain.reasons], [panel.dataset.effects, domain.effects]]) {
        add(section, "h4", label);
        const list = add(section, "ul", "", "text-break");
        if (Array.isArray(values) && values.length) values.forEach((value) => add(list, "li", show(value)));
        else add(list, "li", panel.dataset.none);
      }
    }
    add(result, "h3", panel.dataset.interfaces, "mt-3");
    add(result, "pre", show(d.interfaces), "text-wrap text-break");
  } catch (_) {
    result.replaceChildren();
    status.textContent = panel.dataset.error;
  } finally {
    button.disabled = false;
    panel.removeAttribute("aria-busy");
  }
});

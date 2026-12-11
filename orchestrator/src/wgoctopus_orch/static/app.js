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
initTimeZoneControls();
syncTableScrollers();
addEventListener("load", () => syncTableScrollers());
addEventListener("resize", () => syncTableScrollers());
addEventListener("storage", (event) => {
  if (event.key === TZ_KEY) initTimeZoneControls();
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
document.addEventListener("input", (event) => {
  if (!event.target.matches("[data-table-search]")) return;
  const query = event.target.value.trim().toLocaleLowerCase();
  document.querySelectorAll(event.target.dataset.tableSearch).forEach((row) => {
    row.hidden = !row.textContent.toLocaleLowerCase().includes(query);
    if (row.hidden) {
      const box = row.querySelector("input[data-row-select]");
      if (box) box.checked = false;
    }
  });
  document.querySelectorAll("[data-peer-bulk]").forEach(bulkUpdate);
});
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
    localStorage.setItem("wgoctopus-theme", next);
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
});
addEventListener("scroll", () => closeMenus(), true);
addEventListener("resize", () => closeMenus());

/* settings: page-wide unsaved-changes bar. data-orig (set on error re-render) holds the stored value when the field shows rejected input. */
(() => {
  const bar = document.getElementById("settings-bar");
  const form = document.getElementById("settings-form");
  if (!bar || !form) return;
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
    form.querySelectorAll("tr.is-dirty").forEach((r) => { if (!rows.has(r)) r.classList.remove("is-dirty"); });
    rows.forEach((r) => r && r.classList.add("is-dirty"));
    bar.querySelector(".settings-bar-text").textContent = (n === 1 ? bar.dataset.one : bar.dataset.many).replace("{n}", n);
    bar.hidden = n === 0;
  };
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

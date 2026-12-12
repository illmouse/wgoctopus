"""Manual Playwright check. Use ONLY a disposable loopback UI; this saves settings.
Set WGOCTOPUS_TEST_UI_URL, WGOCTOPUS_TEST_UI_USER and WGOCTOPUS_TEST_UI_PASSWORD.
Requires playwright and a Chromium runtime; not part of the default smoke suite.
"""

import os
from urllib.parse import urlsplit

from playwright.sync_api import Error, sync_playwright

base = os.environ["WGOCTOPUS_TEST_UI_URL"].rstrip("/")
if urlsplit(base).hostname not in {"127.0.0.1", "localhost", "::1"}:
    raise SystemExit("Use a disposable loopback UI only")
with sync_playwright() as p:
    b = p.chromium.launch()
    page = b.new_page()
    assert page.request.post(
        base + "/auth/login",
        data={
            "username": os.environ["WGOCTOPUS_TEST_UI_USER"],
            "password": os.environ["WGOCTOPUS_TEST_UI_PASSWORD"],
        },
    ).ok
    page.goto(base + "/ui/settings?section=retention")
    f = page.locator('[name="v.events_retention_days"]')
    stored = f.input_value()
    new = str(int(stored) + 1)
    f.fill(new)
    page.locator(".settings-sections a[href*=administration]").click()
    d = page.locator("#confirm-dialog")
    d.wait_for(state="visible")
    d.locator("[value=cancel]").click()
    assert f.input_value() == new
    page.locator(".settings-sections a[href*=administration]").click()
    d.locator("[value=confirm]").click()
    page.wait_for_url("**section=administration")
    page.goto(base + "/ui/settings?section=retention")
    assert f.input_value() == stored
    print("PASS dirty navigation cancel and confirm")
    f.fill(new)
    page.locator("[data-act=discard]").click()
    assert f.input_value() == stored
    assert page.locator("#settings-bar").is_hidden()
    page.locator(".settings-sections a[href*=administration]").click()
    page.wait_for_url("**section=administration")
    page.goto(base + "/ui/settings?section=retention")
    print("PASS Discard and clean navigation")
    f.fill(new)
    page.locator("[data-act=save]").click()
    page.wait_for_load_state("networkidle")
    assert f.input_value() == new
    assert page.locator("#settings-bar").is_hidden()
    print("PASS Save without unload warning")
    row = f.locator("xpath=ancestor::tr")
    row.locator("[data-revert]").click()
    assert row.locator('[name^="revert."]').is_enabled()
    page.locator(".settings-sections a[href*=administration]").click()
    d.wait_for(state="visible")
    d.locator("[value=cancel]").click()
    assert row.locator('[name^="revert."]').is_enabled()
    print("PASS queued revert guard")
    page.locator("[data-act=discard]").click()
    f.fill(str(int(new) + 1))
    dialogs = []

    def cancel(dialog):
        dialogs.append(dialog.type)
        dialog.dismiss()

    page.on("dialog", cancel)
    try:
        page.reload(timeout=3000)
    except Error as exc:
        assert dialogs == ["beforeunload"], str(exc)
    assert dialogs == ["beforeunload"], dialogs
    assert f.input_value() == str(int(new) + 1)
    page.remove_listener("dialog", cancel)
    page.locator("[data-act=discard]").click()
    print("PASS reload cancel retains edits")
    b.close()

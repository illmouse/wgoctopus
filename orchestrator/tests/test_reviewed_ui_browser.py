"""Browser regression for frozen-plan review; no agent is contacted."""
import json
from pathlib import Path

import pytest

playwright = pytest.importorskip('playwright.sync_api')
ROOT = Path(__file__).resolve().parents[1] / 'src' / 'wgoctopus_orch'


def test_reviewed_preview_preserves_order_and_details():
    template = (ROOT / 'templates' / 'node.html').read_text()
    assert template.index('data-review-result') < template.index('Historical revision difference, not a reviewed live change plan.')
    assert '{% if can_provision and reviewed_execution_enabled %}' in template
    operations = [
        {'kind': 'daemon', 'target': 'wg0', 'stage': 'create', 'daemon': {'action': 'launch_create', 'observed': {'running': False}}},
        {'kind': 'link', 'target': 'wg0', 'stage': 'create', 'link_index_source': 'launch_receipt', 'link': [{'name': 'wg0', 'mtu': 1420}]},
        {'kind': 'uapi', 'target': 'wg0', 'stage': 'configure', 'uapi': {'fields': {'listen_port': '51820'}, 'peers': [{'public_key': '<img src=x>', 'allowed_ips': ['10.0.0.2/32']}]}},
        {'kind': 'firewall', 'target': 'wg0', 'stage': 'configure', 'firewall': [{'action': 'add'}]},
        {'kind': 'routing', 'target': 'wg0', 'stage': 'configure', 'routing': [{'destination': '10.0.0.0/24'}]},
        {'kind': 'hop', 'target': 'wg0', 'stage': 'configure', 'hop': {'action': 'apply'}, 'flows': [{'protocol': 'udp'}]},
        {'kind': 'store', 'target': 'wg0', 'stage': 'configure', 'store': {'path': '/state/wg0', 'content_changed': True}},
    ]
    plan = {'scope': 'frozen_node_operations_v1', 'interfaces': [], 'operations': operations}
    preview = {'plan': plan, 'connection': {'host': 'example.test'}, 'plan_digest': 'd' * 64, 'review_token': 'token-not-for-display', 'expires_in': 60}
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page()
        page.set_content('''<meta name="csrf-token" content="csrf"><div data-reviewed-plan data-preview-url="/preview" data-approval-url="/approval" data-ready="ready" data-loading="loading" data-expired="expired" data-unavailable="unavailable" data-uncertain="uncertain" data-applied="applied"><button data-review-request>Preview</button><p data-review-status></p><div data-review-result></div><input type="checkbox" data-review-ack><button data-review-confirm hidden disabled>Confirm</button></div><section id="historical">Historical revision difference, not a reviewed live change plan.</section>''')
        requests = []
        def handle(route):
            requests.append((route.request.url, route.request.post_data))
            route.fulfill(status=200, content_type='application/json', headers={'Access-Control-Allow-Origin': '*'}, body=json.dumps(preview if route.request.url.endswith('/preview') else {'status': 'applied'}))
        page.route('**/*', handle)
        page.evaluate("() => { const original = window.fetch; window.fetch = (url, opts) => original('http://review.local' + url, opts); }")
        page.add_script_tag(path=str(ROOT / 'static' / 'reviewed.js'))
        page.locator('[data-review-request]').click()
        page.wait_for_function("document.querySelector('[data-review-status]').textContent === 'ready'")
        rendered = page.locator('[data-review-result] pre').text_content()
        assert json.loads(rendered) == {'plan_digest': preview['plan_digest'], 'connection': preview['connection'], 'plan': plan}
        assert 'token-not-for-display' not in rendered
        assert page.locator('[data-review-result] img').count() == 0
        assert page.locator('#historical').text_content() == 'Historical revision difference, not a reviewed live change plan.'
        assert page.locator('[data-review-confirm]').is_disabled()
        page.locator('[data-review-ack]').check()
        page.locator('[data-review-confirm]').click()
        page.wait_for_function("document.querySelector('[data-review-status]').textContent === 'applied'")
        assert json.loads(requests[-1][1]) == {'review_token': preview['review_token'], 'plan_digest': preview['plan_digest'], 'confirm': True}
        browser.close()

// Dev-only acceptance against dev/topology_fixture.py, never a production URL.
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const base = process.env.TOPOLOGY_BASE_URL;
assert(base, 'Set TOPOLOGY_BASE_URL to the disposable fixture');
assert(new URL(base).hostname === '127.0.0.1' && new URL(base).protocol === 'http:', 'Use a disposable loopback fixture');
const evidence = process.env.TOPOLOGY_EVIDENCE_DIR || '/tmp/topology-browser';
fs.mkdirSync(evidence, { recursive: true });
(async () => {
  const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
  try {
    const context = await browser.newContext({ timezoneId: 'America/New_York', viewport: { width: 1440, height: 1000 } });
    assert.equal((await context.request.post(base + '/auth/login', { data: { username: 'fixture-viewer', password: 'synthetic-only-password' } })).status(), 200);
    const page = await context.newPage();
    const errors = [], expectedErrors = [];
    let injectingFailure = false;
    page.on('pageerror', e => errors.push(String(e)));
    page.on('console', m => { if (m.type() === 'error') (injectingFailure && m.text().startsWith('Failed to load resource:') ? expectedErrors : errors).push(m.text()); });
    const ready = () => page.waitForSelector('[data-topology][data-ready=true]');
    const graph = () => page.evaluate(() => {
      const c = document.querySelector('[data-topology-canvas]')._cyreg.cy;
      return { nodes: c.nodes().length, edges: c.edges().map(e => ({...e.data(),source:e.source().id(),target:e.target().id()})), moving: c.edges('.moving').map(e => e.data()), offset: c.edges('.moving').first().style('line-dash-offset'), canvases: document.querySelectorAll('canvas').length };
    });
    const refresh = async () => {
      await Promise.all([page.waitForResponse(r => r.url() === base + '/ui/topology/snapshot'), page.locator('[data-topology-action=refresh]').click()]);
      await page.waitForFunction(() => !document.querySelector('[data-topology-status]').textContent.includes('Refreshing snapshot.'));
    };
    await page.goto(base + '/ui/'); await ready();
    const initial = await page.evaluate(() => {
      const c = document.querySelector('[data-topology-canvas]')._cyreg.cy;
      return { nodes:c.nodes().map(n => ({...n.data(), x:n.position('x')})), edges:c.edges().map(e => e.data()) };
    });
    // Check full label bounds, shared physical identity, and manual positions.
    const band = await page.evaluate(() => {
      const cy = document.querySelector('[data-topology-canvas]')._cyreg.cy;
      const reserves = cy.nodes().filter(n => n.data('label').startsWith('Mock reserve'));
      const main = cy.nodes().difference(reserves);
      return { reserves: reserves.map(n => ({id:n.id(), bounds:n.boundingBox({includeLabels:true})})),
        main: main.map(n => ({id:n.id(), label:n.data('label'), bounds:n.boundingBox({includeLabels:true})})),
        edges: cy.edges().filter(e => e.data('kind') === 'placement').map(e => ({target:e.target().id(), instance:e.data('instance_id')})) };
    });
    // The first instance has two ingress hops; its reserve curve must avoid them.
    const curve = await page.evaluate(id => {
      const cy = document.querySelector('[data-topology-canvas]')._cyreg.cy;
      const edge = cy.edges().filter(e => e.data('kind') === 'placement' && e.data('instance_id') === 1 && e.target().id() === id).first();
      return {a:edge.source().position(), b:edge.target().position(), points:edge.controlPoints(),
        hops:cy.nodes().filter(n => n.data('node_kind') === 'hop' && !n.data('globally_unassigned')).map(n => n.position())};
    }, band.reserves[0].id);
    assert.equal(curve.points.length, 1);
    for (let i = 0; i <= 100; i++) {
      const t = i / 100, p = curve.points[0];
      const x = (1-t)**2*curve.a.x + 2*(1-t)*t*p.x + t*t*curve.b.x;
      const y = (1-t)**2*curve.a.y + 2*(1-t)*t*p.y + t*t*curve.b.y;
      for (const hop of curve.hops) assert(Math.hypot(x-hop.x, y-hop.y) > 40, 'reserve curve crosses ingress hop');
    }
    assert.equal(band.reserves.length, 2);
    assert.equal(new Set(band.reserves.map(n => n.id)).size, 2);
    assert.equal(band.edges.filter(e => e.target === band.reserves[0].id).length, 3);
    assert.equal(band.edges.filter(e => e.target === band.reserves[1].id).length, 1);
    assert(band.main.some(n => n.label === 'Unplaced AWG'));
    assert(band.main.some(n => n.label === 'Mock AWG 1'));
    for (const reserve of band.reserves) for (const node of band.main)
      assert(reserve.bounds.y2 + 20 <= node.bounds.y1, `${reserve.id} overlaps main ${node.id}`);
    const positions = () => page.evaluate(() => document.querySelector('[data-topology-canvas]')._cyreg.cy.nodes().map(n => [n.id(), n.position()]));
    await page.evaluate(id => { document.querySelector('[data-topology-canvas]')._cyreg.cy.$id(id).position({x:777, y:42}); }, band.reserves[0].id);
    const manual = await positions();
    await page.selectOption('#topology-instance', '2'); await refresh();
    assert.deepEqual(await positions(), manual, 'focus and unchanged refresh preserve manual positions');
    await page.selectOption('#topology-instance', '1');
    await page.reload(); await ready();
    // Remove one reserve from a synthetic snapshot to exercise the one-node band.
    const single = await (await context.request.get(base + '/ui/topology/snapshot')).json();
    const removed = band.reserves[1].id;
    const removedNode = Number(removed.split(':')[1]);
    single.instances.forEach(i => { i.placements = i.placements.filter(p => p.node_id !== removedNode); });
    single.elements = single.elements.filter(e => e.data.id !== removed && e.data.target !== removed && e.data.source !== removed);
    await page.route('**/ui/topology/snapshot', route => route.fulfill({json:single}));
    await refresh();
    const singleBounds = await page.evaluate(id => {
      const cy = document.querySelector('[data-topology-canvas]')._cyreg.cy;
      return {upper:cy.$id(id).boundingBox({includeLabels:true}), main:cy.nodes().filter(n => n.id() !== id).map(n => n.boundingBox({includeLabels:true}))};
    }, band.reserves[0].id);
    assert(singleBounds.main.every(b => singleBounds.upper.y2 + 20 <= b.y1));
    await page.unroute('**/ui/topology/snapshot'); await refresh();
    assert(!initial.nodes.some(n => n.kind === 'endpoint'));
    assert.equal(initial.nodes.filter(n => n.kind === 'physical').length, 9);
    for (const n of initial.nodes) assert(n.icon.startsWith('/static/topology-icon-'));
    for (const e of initial.edges) {
      const source = initial.nodes.find(n => n.id === e.source), target = initial.nodes.find(n => n.id === e.target);
      assert(source.x < target.x);
      if (e.kind === 'endpoint_candidate') assert.equal(e.forwarding, false);
    }
    assert(initial.edges.some(n => n.display_label.includes('203.0.113.40')));
    assert(initial.nodes.some(n => n.display_label.includes('198.51.100.12')));
    for (const ip of ['203.0.113.40', '203.0.113.41']) assert(initial.edges.some(n => n.display_label.includes(ip)));
    assert(!initial.nodes.some(n => n.display_label.includes('Public IP unknown')));
    assert(!initial.nodes.some(n => n.kind === 'snat'));
    const altered = await (await context.request.get(base + '/ui/topology/snapshot')).json();
    altered.elements.find(e => e.data.id === 'snat:1').data.source_ip = '203.0.113.99';
    await page.route('**/ui/topology/snapshot', route => route.fulfill({json:altered}));
    await refresh();
    assert(await page.evaluate(() => document.querySelector('[data-topology-canvas]')._cyreg.cy.$id('egress:1').data('display_label').includes('203.0.113.40')));
    altered.elements.find(e => e.data.id === 'snat:1').data.source_ip = null;
    await refresh();
    assert(await page.evaluate(() => document.querySelector('[data-topology-canvas]')._cyreg.cy.$id('egress:1').data('display_label').includes('203.0.113.40')));
    await page.unroute('**/ui/topology/snapshot'); await refresh();
    assert.equal(await page.locator('[data-topology-inspector], [data-topology-details], [data-topology-nodes]').count(), 0);
    assert.equal(await page.locator('[data-topology-fallback]').isVisible(), false);
    assert.equal(await page.locator('#status [data-topology]').count(), 0);
    assert.equal(await page.locator('a[href="/ui/topology"]').count(), 0);
    assert.equal((await graph()).nodes, 15); assert.equal((await graph()).canvases, 3);
    assert((await graph()).moving.every(e => e.instance_id === 1 && (e.kind === 'endpoint_target' || e.forwarding === true || e.kind === 'internet')));
    assert((await graph()).edges.some(e => e.kind === 'placement' && e.display_label.startsWith('Standby ') && e.forwarding === false));
    // Focus must not turn a standby membership into a forwarding route.
    const standby = await page.evaluate(() => {
      const cy = document.querySelector('[data-topology-canvas]')._cyreg.cy;
      const edge = cy.edges('[kind = "placement"]').filter(e => e.data('instance_id') === 1).first();
      const route = cy.edges('.route.moving').first();
      return {focused: edge.hasClass('focused'), moving: edge.hasClass('moving'),
        color: edge.style('line-color'), dash: edge.style('line-dash-pattern'),
        line: edge.style('line-style'), arrow: edge.style('target-arrow-shape'),
        curve: edge.style('curve-style'), points: edge.controlPoints(),
        a: edge.source().position(), b: edge.target().position(),
        routeColor: route.style('line-color'), routeMoving: route.hasClass('moving')};
    });
    assert(standby.focused && !standby.moving && standby.routeMoving);
    assert.notEqual(standby.color, standby.routeColor);
    assert.equal(standby.line, 'dashed'); assert.equal(standby.dash, '18 8');
    assert.equal(standby.arrow, 'none'); assert.equal(standby.curve, 'unbundled-bezier');
    assert(standby.points.length > 0);
    const p = standby.points[0], a = standby.a, b = standby.b;
    assert(Math.abs((b.x-a.x)*(p.y-a.y) - (b.y-a.y)*(p.x-a.x)) > 1);
    assert.equal(await page.locator('.topology-legend-unknown').count(), 0);
    const estimated = (await graph()).edges.find(e => e.id === 'egress:3').display_label;
    assert(estimated.includes('Exit') && estimated.includes('estimated'));
    assert(estimated.includes('Estimate based on egress AWG SSH address; not measured'));
    assert(!estimated.includes('NAT method'));
    assert((await graph()).moving.some(e => e.kind === 'endpoint_target'));
    assert((await graph()).moving.every(e => e.kind !== 'placement' && e.kind !== 'endpoint_candidate'));
    assert(initial.nodes.filter(n => n.kind === 'physical' && n.globally_unassigned).length === 2);
    assert(initial.nodes.filter(n => n.kind === 'physical').every(n => !n.display_label.includes('Ingress hop') && !n.display_label.includes('AWG node')));
    const first = (await graph()).offset; await page.waitForTimeout(300); assert.notEqual((await graph()).offset, first);
    await page.locator('[data-topology-action=pause]').click(); assert.equal((await graph()).moving.length, 0);
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.waitForFunction(() => document.querySelector('[data-topology-action=pause]').disabled);
    assert.equal((await graph()).moving.length, 0);
    await page.emulateMedia({ reducedMotion: 'no-preference' });
    await page.waitForFunction(() => !document.querySelector('[data-topology-action=pause]').disabled);
    assert.equal((await graph()).moving.length, 0); await page.locator('[data-topology-action=pause]').click();
    for (const width of [1440, 390, 320]) {
      await page.setViewportSize({ width, height: 1000 });
      for (const theme of ['light', 'dark']) {
        await page.evaluate(t => document.documentElement.dataset.bsTheme = t, theme);
        await page.getByRole('button', {name:'Fit topology', exact:true}).click();
        await page.waitForTimeout(120);
        await page.waitForFunction(() => document.documentElement.scrollWidth <= innerWidth + 1);
        const heights = await page.locator('.topology-controls select, .topology-controls button').evaluateAll(es => es.map(e => e.getBoundingClientRect().height));
        assert(Math.max(...heights) - Math.min(...heights) <= 1);
        await page.screenshot({ path: `${evidence}/${width}-${theme}.png`, fullPage: true });
      }
    }
    const canvas = page.locator('[data-topology-canvas]');
    await canvas.scrollIntoViewIfNeeded();
    const box = await canvas.boundingBox();
    const view = () => page.evaluate(() => { const c = document.querySelector('[data-topology-canvas]')._cyreg.cy; return {zoom:c.zoom(), pan:c.pan()}; });
    const old = await view();
    await page.getByRole('button', {name:'Zoom in', exact:true}).click();
    assert((await view()).zoom > old.zoom);
    await page.getByRole('button', {name:'Zoom out', exact:true}).click();
    await page.mouse.move(box.x + 12, box.y + 12);
    await page.mouse.down(); await page.mouse.move(box.x + 70, box.y + 65, {steps:8}); await page.mouse.up();
    assert.notDeepEqual((await view()).pan, old.pan);
    const preWheel = (await view()).zoom;
    await canvas.hover(); await page.waitForTimeout(300);
    await page.mouse.wheel(0, -180); await page.waitForTimeout(300);
    assert.notEqual((await view()).zoom, preWheel);
    await page.getByRole('button', {name:'Fit topology', exact:true}).click();
    assert((await view()).zoom >= .72);
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.selectOption('#topology-instance', '2');
    await page.evaluate(() => { window.savedGraph = document.querySelector('[data-topology-canvas]')._cyreg.cy; });
    for (let n = 0; n < 3; n++) await page.evaluate(async () => { await htmx.ajax('GET', '/ui/fragments/status', { target: '#status', swap: 'innerHTML' }); });
    assert(await page.evaluate(() => window.savedGraph === document.querySelector('[data-topology-canvas]')._cyreg.cy));
    for (let n = 0; n < 5; n++) await refresh();
    assert.equal(await page.locator('#topology-instance').inputValue(), '2');
    assert.equal((await graph()).canvases, 3);
    // Real authenticated writes to the disposable fixture, then real snapshot fetches.
    const admin = await browser.newContext();
    assert.equal((await admin.request.post(base + '/auth/login', { data: { username: 'fixture-admin', password: 'synthetic-only-password' } })).status(), 200);
    const identity = await (await admin.request.get(base + '/auth/me')).json();
    const headers = { 'X-CSRF-Token': identity.csrf_token };
    // Real active switch retains the old node as standby and stable ingress IDs.
    await page.selectOption('#topology-instance', '1');
    const beforeSwitch = (await graph()).edges.filter(e => e.kind === 'ingress' && e.instance_id === 1);
    assert(beforeSwitch.length > 0);
    assert.equal((await admin.request.post(base + '/ui/instances/1/switch?node_id=2', { headers })).status(), 204);
    await refresh();
    const switched = (await graph()).edges.filter(e => e.kind === 'ingress' && e.instance_id === 1);
    assert.deepEqual(switched.map(e => e.id), beforeSwitch.map(e => e.id));
    for (const edge of switched) {
      assert.equal(edge.source, beforeSwitch.find(e => e.id === edge.id).source);
      assert.equal(edge.target, 'node:2');
    }
    assert((await graph()).moving.filter(e => e.kind === 'ingress').every(e => e.target === 'node:2'));
    assert.equal(await page.locator('#topology-instance').inputValue(), '1');
    assert.equal((await admin.request.post(base + '/ui/instances/1/switch?node_id=1', { headers })).status(), 204);
    await refresh();
    const created = await admin.request.post(base + '/ui/instances/create', { headers, form: { name: 'browser-test', listen_port: '12345', address: '10.99.0.1/24' }, maxRedirects: 0 });
    assert.equal(created.status(), 303);
    const id = created.headers().location.split('/').pop();
    await refresh(); await page.selectOption('#topology-instance', id);
    assert.equal((await graph()).nodes, 16);
    assert.equal((await admin.request.post(base + `/ui/instances/${id}/delete`, { headers, form: { confirm: 'yes' }, maxRedirects: 0 })).status(), 303);
    await page.evaluate(() => document.querySelector('[data-topology-action=refresh]').click());
    await page.waitForFunction(() => !document.querySelector('[data-topology-status]').textContent.includes('Refreshing snapshot.'));
    assert.equal(await page.locator('#topology-instance').inputValue(), '1'); assert.equal((await graph()).nodes, 15);
    // HTMX swap lifecycle: real HTMX cleanup/load, repeat without adding scripts or globals.
    for (let n = 0; n < 3; n++) {
      await page.evaluate(async () => { await htmx.ajax('GET', '/ui/instances', { target: 'main', select: 'main > *', swap: 'innerHTML' }); });
      assert.equal(await page.locator('canvas').count(), 0);
      await page.evaluate(async () => { await htmx.ajax('GET', '/ui/', { target: 'main', select: 'main > *', swap: 'innerHTML' }); });
      await ready(); assert.equal((await graph()).canvases, 3);
    }
    // Virtual clock verifies actual scheduled delays without several minutes of sleeps.
    await page.clock.install();
    await page.reload(); await ready();
    let requests = 0, release;
    await page.evaluate(id => { document.querySelector('[data-topology-canvas]')._cyreg.cy.$id(id).position({x:777, y:42}); }, band.reserves[0].id);
    const beforePoll = await positions();
    await page.clock.runFor(15100);
    await page.waitForFunction(() => !document.querySelector('[data-topology-status]').textContent.includes('Refreshing snapshot.'));
    assert.deepEqual(await positions(), beforePoll, 'unchanged scheduled poll preserves manual positions');
    const snapshot = await (await context.request.get(base + '/ui/topology/snapshot')).json();
    await page.route('**/ui/topology/snapshot', async route => { requests++; await new Promise(resolve => release = resolve); await route.fulfill({ json: snapshot }); });
    await page.locator('[data-topology-action=refresh]').click();
    await page.waitForFunction(() => document.querySelector('[data-topology-status]').textContent.includes('Refreshing snapshot.'));
    for (let n = 0; n < 5; n++) await page.locator('[data-topology-action=refresh]').click();
    assert.equal(requests, 1); release(); await new Promise(resolve => setTimeout(resolve, 100));
    await page.unroute('**/ui/topology/snapshot');
    await page.route('**/ui/topology/snapshot', route => { requests++; return route.fulfill({ json: snapshot }); });
    // Simulated persisted events, NOT actual Chromium back/forward-cache admission.
    for (let n = 0; n < 3; n++) {
      const prior = requests;
      await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', {persisted:true})));
      assert.equal((await graph()).moving.length, 0);
      await page.clock.runFor(130000); assert.equal(requests, prior);
      await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted:true})));
      await page.waitForFunction(() => !document.querySelector('[data-topology-status]').textContent.includes('Refreshing snapshot.'));
      assert.equal(requests, prior + 1); assert.equal((await graph()).canvases, 3);
      await page.clock.runFor(15100);
      await page.waitForFunction(() => !document.querySelector('[data-topology-status]').textContent.includes('Refreshing snapshot.'));
      assert.equal(requests, prior + 2);
    }
    // Simulated visibility API event, with real listener, timer and animation assertions.
    await page.evaluate(() => { Object.defineProperty(document, 'hidden', { configurable: true, value: true }); document.dispatchEvent(new Event('visibilitychange')); });
    assert.equal((await graph()).moving.length, 0); const hiddenRequests = requests;
    await page.clock.runFor(130000); assert.equal(requests, hiddenRequests);
    await page.evaluate(() => { delete document.hidden; document.dispatchEvent(new Event('visibilitychange')); });
    await new Promise(resolve => setTimeout(resolve, 100)); assert.equal(requests, hiddenRequests + 1);
    await page.unroute('**/ui/topology/snapshot');
    injectingFailure = true; requests = 0;
    await page.route('**/ui/topology/snapshot', route => { requests++; return route.fulfill({ status: 500, body: 'failed' }); });
    await refresh(); assert((await page.locator('[data-topology-status]').innerText()).includes('may be stale'));
    await page.clock.runFor(28000); assert.equal(requests, 1);
    await page.clock.runFor(2100); await new Promise(resolve => setTimeout(resolve, 100)); assert.equal(requests, 2);
    await page.clock.runFor(58000); assert.equal(requests, 2);
    await page.clock.runFor(2100); await new Promise(resolve => setTimeout(resolve, 100)); assert.equal(requests, 3);
    for (let count = 4; count <= 5; count++) {
      const prior = requests;
      await page.clock.runFor(117000); assert.equal(requests, prior);
      await page.clock.runFor(3100);
      await new Promise(resolve => setTimeout(resolve, 100)); assert.equal(requests, count);
    }
    await page.unroute('**/ui/topology/snapshot');
    // Real fetch cancellation at the ten-second timeout, using a virtual clock.
    await page.reload(); await ready();
    let aborted = 0;
    page.on('requestfailed', request => { if (request.url().endsWith('/ui/topology/snapshot') && request.failure().errorText.includes('ABORTED')) aborted++; });
    await page.route('**/ui/topology/snapshot', () => {});
    await page.locator('[data-topology-action=refresh]').click();
    await page.clock.runFor(10100);
    await page.waitForFunction(() => document.querySelector('[data-topology-status]').textContent.includes('may be stale'));
    await new Promise(resolve => setTimeout(resolve, 100)); assert.equal(aborted, 1);
    await page.unroute('**/ui/topology/snapshot');
    for (const code of [401, 403]) {
      await page.reload(); await ready(); requests = 0;
      await page.route('**/ui/topology/snapshot', route => { requests++; return route.fulfill({ status: code, body: '' }); });
      await refresh(); assert((await page.locator('[data-topology-status]').innerText()).includes('access denied'));
      assert.equal((await graph()).moving.length, 0);
      await page.clock.runFor(130000); assert.equal(requests, 1);
      await page.unroute('**/ui/topology/snapshot');
    }
    // Actual session revocation produces a real 401 (not just mocked status handling).
    await page.reload(); await ready();
    const me = await (await context.request.get(base + '/auth/me')).json();
    assert.equal((await context.request.post(base + '/auth/logout', { headers: { 'X-CSRF-Token': me.csrf_token } })).status(), 204);
    await refresh(); assert((await page.locator('[data-topology-status]').innerText()).includes('access denied'));
    await page.evaluate(() => document.querySelector('[data-topology]').topologyDispose()); assert.equal(await page.locator('canvas').count(), 0);
    const nojs = await browser.newContext({ javaScriptEnabled: false, storageState: await admin.storageState(), viewport: { width: 320, height: 1000 } });
    const fallback = await nojs.newPage(); await fallback.goto(base + '/ui/');
    for (const name of ['Mock-Atlantic', 'Mock-Boreal', 'Mock-Coastal']) assert((await fallback.locator('[data-topology-fallback]').innerText()).includes(name));
    const fallbackText = await fallback.locator('[data-topology-fallback]').innerText();
    assert(fallbackText.includes('192.0.2.12 (estimated)'));
    assert(fallbackText.includes('Estimate based on egress AWG SSH address; not measured'));
    assert(!fallbackText.includes('NAT method'));
    assert.equal(await fallback.locator('canvas').count(), 0);
    await fallback.screenshot({ path: `${evidence}/320-nojs.png`, fullPage: true });
    assert.deepEqual(errors, []);
    const result = { result: 'PASS', nodes: initial.nodes.length, edges: initial.edges.length, screenshots: evidence, errors, expectedInjectedHttpErrors: expectedErrors, visibility: 'simulated visibilitychange API; real listeners, polling and motion', checks: 'six viewport/theme combinations, noJS, real create/delete/refresh, selection persistence/fallback, pause/reduced-motion, HTMX repeated cleanup/reinit, no overlap, hidden polling/motion, 15s polling, 30/60/120s capped backoff, timeout abort, active switch endpoints, dashboard status fragment isolation, graph pan/zoom/wheel, no inspector, simulated persisted page restoration, 401/403 stop, real logout 401, disposal' };
    fs.writeFileSync(`${evidence}/results.json`, JSON.stringify(result, null, 2) + '\n');
    console.log(JSON.stringify(result));
  } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exit(1); });

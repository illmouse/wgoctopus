"""Read-only approved-icon checks against the existing inert loopback fixture."""
import hashlib
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = 'http://127.0.0.1:18766'
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'dev/topology-evidence/approved-icons-b'
SOURCE = Path('/home/bastion/git/wgoctopus-topology-icon-concepts')
GRAPH = "document.querySelector('[data-topology-canvas]')._cyreg.cy"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    context = browser.new_context(viewport={'width': 1440, 'height': 1000}, device_scale_factor=1)
    assert context.request.post(BASE + '/auth/login', data={
        'username': 'fixture-viewer', 'password': 'synthetic-only-password',
    }).status == 200
    page = context.new_page()
    errors = []
    page.on('pageerror', lambda e: errors.append(str(e)))
    page.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
    page.goto(BASE + '/ui/')
    page.wait_for_selector('[data-topology][data-ready=true]')
    page.locator('[data-topology-action=pause]').click()
    checks = []
    for role in ('clients', 'hop', 'awg', 'internet'):
        for theme in ('light', 'dark'):
            name = f'topology-icon-{role}' + ('-dark' if theme == 'dark' else '') + '.svg'
            original = (SOURCE / f'b-{role}-{theme}.svg').read_bytes()
            local = (ROOT / 'src/wgoctopus_orch/static' / name).read_bytes()
            served = context.request.get(BASE + '/static/' + name)
            assert served.status == 200 and served.body() == local == original
            checks.append({'asset': name, 'sha256': hashlib.sha256(original).hexdigest()})
    states = []
    for layout in ('readable', 'elk'):
        page.select_option('#topology-layout', layout)
        page.wait_for_function("() => document.querySelector('[data-topology]').dataset.layoutBusy === 'false'")
        for width in (1440, 390, 320):
            page.set_viewport_size({'width': width, 'height': 1000})
            page.locator('[data-topology-action=fit]').click()
            before = page.evaluate(f'() => {{const cy={GRAPH};return {{positions:cy.nodes().map(n=>n.position()),pan:cy.pan(),zoom:cy.zoom()}};}}')
            for theme in ('light', 'dark'):
                page.evaluate('(theme)=>document.documentElement.dataset.bsTheme=theme', theme)
                page.wait_for_timeout(200)
                state = page.evaluate(f'''() => {{const cy={GRAPH};return {{
                    positions:cy.nodes().map(n=>n.position()),pan:cy.pan(),zoom:cy.zoom(),
                    nodes:cy.nodes().map(n=>({{id:n.id(),shape:n.style('shape'),width:n.width(),
                      imageWidth:n.style('background-width'),imageHeight:n.style('background-height'),
                      image:n.style('background-image'),border:n.style('border-width'),
                      outline:n.style('outline-width'),member:n.hasClass('member')}})),
                    controls:[...document.querySelectorAll('.topology-controls select,.topology-controls button')].map(e=>e.getBoundingClientRect().height),
                    overflow:document.documentElement.scrollWidth>innerWidth+1
                }};}}''')
                assert state['positions'] == before['positions'] and state['pan'] == before['pan'] and state['zoom'] == before['zoom']
                assert not state['overflow'] and all(h == 44 for h in state['controls'])
                for node in state['nodes']:
                    assert node['shape'] == 'ellipse' and node['width'] == 68
                    assert node['imageWidth'] == '100%' and node['imageHeight'] == '100%', node
                    assert node['border'] == '0px'
                    assert ('-dark.svg' in node['image']) == (theme == 'dark')
                    assert node['outline'] == ('3px' if node['member'] else '0px')
                states.append({'layout': layout, 'viewport': width, 'theme': theme, **state})
                page.screenshot(path=str(OUT / f'b-{layout}-{width}-{theme}.png'), full_page=True)
        # Actual graph zooms, not extra image slots: fixed pan for same-view theme comparison.
        page.set_viewport_size({'width':1440,'height':1000})
        for size in (68, 48):
            page.evaluate(f'() => {{const cy={GRAPH};cy.zoom({size}/68);cy.center();}}')
            for theme in ('light','dark'):
                page.evaluate('(theme)=>document.documentElement.dataset.bsTheme=theme', theme)
                page.wait_for_timeout(200)
                page.locator('[data-topology-canvas]').screenshot(path=str(OUT / f'b-{layout}-actual-{size}px-{theme}.png'))
        old = page.evaluate(f'()=>{GRAPH}.nodes(".member").map(n=>n.id())')
        page.select_option('#topology-instance','2')
        new = page.evaluate(f'()=>{GRAPH}.nodes(".member").map(n=>n.id())')
        assert old != new
        page.select_option('#topology-instance','1')
    page.locator('#topology-instance').focus()
    assert page.locator('#topology-instance').evaluate('(e)=>e===document.activeElement')
    page.screenshot(path=str(OUT / 'keyboard-focus.png'), full_page=True)
    assert not errors, errors
    (OUT / 'icons-b-results.json').write_text(json.dumps({
        'result':'PASS','browser':'Chromium','assets':checks,'states':states,
        'checks':['byte-identical original/local/served SVGs', 'full-size circular images',
                  'theme changes preserve positions/pan/zoom', 'external membership outlines',
                  'both layouts, three viewports, two themes', 'actual graph zoom 68px and 48px',
                  'selection changes membership', 'keyboard control focus'], 'errors': errors,
    }, indent=2))
    browser.close()
print('PASS: approved B source/served bytes, full-circle geometry, themes, layouts, selection, screenshots')

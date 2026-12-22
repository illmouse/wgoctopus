// Read-only acceptance on the inert local fixture; no infrastructure or DB writes.
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const base = 'http://127.0.0.1:18766';
const evidence = process.env.TOPOLOGY_EVIDENCE_DIR || 'dev/topology-evidence/elk-comparison';
fs.mkdirSync(evidence, {recursive:true});
(async () => {
  const browser = await chromium.launch({headless:true,args:['--no-sandbox']});
  try {
    const context = await browser.newContext({viewport:{width:1440,height:1000}});
    assert.equal((await context.request.post(base+'/auth/login',{data:{username:'fixture-viewer',password:'synthetic-only-password'}})).status(),200);
    const page = await context.newPage(), errors = [];
    page.on('pageerror', e => errors.push(String(e)));
    page.on('console', m => {if(m.type()==='error') errors.push(m.text());});
    const ready = () => page.waitForSelector('[data-topology][data-ready=true]');
    const settled = () => page.waitForFunction(() => document.querySelector('[data-topology]').dataset.layoutBusy === 'false');
    const graph = () => page.evaluate(() => {
      const cy = document.querySelector('[data-topology-canvas]')._cyreg.cy;
      return {data:cy.elements().map(e=>e.data()),positions:cy.nodes().map(n=>({id:n.id(),x:n.position('x'),y:n.position('y')})),canvases:document.querySelectorAll('canvas').length,zoom:cy.zoom(),pan:cy.pan()};
    });
    const refresh = async () => {
      await Promise.all([page.waitForResponse(r=>r.url()===base+'/ui/topology/snapshot'),page.locator('[data-topology-action=refresh]').click()]);
      await page.waitForFunction(()=>!document.querySelector('[data-topology-status]').textContent.includes('Refreshing'));await settled();
    };
    await page.goto(base+'/ui/');await ready();
    assert.equal(await page.locator('#topology-layout').inputValue(),'readable');
    const servedStrings = await page.locator('[data-topology]').getAttribute('data-strings').then(JSON.parse);
    assert(servedStrings.layout_failed && !servedStrings.layout_failed.startsWith('topology.'));
    const layoutFailureText = servedStrings.layout_failed || servedStrings.unknown;
    const snapshot = await (await context.request.get(base+'/ui/topology/snapshot')).json();
    fs.writeFileSync(evidence+'/snapshot.json', JSON.stringify(snapshot,null,2));
    // Freeze responses at this seed so all screenshots compare identical data.
    await page.route('**/ui/topology/snapshot',route=>route.fulfill({json:snapshot}));
    const baseline = await graph();
    assert.equal(baseline.canvases,3);
    for (const n of baseline.data.filter(n=>!n.source)) {
      if(n.kind==='clients') assert.equal(n.display_label,snapshot.instances.find(i=>i.id===n.instance_id).label);
      if(n.kind==='internet') assert.equal(n.display_label,'Internet');
      assert(!n.display_label.includes('Endpoint'));
    }
    assert(baseline.data.filter(e=>e.kind==='egress').every(e=>e.target.startsWith('internet:') && e.display_label.startsWith('SNAT\n')));
    for(const n of baseline.data.filter(n=>!n.source)) assert(await page.evaluate(async url=>{const i=new Image();i.src=url;await i.decode();return i.naturalWidth>0;},n.icon));
    const results={result:'PASS',screenshots:[],checks:[],errors,translationGap:!servedStrings.layout_failed || layoutFailureText==='topology.layout_failed' ? 'Existing fixture process has pre-ELK Python catalog loaded; layout labels and failure message are raw keys. Fresh-process catalog verified by Python tests; fixture not restarted.' : null};
    assert.equal(baseline.data.filter(n=>n.kind==='physical').length,5);
    for(const ip of ['192.0.2.20','198.51.100.10','198.51.100.11','198.51.100.12','203.0.113.40','203.0.113.41','203.0.113.42']) assert(baseline.data.some(n=>n.display_label?.includes(ip)));
    assert(baseline.data.filter(n=>!n.source).every(n=>n.icon.startsWith('/static/topology-icon-')));
    assert(!baseline.data.some(n=>n.display_label?.includes('Public IP unknown')));
    assert(!baseline.data.some(n=>n.kind==='snat'));
    assert(await page.evaluate(()=>document.querySelector('[data-topology-canvas]')._cyreg.cy.nodes().every(n=>n.style('shape')==='ellipse')));
    for (const layout of ['readable','elk']) {
      await page.selectOption('#topology-instance','1');
      await page.selectOption('#topology-layout',layout);await settled();
      assert.equal(await page.locator('#topology-layout').inputValue(),layout);
      assert.deepEqual((await graph()).data,baseline.data);
      const g=await graph();
      for(const edge of g.data.filter(e=>e.source)) {
        assert(g.positions.find(n=>n.id===edge.source).x < g.positions.find(n=>n.id===edge.target).x);
      }
      for(const width of [1440,390,320]) {
        await page.setViewportSize({width,height:1000});
        for(const theme of ['light','dark']) {
          await page.evaluate(t=>document.documentElement.dataset.bsTheme=t,theme);
          await page.locator('[data-topology-action=fit]').click();await page.waitForTimeout(100);
          assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
          const heights=await page.locator('.topology-controls select,.topology-controls button').evaluateAll(es=>es.map(e=>e.getBoundingClientRect().height));
          assert(heights.every(h=>h===44));
          const path=`${evidence}/${layout}-${width}-${theme}.png`;await page.screenshot({path,fullPage:true});results.screenshots.push(path);
        }
      }
      await page.setViewportSize({width:1440,height:1000});
      await page.selectOption('#topology-instance','2');
      const before=await graph();await refresh();await refresh();assert.deepEqual((await graph()).positions,before.positions);
      assert.equal(await page.locator('#topology-instance').inputValue(),'2');
      await page.emulateMedia({reducedMotion:'reduce'});await page.waitForFunction(()=>document.querySelector('[data-topology-action=pause]').disabled);
      assert.equal(await page.evaluate(()=>document.querySelector('[data-topology-canvas]')._cyreg.cy.edges('.moving').length),0);
      await page.emulateMedia({reducedMotion:'no-preference'});await page.waitForFunction(()=>!document.querySelector('[data-topology-action=pause]').disabled);
      await page.locator('[data-topology-action=pause]').click();
      assert.equal(await page.evaluate(()=>document.querySelector('[data-topology-canvas]')._cyreg.cy.edges('.moving').length),0);
      await page.locator('[data-topology-action=pause]').click();
      const view=await graph();await page.locator('[data-topology-action=zoom_in]').click();assert((await graph()).zoom>view.zoom);
      await page.locator('[data-topology-action=zoom_out]').click();
      const canvas=page.locator('[data-topology-canvas]');await canvas.scrollIntoViewIfNeeded();const box=await canvas.boundingBox();
      const pan=(await graph()).pan;await page.mouse.move(box.x+10,box.y+10);await page.mouse.down();await page.mouse.move(box.x+60,box.y+60,{steps:5});await page.mouse.up();assert.notDeepEqual((await graph()).pan,pan);
      const zoom=(await graph()).zoom;await canvas.hover();await page.waitForTimeout(300);await page.mouse.wheel(0,-180);await page.waitForTimeout(300);assert.notEqual((await graph()).zoom,zoom);
      // Same schema, stable edge IDs, changed backend: use response interception only.
      const switched=JSON.parse(JSON.stringify(snapshot));
      for(const e of switched.elements) if(e.data.kind==='ingress'&&e.data.instance_id===1)e.data.target='node:2';
      switched.elements.find(e=>e.data.id==='egress:1').data.source='node:2';
      switched.elements.find(e=>e.data.id==='snat:1').data.source_ip='203.0.113.41';
      await page.unroute('**/ui/topology/snapshot');await page.route('**/ui/topology/snapshot',route=>route.fulfill({json:switched}));await refresh();
      assert(await page.evaluate(()=>{const e=document.querySelector('[data-topology-canvas]')._cyreg.cy.$id('egress:1');return e.source().id()==='node:2' && e.target().id()==='internet:1' && e.data('display_label')==='SNAT\n203.0.113.41';}));
      assert(await page.evaluate(()=>document.querySelector('[data-topology-canvas]')._cyreg.cy.edges().filter(e=>e.data('kind')==='ingress'&&e.data('instance_id')===1).every(e=>e.target().id()==='node:2')));
      await page.unroute('**/ui/topology/snapshot');await page.route('**/ui/topology/snapshot',route=>route.fulfill({json:snapshot}));await refresh();
      results.checks.push(layout+': same data, rightward edges, screenshots, controls, unchanged refresh, selection, reduced motion, pause, pan/zoom, stable edge.move');
    }
    // Unknown source remains honest even though every default seed is explicit SNAT.
    const unknown=JSON.parse(JSON.stringify(snapshot));
    unknown.elements.find(e=>e.data.id==='snat:1').data.source_ip=null;
    await page.unroute('**/ui/topology/snapshot');await page.route('**/ui/topology/snapshot',route=>route.fulfill({json:unknown}));await refresh();
    assert(await page.evaluate(()=>document.querySelector('[data-topology-canvas]')._cyreg.cy.$id('egress:1').data('display_label').includes('Source IP unknown')));
    unknown.elements.find(e=>e.data.id==='snat:1').data.method='masquerade';
    await refresh();
    assert(await page.evaluate(()=>document.querySelector('[data-topology-canvas]')._cyreg.cy.$id('egress:1').data('display_label')==='SNAT\nMASQUERADE'));
    await page.unroute('**/ui/topology/snapshot');await page.route('**/ui/topology/snapshot',route=>route.fulfill({json:snapshot}));await refresh();
    await page.evaluate(()=>{window.savedGraph=document.querySelector('[data-topology-canvas]')._cyreg.cy;});
    for(let n=0;n<3;n++) await page.evaluate(async()=>{await htmx.ajax('GET','/ui/fragments/status',{target:'#status',swap:'innerHTML'});});
    assert(await page.evaluate(()=>window.savedGraph===document.querySelector('[data-topology-canvas]')._cyreg.cy));
    await page.evaluate(()=>{const s=document.querySelector('#topology-layout');for(let i=0;i<20;i++){s.value=i%2?'readable':'elk';s.dispatchEvent(new Event('change'));}});
    await page.waitForTimeout(600);assert.equal(await page.locator('#topology-layout').inputValue(),'readable');
    const afterRapid=await graph();await page.waitForTimeout(200);assert.deepEqual((await graph()).positions,afterRapid.positions);
    // Pending delayed run is cancelled by a rapid toggle, then by actual HTMX cleanup.
    await page.evaluate(()=>{const Layout=cytoscape('layout','elk');window.elkRun=Layout.prototype.run;Layout.prototype.run=function(){const self=this;setTimeout(()=>{if(!self.cancelled)window.elkRun.call(self);},150);return this;};});
    await page.selectOption('#topology-layout','elk');await page.selectOption('#topology-layout','readable');await page.waitForTimeout(300);
    for(let n=0;n<3;n++){
      await page.selectOption('#topology-layout','elk');
      await page.evaluate(async()=>{await htmx.ajax('GET','/ui/instances',{target:'main',select:'main > *',swap:'innerHTML'});});
      assert.equal(await page.locator('canvas').count(),0);await page.waitForTimeout(300);
      await page.evaluate(async()=>{await htmx.ajax('GET','/ui/',{target:'main',select:'main > *',swap:'innerHTML'});});await ready();assert.equal((await graph()).canvases,3);
    }
    await page.evaluate(()=>{const Layout=cytoscape('layout','elk');Layout.prototype.run=window.elkRun;});
    // Rejected asynchronous engine promise must restore readable layout and announce it.
    // The adapter captures its constructor; HTMX may reload the global ELK.
    // Reject through the actual captured engine with an unsupported algorithm.
    await page.evaluate(()=>{const Layout=cytoscape('layout','elk');Layout.prototype.run=function(){this.options.elk.algorithm='injected-invalid-algorithm';return window.elkRun.call(this);};});
    await page.selectOption('#topology-layout','elk');
    await page.waitForFunction(text=>document.querySelector('[data-topology-status]').textContent===text,layoutFailureText);
    assert.equal(await page.locator('#topology-layout').inputValue(),'readable');assert.equal((await graph()).canvases,3);
    await page.evaluate(()=>{cytoscape('layout','elk').prototype.run=window.elkRun;});await page.selectOption('#topology-layout','elk');await settled();assert.equal(await page.locator('#topology-layout').inputValue(),'elk');
    results.checks.push('rapid toggles, delayed cancellation, HTMX cleanup/remount, status isolation, asynchronous rejection fallback and retry');
    // Exercise the real ten-second watchdog without changing production timers.
    await page.selectOption('#topology-layout','readable');
    await page.evaluate(()=>{cytoscape('layout','elk').prototype.run=function(){return this;};});
    await page.selectOption('#topology-layout','elk');
    await page.waitForFunction(text=>document.querySelector('[data-topology-status]').textContent===text,layoutFailureText);
    assert.equal(await page.locator('#topology-layout').inputValue(),'readable');
    await page.evaluate(()=>{cytoscape('layout','elk').prototype.run=window.elkRun;});
    await page.selectOption('#topology-layout','elk');await settled();
    const beforePoll=await graph();
    await Promise.all([page.waitForResponse(r=>r.url()===base+'/ui/topology/snapshot'),page.waitForTimeout(15100)]);await settled();
    assert.deepEqual((await graph()).positions,beforePoll.positions);
    results.checks.push('ten-second layout watchdog fallback and retry; actual unchanged fifteen-second poll preserves positions');
    assert.deepEqual(errors,[]);
    if(results.translationGap) results.result='PASS_WITH_RUNTIME_TRANSLATION_GAP';
    fs.writeFileSync(evidence+'/results.json',JSON.stringify(results,null,2));
    console.log(JSON.stringify(results,null,2));
  } finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});

'use strict';
(() => {
  function mount(root) {
    if (root.topologyDispose) return;
    const strings = JSON.parse(root.dataset.strings), t = key => strings[key] || strings.unknown;
    const find = name => root.querySelector(`[data-topology-${name}]`);
    const canvas = find('canvas'), select = root.querySelector('#topology-instance');
    const layoutSelect = find('layout');
    let layoutMode = 'readable', activeLayout, layoutTimeout, layoutEpoch = 0, layoutFailed = false;
    let layoutSignature = '';
    const controls = root.querySelectorAll('[data-topology-action]');
    const pause = root.querySelector('[data-topology-action="pause"]');
    const mq = matchMedia('(prefers-reduced-motion: reduce)');
    let model, chosen, cy, timer, controller, frame = 0, last = 0, phase = 0;
    let paused = false, suspended = false, disposed = false, denied = false, failures = 0, moving;
    const status = (key, error = false) => {
      find('status').textContent = t(key);
      find('status').classList.toggle('text-danger', error);
    };
    const instanceFor = d => model.instances.find(i => String(i.id) === String(d.instance_id));
    function label(d) {
      const i = instanceFor(d);
      if (d.kind === 'clients') return i.label;
      if (d.kind === 'internet') return t('internet');
      if (d.kind !== 'physical') return t(d.kind);
      const addresses = new Set();
      for (const row of model.instances) {
        for (const route of row.ingress_routes) {
          if (route.hop_node_id === d.node_id && route.ingress_address) addresses.add(route.ingress_address);
          if (route.backend_node_id === d.node_id && route.backend_address) addresses.add(route.backend_address);
        }
        if (row.active_node_id === d.node_id && row.direct_ingress_address) addresses.add(row.direct_ingress_address);
      }
      return [d.label, t(d.node_kind), ...addresses].filter(Boolean).join('\n');
    }
    const wrapLabel = text => text;
    function validate(snapshot) {
      if (snapshot.schema_version !== 2 || !Array.isArray(snapshot.instances) || !Array.isArray(snapshot.elements)) throw Error();
      const ids = new Set(), nodes = new Set();
      for (const {data: d} of snapshot.elements) {
        if (typeof d.id !== 'string' || ids.has(d.id)) throw Error();
        ids.add(d.id);
        if (!d.source) nodes.add(d.id);
      }
      for (const {data: d} of snapshot.elements) if (d.source && (!nodes.has(d.source) || !nodes.has(d.target))) throw Error();
      return snapshot;
    }
    function styles() {
      // Tabler uses oklch/light-dark; resolve through the browser, then give
      // Cytoscape sRGB values its color parser supports.
      const color = key => {
        const probe = document.createElement('span');
        probe.hidden = true; probe.className = 'topology-color-' + key; root.append(probe);
        const value = getComputedStyle(probe).color; probe.remove();
        const ctx = document.createElement('canvas').getContext('2d');
        ctx.fillStyle = value; ctx.fillRect(0, 0, 1, 1);
        const [r, g, b] = ctx.getImageData(0, 0, 1, 1).data;
        return `rgb(${r},${g},${b})`;
      };
      const ink = color('ink'), surface = color('surface');
      const accent = color('accent'), border = color('border');
      const dark = document.documentElement.dataset.bsTheme === 'dark';
      // Approved assets include the complete circle; state rings sit outside it.
      const image = node => node.data('icon').replace('.svg', dark ? '-dark.svg' : '.svg');
      return [
        {selector:'node',style:{shape:'ellipse',width:68,height:68,label:'data(display_label)',color:ink,'background-opacity':0,'border-width':0,'border-color':accent,'font-family':'"Inter Variable", sans-serif','font-size':15,'text-valign':'bottom','text-margin-y':8,'text-wrap':'wrap','text-max-width':190,'background-image':image,'background-width':'100%','background-height':'100%','background-fit':'contain'}},
        {selector:'edge',style:{'curve-style':'bezier',width:1.6,'line-color':border,'target-arrow-color':border,'target-arrow-shape':'triangle',opacity:.72,label:'data(display_label)',color:ink,'font-size':13,'text-wrap':'wrap','text-max-width':280,'text-margin-y':-18,'text-background-color':surface,'text-background-opacity':1,'text-background-padding':4}},
        {selector:'edge[kind = "placement"]',style:{'line-style':'dashed','line-dash-pattern':[4,7],'target-arrow-shape':'none'}},
        {selector:'edge[kind = "conceptual"]',style:{'line-style':'dotted','target-arrow-shape':'none'}},
        {selector:'edge[kind = "endpoint_candidate"]',style:{'line-style':'dashed','target-arrow-shape':'none',color:ink,'font-size':10,'text-rotation':'autorotate','text-background-color':surface,'text-background-opacity':1,'text-background-padding':3}},
        {selector:'edge[kind = "endpoint_target"], edge[kind = "endpoint_candidate"]',style:{label:'','source-label':'data(display_label)','source-text-offset':100,'source-text-margin-y':-20}},
        {selector:'node.standby',style:{opacity:.4,'border-style':'dashed'}},
        {selector:'edge.focused',style:{opacity:1,'line-color':accent,'target-arrow-color':accent,width:3}},
        {selector:'edge.route',style:{width:4}},
        {selector:'edge.moving',style:{'line-style':'dashed','line-dash-pattern':[14,7]}},
        {selector:'node.member',style:{'outline-color':accent,'outline-width':3,'outline-offset':3,'outline-opacity':1}}
      ];
    }
    function stopMotion() {
      cancelAnimationFrame(frame); frame = 0; last = 0;
      moving?.removeClass('moving').removeStyle('line-dash-offset');
    }
    function motion() {
      stopMotion();
      pause.textContent = t(mq.matches ? 'reduced' : paused ? 'resume' : 'pause');
      pause.disabled = mq.matches || denied;
      pause.setAttribute('aria-pressed', String(paused || mq.matches));
      if (!cy || paused || mq.matches || document.hidden || suspended || disposed || denied) return;
      moving = cy.edges('.route');
      if (!moving.length) return;
      moving.addClass('moving');
      function tick(now) {
        if (!last) last = now;
        const elapsed = now - last;
        if (elapsed >= 1000 / 30) {
          phase = (phase + Math.min(elapsed, 100) * .018) % 21;
          moving.style('line-dash-offset', -phase); last = now;
        }
        frame = requestAnimationFrame(tick);
      }
      frame = requestAnimationFrame(tick);
    }
    function focus() {
      cy.batch(() => {
        cy.elements().removeClass('focused route member standby');
        cy.nodes().forEach(n => n.data('display_label', wrapLabel(label(n.data()))));
        const edges = cy.edges().filter(e => String(e.data('instance_id')) === String(chosen));
        edges.addClass('focused');
        // Membership and conceptual relationships never imply a forwarding path.
        edges.filter(e => e.data('kind') === 'endpoint_target' || e.data('forwarding') === true || e.data('kind') === 'internet').addClass('route');
        edges.connectedNodes().addClass('member');
        const selected = model.instances.find(i => String(i.id) === String(chosen));
        for (const p of selected?.placements || []) if (!p.selected_active) cy.$id('node:' + p.node_id).addClass('standby');
      });
      motion();
    }
    function fit() {
      cy.resize(); cy.fit(undefined, 28);
      // Do not sacrifice readable labels for large inventories: pan remains available.
      if (cy.zoom() < .85) cy.zoom(.85);
      const selected = cy.nodes().filter(n => n.data('kind') === 'clients' && String(n.data('instance_id')) === String(chosen));
      cy.center();
      if (canvas.clientWidth < 576 && selected.length) {
        cy.pan({x:canvas.clientWidth / 2 - selected.position('x') * cy.zoom(), y:cy.pan('y')});
      }
    }
    function cancelLayout() {
      layoutEpoch++; clearTimeout(layoutTimeout); activeLayout?.stop(); activeLayout = undefined;
      root.dataset.layoutBusy = 'false';
    }
    function readableLayout() {
        // Independent hops share a column; no serial chain is inferred.
        const rows = new Map(model.instances.map((i, index) => [i.id, index * 190]));
        const occupied = new Map();
        cy.nodes().forEach(n => {
          const d = n.data();
          let x = ({clients:0, internet:930})[d.kind];
          let y = rows.get(d.instance_id) || 0;
          if (d.kind === 'physical') {
            x = d.node_kind === 'hop' ? 310 : 620;
            const users = model.instances.filter(i => d.node_kind === 'hop'
              ? i.ingress_routes.some(r => r.hop_node_id === d.node_id)
              : i.active_node_id === d.node_id);
            y = users.length ? users.reduce((sum,i) => sum + rows.get(i.id),0) / users.length : model.instances.length * 190;
            while ((occupied.get(x) || []).some(used => Math.abs(used-y) < 160)) y = Math.max(...occupied.get(x)) + 160;
            occupied.set(x, [...(occupied.get(x) || []),y]);
          }
          n.position({x,y});
        });
    }
    function runLayout(refit = true) {
      cancelLayout();
      root.dataset.layout = layoutMode;
      if (layoutMode === 'readable' || !cy.nodes().length) {
        readableLayout(); if (refit) fit(); return;
      }
      const epoch = layoutEpoch;
      root.dataset.layoutBusy = 'true';
      const failed = () => {
        if (disposed || epoch !== layoutEpoch) return;
        cancelLayout(); layoutMode = layoutSelect.value = 'readable';
        root.dataset.layout = layoutMode; layoutFailed = true;
        readableLayout(); if (refit) fit(); status('layout_failed', true);
      };
      try {
        activeLayout = cy.layout({name:'elk', animate:false, fit:false, nodeDimensionsIncludeLabels:true,
          elk:{algorithm:'layered', 'elk.direction':'RIGHT', 'elk.spacing.nodeNode':70,
            'elk.layered.spacing.nodeNodeBetweenLayers':230, 'elk.spacing.componentComponent':90},
          onError:failed, stop:() => {
            if (disposed || epoch !== layoutEpoch) return;
            clearTimeout(layoutTimeout); activeLayout = undefined; root.dataset.layoutBusy = 'false';
            if (refit) fit();
          }});
        layoutTimeout = setTimeout(failed, 10000);
        activeLayout.run();
      } catch (error) { failed(); }
    }
    function apply(snapshot) {
      validate(snapshot); stopMotion(); model = snapshot;
      if (!model.instances.some(i => String(i.id) === String(chosen))) chosen = model.instances[0]?.id;
      select.replaceChildren(...model.instances.map(i => { const o = document.createElement('option'); o.value=i.id; o.textContent=i.label; return o; }));
      select.value = chosen ?? '';
      // Endpoint is entrance text, not an extra physical server. Membership
      // remains in the model, not as a possible forwarding route.
      const next = model.elements.filter(e => !['endpoint', 'conceptual', 'placement', 'snat'].includes(e.data.kind) && !(e.data.kind === 'internet' && e.data.source))
        .sort((a,b) => Number(Boolean(a.data.source)) - Number(Boolean(b.data.source)))
        .map(e => {
          const d = {...e.data};
          if (d.source?.startsWith('endpoint:')) {
            const row = instanceFor(d);
            d.source = row.clients_id;
            d.display_label = t('endpoint') + '\n' + (row.endpoint_address || t('unknown'));
          } else if (d.kind === 'egress') {
            // Presentation projection only: retain configured NAT data and stable ID.
            const row = instanceFor(d);
            const nat = model.elements.find(e => e.data.id === d.target)?.data || row.egress;
            d.target = row.internet_id;
            d.display_label = 'SNAT\n' + (nat.source_ip || (nat.method === 'masquerade' ? 'MASQUERADE' : t('ip_unknown')));
          } else if (d.source) d.display_label = '';

          if (!d.source) {
            d.display_label = wrapLabel(label(d));
            d.icon = '/static/topology-icon-' + (d.kind === 'physical' ? d.node_kind : d.kind) + '.svg';
          }
          return {data:d};
        });
      const ids = new Set(next.map(e => e.data.id));
      let changed = next.length !== cy.elements().length;
      cy.batch(() => {
        cy.elements().filter(e => !ids.has(e.id())).remove();
        for (const e of next) {
          const existing = cy.$id(e.data.id);
          if (existing.length) {
            // Endpoints are immutable data; move reconnects a stable edge ID.
            if (e.data.source && (existing.source().id() !== e.data.source || existing.target().id() !== e.data.target)) {
              existing.move({source:e.data.source,target:e.data.target}); changed=true;
            }
            existing.data(e.data);
          } else { cy.add(e); changed=true; }
        }
      });
      const signature = JSON.stringify(next.map(e => [e.data.id, e.data.source, e.data.target, e.data.display_label?.replaceAll(t('active'), '').replaceAll(t('standby'), '').trimEnd()]));
      const relayout = changed || signature !== layoutSignature;
      layoutSignature = signature;
      if (relayout) runLayout(!root.dataset.ready);
      focus();
      root.dataset.ready='true';
      controls.forEach(b => b.disabled=false); select.disabled=!model.instances.length; layoutSelect.disabled=false; motion();
      find('fallback').hidden = true;
    }
    function schedule() {
      clearTimeout(timer);
      if (!disposed && !suspended && !denied && !document.hidden) timer=setTimeout(refresh,Math.min(120000,15000 * 2 ** Math.min(failures,3)));
    }
    async function refresh() {
      if (disposed || suspended || denied || document.hidden || controller) return;
      clearTimeout(timer); controller = new AbortController();
      const timeout = setTimeout(() => controller?.abort(),10000); status('loading');
      try {
        const response = await fetch('/ui/topology/snapshot',{credentials:'same-origin',cache:'no-store',signal:controller.signal,headers:{Accept:'application/json'}});
        if (response.status === 401 || response.status === 403) { denied=true; cancelLayout(); layoutSelect.disabled=true; stopMotion(); status('auth',true); controls.forEach(b => b.disabled=true); return; }
        if (!response.ok) throw Error();
        const snapshot=await response.json();
        if (disposed || suspended) return;
        apply(snapshot); failures=0; status(layoutFailed ? 'layout_failed' : model.instances.length ? 'current' : 'empty', layoutFailed);
      } catch (error) {
        if (!disposed && !suspended) { failures++; status('stale',true); }
      } finally { clearTimeout(timeout); controller=null; schedule(); }
    }
    const visibility = () => {
      clearTimeout(timer); motion();
      if (document.hidden) controller?.abort(); else refresh();
    };
    const theme = new MutationObserver(() => cy.style().fromJson(styles()).update());
    const resize = new ResizeObserver(() => { cy.resize(); });
    function dispose() {
      if (disposed) return; disposed=true; clearTimeout(timer); controller?.abort(); stopMotion(); cancelLayout();
      resize.disconnect(); theme.disconnect(); cy?.destroy();
      document.removeEventListener('visibilitychange',visibility); mq.removeEventListener('change',motion);
      window.removeEventListener('pagehide',hide); window.removeEventListener('pageshow',show); document.removeEventListener('htmx:beforeCleanupElement',cleanup);
      delete root.topologyDispose;
    }
    const hide = e => {
      if (!e.persisted) { dispose(); return; }
      suspended=true; clearTimeout(timer); controller?.abort(); stopMotion();
    };
    const show = e => {
      if (!e.persisted || disposed || !suspended) return;
      suspended=false; cy.resize(); motion();
      if (!controller) refresh();
    };
    const cleanup = e => { if (e.detail.elt === root || e.detail.elt.contains(root)) dispose(); };
    root.topologyDispose=dispose;
    try {
      cy=cytoscape({container:canvas,elements:[],style:styles(),layout:{name:'preset'},minZoom:.25,maxZoom:2.5,wheelSensitivity:.2,boxSelectionEnabled:false,autounselectify:true});
      apply(JSON.parse(root.dataset.snapshot));
      select.addEventListener('change',() => {chosen=select.value;focus();});
      layoutSelect.addEventListener('change',() => {
        layoutMode = layoutSelect.value; layoutFailed = false; runLayout();
        status(layoutFailed ? 'layout_failed' : model.instances.length ? 'current' : 'empty', layoutFailed);
      });
      controls.forEach(b => b.addEventListener('click',() => {
        switch (b.dataset.topologyAction) {
          case 'pause': paused=!paused;motion();break;
          case 'fit':fit();break;
          case 'zoom_in':cy.zoom(Math.min(2.5,cy.zoom()*1.25));break;
          case 'zoom_out':cy.zoom(Math.max(.25,cy.zoom()/1.25));break;
          case 'refresh':refresh();break;
        }
      }));
      resize.observe(canvas); theme.observe(document.documentElement,{attributes:true,attributeFilter:['data-bs-theme']});
      document.addEventListener('visibilitychange',visibility); mq.addEventListener('change',motion);
      window.addEventListener('pagehide',hide); window.addEventListener('pageshow',show); document.addEventListener('htmx:beforeCleanupElement',cleanup);
      schedule();
    } catch (error) { status('stale',true); dispose(); }
  }
  // Wait for the self-hosted font before Cytoscape caches label metrics.
  const boot = () => document.fonts.ready.then(() => document.querySelectorAll('[data-topology]').forEach(mount));
  boot(); document.addEventListener('htmx:load',boot);
})();

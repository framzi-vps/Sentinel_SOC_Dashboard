/* SOC core: view registry, router, API, helpers. Views live in their own files and call SOC.registerView. */
const SOC = {
  views: {}, order: [], current: null, timers: [],
  /* registerView(id, {label, icon, order, render(el, params), refreshMs})
     render may return a cleanup fn. refreshMs: if set, render is re-called on that interval (keep state in el). */
  registerView(id, def) { this.views[id] = def; },
  async api(path, opts = {}) {
    const tok = (document.cookie.match(/(?:^|; )soc_token=([^;]+)/) || [])[1] || '';
    const o = { credentials: 'same-origin', ...opts, headers: { 'Content-Type': 'application/json', 'X-SOC-Token': decodeURIComponent(tok), ...(opts.headers || {}) } };
    if (o.body && typeof o.body !== 'string' && !(o.body instanceof FormData)) o.body = JSON.stringify(o.body);
    if (o.body instanceof FormData) delete o.headers['Content-Type'];
    const r = await fetch(path, o);
    if (r.status === 401) { document.getElementById('topstatus').innerHTML = '<span class="pill sev4">session ended — run <code>soc open</code></span>'; throw new Error('401 not logged in'); }
    if (!r.ok) throw new Error(`${r.status} ${path}`);
    return r.json();
  },
  go(id, params = {}) { location.hash = '#' + id + (Object.keys(params).length ? '?' + new URLSearchParams(params) : ''); },
  /* Open the investigation view for an entity: SOC.investigate('ip'|'domain'|'url'|'user', value) */
  investigate(type, value) { this.go('investigate', { type, value }); },
  route() {
    const [id, qs] = (location.hash.slice(1) || 'overview').split('?');
    const v = this.views[id] || this.views.overview; if (!v) return;
    this.timers.forEach(clearInterval); this.timers = [];
    if (this._cleanup) { try { this._cleanup(); } catch (e) {} this._cleanup = null; }
    this.current = id;
    document.querySelectorAll('#navlinks a').forEach(a => a.classList.toggle('active', a.dataset.id === id));
    document.getElementById('viewtitle').textContent = v.label;
    const old = document.getElementById('view');
    old.querySelectorAll('[_echarts_instance_]').forEach(n => { const c = echarts.getInstanceByDom(n); if (c) { c.__ro && c.__ro.disconnect(); c.dispose(); } });
    const el = old.cloneNode(false); old.replaceWith(el); el.className = 'view-' + id;  /* fresh node: stale async renders write to a detached element */
    const params = Object.fromEntries(new URLSearchParams(qs || ''));
    const run = async () => { try { const c = await v.render(el, params); if (typeof c === 'function') this._cleanup = c; }
                              catch (e) { console.error(e); } };
    run(); if (v.refreshMs) this.timers.push(setInterval(() => document.hidden || v.render(el, params, true), v.refreshMs));
  },
  boot() {
    this.order = Object.entries(this.views).sort((a, b) => (a[1].order || 99) - (b[1].order || 99));
    document.getElementById('navlinks').innerHTML = this.order.filter(([, v]) => !v.hidden)
      .map(([id, v]) => `<a href="#${id}" data-id="${id}"><span class="ico">${v.icon || '•'}</span>${v.label}</a>`).join('');
    addEventListener('hashchange', () => this.route()); this.route();
    this.pollStatus(); setInterval(() => this.pollStatus(), 10000);
  },
  async pollStatus() {
    try { const s = await this.api('/api/summary');
      document.getElementById('topstatus').innerHTML =
        `<span class="pill ${s.open_alerts ? 'sev3' : 'ok'}">${s.open_alerts} open alerts</span>
         <span class="pill">${this.fmt.num(s.events_24h)} events/24h</span><span class="pill mute">${this.fmt.num(s.noise_24h)} noise filtered</span>`;
    } catch (e) { document.getElementById('topstatus').innerHTML = '<span class="pill sev4">backend offline</span>'; }
  },
  openDrawer(html) { document.getElementById('drawerbody').innerHTML = html; document.getElementById('drawer').classList.remove('hidden'); },
  closeDrawer() { document.getElementById('drawer').classList.add('hidden'); },
  /* chart(el, option): creates/updates an ECharts instance bound to el, dark theme, auto-resize */
  chart(el, option) {
    let c = echarts.getInstanceByDom(el);
    if (!c) { c = echarts.init(el, null, { renderer: 'canvas' }); const ro = new ResizeObserver(() => c.isDisposed() || c.resize()); ro.observe(el); c.__ro = ro; const d = c.dispose.bind(c); c.dispose = () => { ro.disconnect(); d(); }; }
    c.setOption({ backgroundColor: 'transparent', textStyle: { color: '#9aa7b8' }, ...option }, true); return c;
  },
  esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); },
  SEV: ['info', 'low', 'medium', 'high', 'critical'],
  sevBadge(n) { return `<span class="sev sev${n || 0}">${SOC.SEV[n || 0]}</span>`; },
  /* entity link -> click to investigate */
  ent(type, v) { return v ? `<a class="ent ent-${type}" href="#investigate?type=${type}&value=${encodeURIComponent(v)}">${SOC.esc(v)}</a>` : ''; },
  fmt: {
    num: n => (n ?? 0).toLocaleString(),
    bytes: b => { b = b || 0; const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (b >= 1024 && i < 4) { b /= 1024; i++; } return b.toFixed(i ? 1 : 0) + ' ' + u[i]; },
    time: t => new Date(t * 1000).toLocaleTimeString(),
    dt: t => new Date(t * 1000).toLocaleString(),
    ago: t => { const s = Math.round(Date.now() / 1000 - t); if (s < 0) { const f = -s; return 'in ' + (f < 60 ? f + 's' : f < 3600 ? Math.round(f / 60) + 'm' : Math.round(f / 3600) + 'h'); } return s < 60 ? s + 's ago' : s < 3600 ? Math.round(s / 60) + 'm ago' : s < 86400 ? Math.round(s / 3600) + 'h ago' : Math.round(s / 86400) + 'd ago'; },
  },
};

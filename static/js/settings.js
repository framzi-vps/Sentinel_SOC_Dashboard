/* SENTINEL · Settings & Health (W8). View id 'settings'. */
(() => {
  const E = s => SOC.esc(s);
  const safe = async (p, opts, d = null) => { try { return await SOC.api(p, opts); } catch (e) { return d; } };
  const toast = (m, bad) => (window.W8 && W8.toast) ? W8.toast(m, bad) : console.log(m);
  const KEYS = [
    ['abuseipdb', 'AbuseIPDB', 'IP abuse confidence score', 'https://www.abuseipdb.com/account/api'],
    ['virustotal', 'VirusTotal', 'IP / domain / URL reputation', 'https://www.virustotal.com/gui/my-apikey'],
    ['urlscan', 'urlscan.io', 'URL scanning', 'https://urlscan.io/user/profile/'],
    ['abusech', 'abuse.ch Auth-Key', 'URLhaus primary feed export (otherwise a public mirror is used); used only when feed downloads are on', 'https://auth.abuse.ch/'],
  ];
  const NICE = {
    'intel.reputation': 'Threat intel & blocklists', 'detectors.botfilter': 'Bot / noise filter', 'detectors.rules': 'Detection engine',
    'collectors.connections': 'Connection monitor', 'collectors.sniffer': 'Packet sniffer (DNS / SYN)', 'collectors.logins': 'Login / auth log collector',
    'phishing.analyzer': 'Phishing analyzer', 'phishing.mailbox': 'Mailbox scanner (Thunderbird)',
  };

  function layout(el) {
    el.innerHTML = `
      <div class="grid">
        <div class="panel c12"><div class="panel-h">Module health <span class="sub st-hsum"></span></div><div class="panel-b"><div class="w8-hgrid st-health"></div></div></div>
        <div class="panel c7"><div class="panel-h">Detection rules <span class="sub">toggle to enable / disable</span></div><div class="panel-b flush st-rules"></div></div>
        <div class="panel c5"><div class="panel-h">Allowlist <span class="sub">treated as benign noise</span></div><div class="panel-b">
          <form class="st-alform" style="display:flex;gap:6px;margin-bottom:6px">
            <input class="st-alin mono" type="text" style="flex:1" placeholder="IP, CIDR, *.domain.com, proc:firefox, port:5353">
            <button class="btn primary" type="submit">Add</button></form>
          <div class="small st-alprev" style="margin-bottom:4px"></div>
          <div class="small muted" style="margin-bottom:8px">Forms: IP · CIDR (10.0.0.0/8) · glob on domain/IP (*.example.com) · <code>proc:&lt;glob&gt;</code> · <code>port:&lt;n&gt;</code></div>
          <div class="st-allow"></div>
          <div class="small muted" style="margin:12px 0 4px;text-transform:uppercase;letter-spacing:.06em">Listener baseline <span style="text-transform:none">· accepted listening ports (no new_listener alerts)</span></div>
          <div class="st-lbase"></div></div></div>
        <div class="panel c7"><div class="panel-h">Threat-intel feeds <span class="sub st-fsum"></span>
          <span class="tools"><button class="btn btn-sm st-frefresh">⟳ Refresh feeds</button></span></div><div class="panel-b flush st-feeds"></div></div>
        <div class="panel c5"><div class="panel-h">Online lookups &amp; API keys</div><div class="panel-b">
          <div class="banner warn small st-privacy" style="margin-bottom:10px"></div>
          <div class="small muted" style="margin:0 0 4px;text-transform:uppercase;letter-spacing:.06em">Effective settings <span style="text-transform:none">· what the running app uses (config.json + defaults, after migration)</span></div>
          <div class="st-eff" style="margin-bottom:10px"></div>
          <label class="chk w8-switch" style="margin-bottom:10px"><input type="checkbox" class="st-online"> <b>Enable online lookups</b>
            <span class="small muted st-online-st"></span></label>
          <form class="st-keys">${KEYS.map(([k, n, d, url]) => `
            <div style="margin-bottom:8px"><div class="small" style="display:flex;justify-content:space-between">
              <span><b>${n}</b> <span class="muted">· ${d}</span></span><span class="st-kst" data-k="${k}"></span></div>
              <div style="display:flex;gap:6px;margin-top:3px"><input type="password" class="mono" name="${k}" autocomplete="new-password"
                placeholder="paste new key to set / replace" style="flex:1"><button type="button" class="btn btn-sm st-kclear" data-k="${k}" title="Remove stored key">clear</button></div>
              <div class="small muted">Get a key: <span class="mono">${url}</span></div></div>`).join('')}
            <button class="btn primary" type="submit">Save keys</button> <span class="small muted">Keys are stored locally in data/config.json and never shown again.</span>
          </form></div></div>
      </div>`;

    el.querySelector('.st-online').addEventListener('change', async e => {
      const on = e.target.checked;
      if (on && !confirm('Enable online lookups?\n\nIPs/domains/URLs you investigate will be sent to third-party reputation services.')) { e.target.checked = false; return; }
      const r = await safe('/api/settings', { method: 'POST', body: { online_lookups: on } });
      if (!r) { toast('Saving failed', true); e.target.checked = !on; return; }
      toast('Online lookups ' + (on ? 'enabled' : 'disabled')); loadSettings(el);
    });
    el.querySelector('.st-keys').addEventListener('submit', async e => {
      e.preventDefault();
      const keys = {}; e.target.querySelectorAll('input[type=password]').forEach(i => { if (i.value.trim()) keys[i.name] = i.value.trim(); });
      if (!Object.keys(keys).length) return toast('Enter at least one key', true);
      const r = await safe('/api/settings', { method: 'POST', body: { api_keys: keys } });
      e.target.querySelectorAll('input[type=password]').forEach(i => i.value = '');
      if (!r) return toast('Saving failed', true);
      toast('API keys saved'); loadSettings(el);
    });
    el.querySelector('.st-keys').addEventListener('click', async e => {
      const b = e.target.closest('.st-kclear'); if (!b) return;
      if (!confirm('Remove the stored ' + b.dataset.k + ' key?')) return;
      const r = await safe('/api/settings', { method: 'POST', body: { api_keys: { [b.dataset.k]: '' } } });
      toast(r ? 'Key removed' : 'Failed', !r); loadSettings(el);
    });
    el.querySelector('.st-alform').addEventListener('submit', async e => {
      e.preventDefault(); const inp = el.querySelector('.st-alin'); const p = inp.value.trim(); if (!p) return;
      const msg = el.querySelector('.st-alprev'); msg.textContent = '';
      /* A1-12: preview the blast radius (dry_run) and show the server's reason when a pattern is refused (400). */
      const pv = window.W8 && W8.allowPreview ? await W8.allowPreview(p) : { ok: true, matched: null };
      if (!pv.ok) { msg.innerHTML = `<span class="bad-t">Refused: ${E(pv.error)}</span>`; return toast('Pattern refused: ' + pv.error, true); }
      const legit = window.W8 && W8.isLegit && W8.isLegit(p);
      if ((legit || pv.matched > 0) && !confirm(`Add ${p} to the allowlist?\n\n` + (pv.matched != null ? `It would have matched ${pv.matched} event(s) in the last 24 h; ` : '') +
          'matching events become background noise and most rules stop alerting on them.' + (legit ? `\n\n${p} is a well-known legitimate domain.` : ''))) return;
      let r = null;
      try { r = await (W8.apiErr || SOC.api)('/api/detect/allowlist', { method: 'POST', body: { pattern: p } }); }
      catch (x) { msg.innerHTML = `<span class="bad-t">Refused: ${E(x.message)}</span>`; return toast('Could not add pattern: ' + x.message, true); }
      inp.value = ''; msg.textContent = pv.matched != null ? `Added ${p} — matched ${pv.matched} event(s) in the last 24 h.` : '';
      toast('Added ' + p); renderAllow(el, r);
    });
    el.querySelector('.st-allow').addEventListener('click', async e => {
      const b = e.target.closest('[data-del]'); if (!b) return;
      const p = b.dataset.del;
      const r = await safe('/api/detect/allowlist?pattern=' + encodeURIComponent(p), { method: 'DELETE', body: { pattern: p } });
      if (!r) return toast('Could not remove pattern', true);
      toast('Removed ' + p); renderAllow(el, r);
    });
    el.querySelector('.st-rules').addEventListener('change', async e => {
      const c = e.target.closest('input[data-rule]'); if (!c) return;
      const r = await safe('/api/detect/rules/' + encodeURIComponent(c.dataset.rule), { method: 'POST', body: { enabled: c.checked } });
      if (!r) { toast('Could not update rule', true); c.checked = !c.checked; return; }
      toast(`Rule ${c.dataset.rule} ${c.checked ? 'enabled' : 'disabled'}`);
    });
    el.querySelector('.st-lbase').addEventListener('click', async e => {
      const b = e.target.closest('[data-lb]'); if (!b) return;
      const [proto, port] = b.dataset.lb.split('/');
      if (!confirm(`Remove ${b.dataset.lb} from the listener baseline? A new listener on it will alert again.`)) return;
      const r = await safe('/api/detect/baseline/listeners', { method: 'DELETE', body: { port: +port, proto } });
      if (!r) return toast('Could not remove', true);
      toast('Removed ' + b.dataset.lb); renderBase(el, r);
    });
    el.querySelector('.st-frefresh').addEventListener('click', async e => {
      const b = e.currentTarget; b.disabled = true;
      let r = null, err = '';
      try { r = await SOC.api('/api/intel/feeds/refresh', { method: 'POST', body: {} }); }
      catch (x) { err = /^403\b/.test(x.message) ? 'feed downloads are disabled (offline mode). Set "feed_updates": true in data/config.json and restart to allow them.' : x.message; }
      toast(r ? 'Feed refresh started in background' : 'Refresh failed: ' + err, !r);
      setTimeout(() => { b.disabled = false; el.querySelector('.st-feeds') && loadFeeds(el); }, 3000);
    });
  }

  async function loadHealth(el) {
    const h = await safe('/api/health');
    if (!el.querySelector('.st-health')) return;
    const box = el.querySelector('.st-health');
    if (!h) { box.innerHTML = '<div class="banner bad">Backend unreachable</div>'; el.querySelector('.st-hsum').textContent = ''; return; }
    const ent = Object.entries(h).sort((a, b) => (a[1] && a[1].ok ? 1 : 0) - (b[1] && b[1].ok ? 1 : 0) || a[0].localeCompare(b[0]));
    const bad = ent.filter(([, v]) => !(v && v.ok)).length;
    el.querySelector('.st-hsum').innerHTML = bad ? `<span class="pill sev3">${bad} degraded</span>` : `<span class="pill ok">all ${ent.length} modules OK</span>`;
    box.innerHTML = ent.map(([k, v]) => {
      v = v || {}; const ok = !!v.ok;
      const hint = k === 'collectors.sniffer' && (!ok || /permission|privilege|cap_net|root|operation not permitted/i.test(v.detail || '')) ?
        `<div class="small" style="margin-top:6px;color:#fde68a">Raw packet capture needs extra privileges (DNS/SYN sniffing). Run once:<br>
          <code class="mono" style="user-select:all">sudo ./setup_capture.sh</code><br>
          then restart SENTINEL. Connection monitoring works without it.</div>` : '';
      const dur = x => x < 3600 ? Math.round(x / 60) + 'm' : x < 2 * 86400 ? Math.round(x / 3600) + 'h' : Math.round(x / 86400) + 'd';
      const fv = (kk, vv) => typeof vv === 'number' && /(_ts|_time)$/.test(kk) && vv > 1e9 ? SOC.fmt.ago(vv)
        : typeof vv === 'number' && /^feed_age_/.test(kk) ? dur(vv)
        : typeof vv === 'number' && /_age$/.test(kk) ? vv.toFixed(1) + 's'
        : typeof vv === 'number' && !Number.isInteger(vv) ? vv.toFixed(2)
        : vv == null ? '—' : Array.isArray(vv) ? (vv.join(', ') || '—') : typeof vv === 'object' && vv ? JSON.stringify(vv) : vv;
      const extra = Object.entries(v).filter(([kk]) => !['ok', 'detail', 'ts'].includes(kk))
        .map(([kk, vv]) => `<span class="tag">${E(kk.replace(/_/g, ' '))}: ${E(fv(kk, vv))}</span>`).join(' ');
      return `<div class="w8-hcard ${ok ? '' : 'bad'}"><div style="display:flex;justify-content:space-between;gap:8px">
        <span><span class="pill ${ok ? 'ok' : 'sev4'}">${ok ? 'OK' : 'ERR'}</span> ${E(NICE[k] || k)}<span class="hc-id">${E(k)}</span></span></div>
        <div class="small" style="margin-top:5px;word-break:break-word">${E(v.detail || '')}</div>
        ${extra ? `<div style="margin-top:4px">${extra}</div>` : ''}
        ${v.ts ? `<div class="small muted" style="margin-top:3px">updated ${E(SOC.fmt.ago(v.ts))}</div>` : ''}${hint}</div>`;
    }).join('') || '<div class="empty">No modules loaded</div>';
  }

  async function loadRules(el) {
    const r = await safe('/api/detect/rules');
    if (!el.querySelector('.st-rules')) return;
    const box = el.querySelector('.st-rules');
    if (document.activeElement && box.contains(document.activeElement) && box.dataset.loaded) return; // don't clobber mid-click
    const list = Array.isArray(r) ? r : (r && r.rules) || [];
    if (!r) { box.innerHTML = '<div class="empty">Detection engine API unavailable</div>'; return; }
    box.dataset.loaded = 1;
    box.innerHTML = `<div class="w8-tblwrap" style="max-height:520px"><table class="tbl"><thead><tr><th>On</th><th>Rule</th><th>Sev</th><th>MITRE</th>
      <th class="num">Hits</th><th class="num">Open</th><th class="num">Alerts</th><th>Last</th></tr></thead><tbody>
      ${list.map(x => `<tr class="${x.enabled ? '' : 'dim'}"><td><input type="checkbox" data-rule="${E(x.id)}" ${x.enabled ? 'checked' : ''}></td>
        <td class="wrap"><b>${E(x.name || x.id)}</b> <span class="mono small muted">${E(x.id)}</span>
          ${x.description ? `<div class="small muted">${E(x.description)}</div>` : ''}</td>
        <td>${SOC.sevBadge(x.severity)}</td>
        <td class="mono small" title="${E(x.mitre_name || '')}">${E(Array.isArray(x.mitre) ? x.mitre.join(', ') : x.mitre || '')}</td>
        <td class="num">${SOC.fmt.num(x.hits)}</td>
        <td class="num">${x.open ? `<a href="#alerts">${SOC.fmt.num(x.open)}</a>` : 0}</td><td class="num">${SOC.fmt.num(x.alerts)}</td>
        <td class="small">${x.last ? E(SOC.fmt.ago(x.last)) : '<span class="muted">never</span>'}</td></tr>`).join('')}
      </tbody></table></div>`;
  }

  function renderAllow(el, r) {
    const box = el.querySelector('.st-allow');
    const list = Array.isArray(r) ? r : (r && (r.patterns || r.items)) || [];
    if (!r) { box.innerHTML = '<div class="empty">Allowlist API unavailable</div>'; return; }
    box.innerHTML = !list.length ? '<div class="empty">Allowlist is empty</div>' :
      `<div class="w8-tblwrap" style="max-height:300px"><table class="tbl"><tbody>${list.map(p => {
        const v = typeof p === 'string' ? p : p.pattern || p.value || '';
        return `<tr><td class="mono">${E(v)}</td><td style="text-align:right"><button class="btn btn-sm danger" data-del="${E(v)}">remove</button></td></tr>`; }).join('')}</tbody></table></div>`;
  }
  async function loadAllow(el) {
    const r = await safe('/api/detect/allowlist');
    if (el.querySelector('.st-allow')) renderAllow(el, r);
  }

  function renderBase(el, r) {
    const box = el.querySelector('.st-lbase'); if (!box) return;
    if (!r) { box.innerHTML = '<div class="empty">Baseline API unavailable</div>'; return; }
    const ports = r.ports || [];
    box.innerHTML = !ports.length ? '<div class="small muted">No accepted listeners yet — use “Accept listener” on a new_listener alert.</div>' :
      `<div class="w8-tblwrap" style="max-height:200px"><table class="tbl"><tbody>${ports.map(p =>
        `<tr><td class="mono">${E(p)}</td><td style="text-align:right"><button class="btn btn-sm danger" data-lb="${E(p)}">remove</button></td></tr>`).join('')}</tbody></table></div>`;
  }
  const AGE_WARN = 2 * 86400, AGE_BAD = 7 * 86400;
  const ageCls = t => { if (!t) return 'bad'; const a = Date.now() / 1000 - t; return a > AGE_BAD ? 'bad' : a > AGE_WARN ? 'warn' : ''; };
  async function loadFeeds(el) {
    const [r, cfg, hl] = await Promise.all([safe('/api/intel/feeds'), safe('/api/settings'), safe('/api/health')]);
    /* W5: intel status() carries feed_updates / feed_age_newest / feed_age_oldest / stale — prefer those structured
       fields; fall back to the feeds response / settings. */
    const ih = (hl && hl['intel.reputation']) || {};
    const updates = typeof ih.feed_updates === 'boolean' ? ih.feed_updates : r && typeof r.feed_updates === 'boolean' ? r.feed_updates : !!(cfg && cfg.feed_updates);
    if (!el.querySelector('.st-feeds')) return;
    const box = el.querySelector('.st-feeds');
    if (!r) { box.innerHTML = '<div class="empty">Intel API unavailable</div>'; return; }
    const feeds = r.feeds || (Array.isArray(r) ? r : []);
    const total = feeds.reduce((s, f) => s + (f.entries || 0), 0);
    const cdb = r.country_db || {};
    el.querySelector('.st-fsum').innerHTML = `${feeds.length} feeds · ${SOC.fmt.num(total)} indicators${r.refreshing ? ' · <span class="w8-spin"></span>refreshing' : ''}`;
    const ts = feeds.map(f => f.last_updated).filter(Boolean);
    const nowS = Date.now() / 1000;
    const oldest = typeof ih.feed_age_oldest === 'number' ? nowS - ih.feed_age_oldest : ts.length ? Math.min(...ts) : null;
    const oc = ih.stale === true ? 'bad' : ageCls(oldest);
    const fb = el.querySelector('.st-frefresh');
    if (fb) { fb.disabled = !updates; fb.title = updates ? 'Re-download all feeds now' : 'Feed downloads are disabled (offline mode)'; }
    const banner = !updates
      ? `<div class="banner ${oc === 'bad' ? 'bad' : 'warn'} small" style="margin:8px">
          <b>Offline mode — feed updates are disabled.</b> Indicators are frozen${oldest ? ` since ${E(SOC.fmt.dt(oldest))} (${E(SOC.fmt.ago(oldest))})` : ' (feeds were never downloaded)'}.
          New C2 servers and phishing sites published after that date will <b>not</b> be recognised, so “not on any blocklist” becomes less meaningful as feeds age.
          To allow downloads (they reveal nothing about your traffic), set <code>"feed_updates": true</code> in data/config.json and restart.</div>`
      : oc ? `<div class="banner ${oc} small" style="margin:8px">${ih.stale ? '<b>All feeds are stale.</b> ' : ''}Some feeds are stale (oldest updated ${oldest ? E(SOC.fmt.ago(oldest)) : 'never'}). Check the error column or refresh.</div>` : '';
    box.innerHTML = banner + `<div class="w8-tblwrap" style="max-height:420px"><table class="tbl"><thead><tr><th></th><th>Feed</th><th>Kind</th><th class="num">Entries</th><th>Updated</th><th>Description</th></tr></thead><tbody>
      ${feeds.map(f => `<tr class="${f.ok === false ? 'bad' : ''}"><td>${f.ok === false ? '<span class="pill sev4">err</span>' : f.entries ? '<span class="pill ok">ok</span>' : '<span class="pill mute">—</span>'}</td>
        <td class="mono">${E(f.name)}${f.provenance ? ` <span class="pill ${f.provenance === 'mirror' ? 'sev2' : 'mute'} st-prov" title="${E(f.url ? 'cached data came from ' + f.url : '')}${f.next_source && f.next_source.provenance ? E(' · next refresh: ' + f.next_source.provenance + (f.next_source.url ? ' ' + f.next_source.url : '')) : ''}">${E(f.provenance)}</span>` : ''}</td><td><span class="tag">${E(f.kind)}</span></td><td class="num">${SOC.fmt.num(f.entries)}</td>
        <td class="small ${ageCls(f.last_updated) === 'bad' ? 'bad-t' : ageCls(f.last_updated) === 'warn' ? 'warn-t' : ''}" title="${f.last_updated ? E(SOC.fmt.dt(f.last_updated)) : ''}">${f.last_updated ? E(SOC.fmt.ago(f.last_updated)) : 'never'}${ageCls(f.last_updated) ? ' ⚠' : ''}</td>
        <td class="small trunc" style="max-width:300px" title="${E(f.error || f.description || '')}">${E(f.error ? 'Error: ' + f.error : f.description || '')}</td></tr>`).join('')}
      <tr><td>${cdb.loaded ? '<span class="pill ok">ok</span>' : '<span class="pill mute">—</span>'}</td><td class="mono">country_db</td><td><span class="tag">geo</span></td>
        <td class="num">${SOC.fmt.num(cdb.ranges)}</td><td class="small">${cdb.last_updated ? E(SOC.fmt.ago(cdb.last_updated)) : '<span class="muted">never</span>'}</td>
        <td class="small">Offline IP → country database</td></tr>
      </tbody></table></div>`;
  }

  async function loadSettings(el) {
    const s = await safe('/api/settings');
    if (!el.querySelector('.st-online') || !s) return;
    const on = !!s.online_lookups;
    el.querySelector('.st-online').checked = on;
    el.querySelector('.st-online-st').innerHTML = on ? '<span class="pill sev2">ON — investigated IPs/domains go to third-party APIs</span>' : '<span class="pill ok">OFF — no third-party reputation APIs</span>';
    const yn = v => v ? '<b>on</b>' : 'off';
    el.querySelector('.st-privacy').innerHTML = `<b>What leaves this host:</b><ul style="margin:4px 0 0;padding-left:18px">
      <li><b>Online lookups</b> (${yn(on)}): IPs/domains/URLs you investigate are sent to AbuseIPDB, VirusTotal, urlscan.io (if keys are set) and Team Cymru (ASN).</li>
      <li><b>Deep checks</b> in Investigate (only when you click “Run deep checks”): WHOIS, DNS queries, a TLS connection and HTTP HEAD requests go <b>directly to the suspect's infrastructure</b>. Offline analysis is the default.</li>
      <li><b>Reverse DNS (PTR)</b> in Investigate: only when you click “Reverse DNS lookup” on an IP — the query reaches the IP owner's (possibly attacker-run) DNS server. Off by default.</li>
      <li><b>Automatic PTR of inbound scanners</b> (syn_rdns: ${s.syn_rdns === undefined ? 'unknown' : yn(s.syn_rdns)})${s.syn_rdns ? ': every inbound SYN source is reverse-resolved, which tells scanners you are watching' : ''}.</li>
      <li><b>Feed downloads</b> (${yn(s.feed_updates)}): ${s.feed_updates ? 'public blocklists are re-downloaded periodically' : 'no feeds are downloaded; blocklists stay frozen at their last update'} — this reveals nothing about your traffic.</li></ul>`;
    /* A3-09: show the effective values exactly as /api/settings returns them (config.all() = defaults + config.json,
       after config.migrate()); a key missing from the response is shown as unknown, never guessed as off. */
    const eff = (k, label, how, fmtv) => {
      const has = Object.prototype.hasOwnProperty.call(s, k), v = s[k];
      const val = !has ? '<span class="pill mute">unknown</span>' : fmtv ? fmtv(v)
        : typeof v === 'boolean' ? `<span class="pill ${v ? 'sev2' : 'ok'}">${v ? 'ON' : 'OFF'}</span>` : `<span class="mono">${E(v)}</span>`;
      return `<tr data-k="${E(k)}"><td class="mono small">${E(k)}</td><td class="st-eff-v">${val}</td><td class="small">${E(label)}</td><td class="small muted">${E(how)}</td></tr>`;
    };
    const ks = s.key_store;
    el.querySelector('.st-eff').innerHTML = `<table class="tbl"><tbody>
      ${eff('online_lookups', 'Send investigated IPs/domains to reputation APIs', 'toggle above')}
      ${eff('syn_rdns', 'Reverse-resolve every inbound SYN source automatically', 'edit data/config.json + restart')}
      ${eff('feed_updates', 'Download public blocklists (every 12 h + manual refresh)', 'edit data/config.json + restart')}
      ${eff('retention_days', 'Days of events/alerts kept', 'edit data/config.json')}
      ${eff('key_store', 'Where the API-key master key lives', '', v => `<span class="mono">${E(typeof v === 'object' && v ? JSON.stringify(v) : v)}</span>`)}
      </tbody></table>`;
    const keys = s.api_keys || {};
    el.querySelectorAll('.st-kst').forEach(x => {
      x.innerHTML = keys[x.dataset.k] ? '<span class="pill ok">set</span>' : '<span class="pill mute">not set</span>';
      const c = el.querySelector(`.st-kclear[data-k="${x.dataset.k}"]`); if (c) c.style.visibility = keys[x.dataset.k] ? '' : 'hidden';
    });
  }

  SOC.registerView('settings', {
    label: 'Settings & Health', icon: '⚙', order: 9, refreshMs: 10000,
    async render(el, params, isRefresh) {
      if (window.W8 && W8.injectStyle) W8.injectStyle();
      const first = !isRefresh || !el.querySelector('.st-health');
      if (first) layout(el);
      const jobs = [loadHealth(el), loadRules(el), loadFeeds(el)];
      if (first) jobs.push(loadSettings(el), loadAllow(el), safe('/api/detect/baseline/listeners').then(r => renderBase(el, r)));
      await Promise.all(jobs.map(p => p.catch(e => console.error(e))));
    },
  });
})();

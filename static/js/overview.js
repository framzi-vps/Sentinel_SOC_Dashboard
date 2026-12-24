/* SENTINEL — Overview view (W7). Also defines SOC.x: small shared UI helpers used by overview.js and traffic.js. */
(() => {
  const SEVC = ['#64748b', '#3b82f6', '#eab308', '#f97316', '#ef4444'];
  const X = SOC.x = Object.assign(SOC.x || {}, {
    SEVC,
    /* GET JSON, never throws: returns fallback on error/404 */
    async get(path, fallback = null) { try { return await SOC.api(path); } catch (e) { return fallback; } },
    /* normalize any list-ish response into an array */
    arr(x, keys = ['items', 'results', 'rows', 'data', 'connections', 'listeners', 'queries', 'domains', 'top', 'interfaces']) {
      if (Array.isArray(x)) return x;
      if (x && typeof x === 'object') {
        for (const k of keys) if (Array.isArray(x[k])) return x[k];
        // dict keyed by name -> array of {name, ...v}
        const vals = Object.values(x);
        if (vals.length && vals.every(v => v && typeof v === 'object' && !Array.isArray(v)))
          return Object.entries(x).map(([k, v]) => ({ name: k, ...v }));
      }
      return [];
    },
    pick(o, ...ks) { if (!o) return undefined; for (const k of ks) if (o[k] !== undefined && o[k] !== null && o[k] !== '') return o[k]; return undefined; },
    /* series -> [[ms, value]]; accepts [[ts,v]] or [{ts,value}] */
    series(s) {
      return (Array.isArray(s) ? s : []).map(p => Array.isArray(p) ? [p[0], p[1]] : [X.pick(p, 'ts', 't', 'time'), X.pick(p, 'value', 'v', 'bps', 'bytes')])
        .filter(p => p[0] != null && p[1] != null).map(([t, v]) => [t < 1e12 ? t * 1000 : t, +v || 0]);
    },
    now() { return Date.now() / 1000; },
    empty(msg = 'No data yet', icon = '∅') { return `<div class="empty"><div class="big">${icon}</div>${SOC.esc(msg)}</div>`; },
    /* top-N style rows -> [{label, value, raw}] */
    topRows(resp, labelKeys, valueKeys = ['count', 'connections', 'conns', 'n', 'hits', 'bytes', 'total', 'value']) {
      let rows = X.arr(resp);
      if (!rows.length && resp && typeof resp === 'object' && !Array.isArray(resp)) // {label: number}
        rows = Object.entries(resp).filter(([, v]) => typeof v === 'number').map(([k, v]) => ({ key: k, count: v }));
      return rows.map(r => Array.isArray(r) ? { label: String(r[0]), value: +r[1] || 0, raw: {} }
        : { label: String(X.pick(r, ...labelKeys, 'key', 'name', 'label') ?? '?'), value: +X.pick(r, ...valueKeys) || 0, raw: r });
    },
    baseAxis() {
      return { axisLine: { lineStyle: { color: '#2a3a50' } }, axisLabel: { color: '#7d8ca1', fontSize: 10 },
        splitLine: { lineStyle: { color: '#172231' } }, axisTick: { show: false } };
    },
    tooltip(extra = {}) {
      return { backgroundColor: '#0e151f', borderColor: '#2a3a50', textStyle: { color: '#d5dde8', fontSize: 12 }, ...extra };
    },
    emptyChart(msg = 'No data yet') {
      return { graphic: { type: 'text', left: 'center', top: 'middle', style: { text: msg, fill: '#7d8ca1', fontSize: 12 } },
        xAxis: { show: false }, yAxis: { show: false }, series: [] };
    },
    bps: v => SOC.fmt.bytes(v) + '/s',
    /* horizontal bar chart option */
    hbar(rows, { color = '#22d3ee', fmt = SOC.fmt.num, name = '' } = {}) {
      rows = rows.slice(0, 10).reverse();
      return {
        grid: { left: 8, right: 48, top: 6, bottom: 6, containLabel: true },
        tooltip: X.tooltip({ trigger: 'axis', axisPointer: { type: 'shadow' }, valueFormatter: fmt }),
        xAxis: { type: 'value', ...X.baseAxis(), axisLabel: { show: false }, splitLine: { show: false } },
        yAxis: { type: 'category', data: rows.map(r => r.label), ...X.baseAxis(),
          axisLabel: { color: '#b6c2d1', fontSize: 11, fontFamily: 'JetBrains Mono, ui-monospace, monospace', width: 170, overflow: 'truncate' } },
        series: [{ type: 'bar', name, data: rows.map(r => ({ value: r.value, itemStyle: r.color ? { color: r.color } : undefined })),
          barMaxWidth: 14, itemStyle: { color, borderRadius: [0, 3, 3, 0] },
          label: { show: true, position: 'right', color: '#9aa7b8', fontSize: 10, formatter: p => fmt(p.value) } }],
      };
    },
    /* bandwidth area chart option from {sent, recv} */
    bwOption(bw, { zoom = false, start = 0, end = 100 } = {}) {
      const sent = X.series(bw && (bw.sent || bw.out || bw.tx)), recv = X.series(bw && (bw.recv || bw.in || bw.rx));
      if (!sent.length && !recv.length) return X.emptyChart('No bandwidth samples yet');
      const area = c => ({ color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: c + '66' }, { offset: 1, color: c + '05' }]) });
      return {
        grid: { left: 8, right: 16, top: 30, bottom: zoom ? 44 : 6, containLabel: true },
        legend: { top: 0, right: 8, textStyle: { color: '#9aa7b8', fontSize: 11 }, itemWidth: 12, itemHeight: 8 },
        tooltip: X.tooltip({ trigger: 'axis', valueFormatter: X.bps }),
        xAxis: { type: 'time', ...X.baseAxis(), splitLine: { show: false } },
        yAxis: { type: 'value', ...X.baseAxis(), axisLabel: { color: '#7d8ca1', fontSize: 10, formatter: X.bps } },
        dataZoom: zoom ? [{ type: 'inside', start, end }, { type: 'slider', start, end, height: 18, bottom: 6, borderColor: '#1e2a3a', textStyle: { color: '#7d8ca1' } }] : [],
        series: [
          { name: 'Inbound (recv)', type: 'line', data: recv, showSymbol: false, smooth: 0.25, lineStyle: { width: 1.5 }, color: '#22d3ee', areaStyle: area('#22d3ee') },
          { name: 'Outbound (sent)', type: 'line', data: sent, showSymbol: false, smooth: 0.25, lineStyle: { width: 1.5 }, color: '#a78bfa', areaStyle: area('#a78bfa') },
        ],
      };
    },
    /* fetch bandwidth with fallback to raw metrics */
    async bandwidth(sinceSec) {
      const since = X.now() - sinceSec;
      let bw = await X.get(`/api/traffic/bandwidth?since=${since}`);
      if (!bw || (!X.series(bw.sent).length && !X.series(bw.recv).length)) {
        const [s, r] = await Promise.all([X.get(`/api/metrics/net.bytes_sent?since=${since}`, []), X.get(`/api/metrics/net.bytes_recv?since=${since}`, [])]);
        if ((s && s.length) || (r && r.length)) bw = { sent: s, recv: r };
      }
      return bw;
    },
    /* SOC.chart wrapper: animate only on first draw (refreshes use notMerge, which would replay animations) */
    chart(dom, opt) { return SOC.chart(dom, { ...opt, animation: !echarts.getInstanceByDom(dom) }); },

    /* ---- coverage / blind-spot awareness (audit A3-11, A3-12) ----
       coverage() -> {items:[{key,label,state:'ok'|'warn'|'off'|'info',value,hint}], capture:bool, degraded:[labels], dns:{mode,detail}}
       Cached 20s. Never throws. */
    async coverage(force = false) {
      const c = X._cov; if (!force && c && Date.now() - c.at < 20000) return c.v;
      const [h, ds, st, feeds, mb] = await Promise.all([X.get('/api/health'), X.get('/api/dns/status'), X.get('/api/settings'),
        X.get('/api/intel/feeds'), X.get('/api/mailbox/status')]);
      const items = [], H = h || {};
      const mod = k => H[k];
      const add = (key, label, state, value, hint = '') => items.push({ key, label, state, value, hint });
      if (!h) add('backend', 'Backend health', 'off', 'unreachable', 'Health endpoint did not answer.');
      const conn = mod('collectors.connections');
      add('conn', 'Connections', !conn ? 'off' : conn.ok ? 'ok' : 'warn', !conn ? 'not loaded' : conn.ok ? 'on' : 'degraded', conn && conn.detail);
      const sn = mod('collectors.sniffer'); const mode = (ds && ds.mode) || (sn && sn.mode) || (sn ? (sn.ok ? 'capture' : 'off') : 'not loaded');
      const capture = mode === 'capture';
      add('capture', 'Packet capture (DNS, inbound SYN)', capture ? 'ok' : 'off', capture ? 'on' : mode === 'unprivileged' ? 'OFF · no privilege' : mode,
        capture ? (ds && ds.detail) || '' : mode === 'unprivileged' ? 'DNS lookups and inbound scans are NOT being monitored. Fix: sudo ./setup_capture.sh (Linux only, from the SENTINEL folder), then restart SENTINEL.' : ((ds && ds.detail) || (sn && sn.detail) || 'DNS lookups and inbound scans are not being monitored.'));
      const lg = mod('collectors.logins');
      add('logins', 'Login / auth logs', !lg ? 'off' : lg.ok ? 'ok' : 'warn', !lg ? 'not loaded' : lg.ok ? 'on' : 'degraded', lg && lg.detail);
      const rl = mod('detectors.rules');
      add('rules', 'Detection rules', !rl ? 'off' : rl.ok ? 'ok' : 'warn', !rl ? 'not loaded' : rl.ok ? 'on' : 'degraded', rl && rl.detail);
      const fl = feeds && Array.isArray(feeds.feeds) ? feeds.feeds : null;
      if (fl) {
        const okN = fl.filter(f => f.ok).length, newest = Math.max(0, ...fl.map(f => +f.last_updated || 0));
        const ageD = newest ? (Date.now() / 1000 - newest) / 86400 : null;
        const frozen = st && st.feed_updates === false;
        const stale = ageD == null || ageD > 3;
        add('feeds', 'Threat-intel feeds', !okN ? 'off' : stale ? 'warn' : frozen ? 'info' : 'ok',
          `${okN}/${fl.length}${ageD != null ? ' · ' + (ageD < 1 ? Math.max(1, Math.round(ageD * 24)) + 'h' : Math.round(ageD) + 'd') + ' old' : ''}${frozen ? ' · updates off' : ''}`,
          (frozen ? 'Automatic feed updates are disabled, so blocklists are frozen at their last download. ' : '') + (stale ? 'Feeds are stale: new malicious IPs/domains will not be flagged.' : ''));
      } else { const ir = mod('intel.reputation'); add('feeds', 'Threat-intel feeds', !ir ? 'off' : ir.ok ? 'ok' : 'warn', !ir ? 'not loaded' : ir.ok ? 'on' : 'degraded', ir && ir.detail); }
      if (mb) {
        const store = (mb.profiles || []).some(p => p.has_store), nf = (mb.folders || []).length;
        add('mail', 'Mail store (phishing scan)', store && nf ? 'ok' : 'off', store ? nf + ' folder(s)' : 'none',
          store ? (nf ? '' : 'No folders selected for scanning (Settings).') : 'No local Thunderbird mail store found: incoming phishing mail is NOT scanned. Paste URLs or upload .eml files in Investigate.');
      } else { const pm = mod('phishing.mailbox'); add('mail', 'Mail store (phishing scan)', pm && pm.ok ? 'info' : 'off', pm ? (pm.ok ? 'see Settings' : 'degraded') : 'not loaded', pm && pm.detail); }
      if (st) add('online', 'Online lookups', st.online_lookups ? 'ok' : 'info', st.online_lookups ? 'on' : 'off (private)',
        st.online_lookups ? 'IP/domain reputation may query third-party APIs when you investigate.' : 'Reputation uses offline feeds only (nothing is sent to third parties).');
      for (const [k, v] of Object.entries(H)) if (v && v.ok === false && !['collectors.connections', 'collectors.sniffer', 'collectors.logins', 'detectors.rules', 'intel.reputation', 'phishing.mailbox'].includes(k))
        add(k, k, 'warn', 'degraded', v.detail);
      const degraded = items.filter(i => i.state === 'off' || i.state === 'warn').map(i => i.label);
      const v = { items, capture, degraded, dns: { mode, detail: ds && ds.detail } };
      X._cov = { at: Date.now(), v }; return v;
    },
    covStrip(cov) {
      if (!cov) return '';
      return `<span class="cov-l">Coverage</span>` + cov.items.map(i => `<span class="cov cov-${i.state}" title="${SOC.esc(i.hint || '')}"><span class="dot ${i.state === 'ok' ? 'ok' : i.state === 'warn' ? 'sev2' : i.state === 'off' ? 'sev4' : 'sev0'}"></span>${SOC.esc(i.label)}: <b>${SOC.esc(i.value)}</b></span>`).join('');
    },
    /* short warning used in empty states when coverage is degraded */
    covWarn(cov) {
      if (!cov || !cov.degraded.length) return '';
      return `<div class="banner warn cov-warn">⚠ Coverage is degraded — an empty list here does <b>not</b> mean nothing happened. Not monitored: ${cov.degraded.map(SOC.esc).join(', ')}.
        ${cov.capture ? '' : '<br>Enable packet capture: <code>sudo ./setup_capture.sh</code> then restart SENTINEL.'}</div>`;
    },
    /* "What SENTINEL cannot see" — limitations shown where the analyst decides (A3-12) */
    blindSpots(open = false) {
      return `<details class="blind"${open ? ' open' : ''}><summary>What SENTINEL cannot see</summary><ul>
        <li><b>Encrypted DNS (DoH/DoT).</b> Browsers with "secure DNS" (Chrome, Firefox, Edge) resolve names over HTTPS, so those lookups never appear in DNS capture. The connection still shows up by IP under Live connections. A missing DNS record does <b>not</b> prove a domain was never visited. Check the browser's history, or turn secure DNS off while investigating.</li>
        <li><b>VPN tunnels (e.g. NordVPN).</b> While connected, traffic on the physical interface goes only to the VPN server. DNS may go to the VPN's resolver inside the tunnel. Capture sees the tunnel interface only if it is up when SENTINEL starts.</li>
        <li><b>Other users' and root processes.</b> Without root, sockets owned by other accounts show as <i>system</i> or <i>?</i> with no process name or command line.</li>
        <li><b>Payloads.</b> No TLS decryption or content inspection. Only metadata (IPs, ports, domains, processes) is visible.</li>
        <li><b>Mail.</b> Only a local Thunderbird store is scanned. Webmail (Gmail/Outlook in the browser) is not. Paste suspicious links or upload .eml files in Investigate.</li>
        <li><b>Short-lived flows.</b> Connections are polled every few seconds, so a flow that opens and closes between polls can be missed. Packet capture, when enabled, catches inbound SYNs.</li>
      </ul></details>`;
    },
    /* one-time click handler binding on a chart instance */
    onClick(chart, fn) { if (chart && !chart.__socClick) { chart.__socClick = true; chart.on('click', fn); } },
    /* dispose every ECharts instance under root (call from a view's cleanup fn / before replacing chart HTML) */
    disposeCharts(root) {
      if (!root) return;
      root.querySelectorAll('[_echarts_instance_]').forEach(n => { try { const c = echarts.getInstanceByDom(n); if (c) c.dispose(); } catch (e) {} });
    },
    evEntity(e) {
      if (e.domain) return SOC.ent('domain', e.domain);
      const ip = e.direction === 'in' ? (e.src_ip || e.dst_ip) : (e.dst_ip || e.src_ip);
      if (ip) return SOC.ent('ip', ip);
      if (e.user) return SOC.ent('user', e.user);
      return '';
    },
  });

  const sevKey = (obj, i) => +((obj || {})[i] ?? (obj || {})[String(i)] ?? 0);

  function layout(el) {
    const kpi = (id, label, cls = '') => `<div class="kpi ${cls}" id="k-${id}"><div class="v">–</div><div class="l">${label}</div><div class="d"></div></div>`;
    el.innerHTML = `<div class="ov-root">
      <div class="kpis">
        ${kpi('alerts', 'Open alerts', 'click')}${kpi('events', 'Events · 24h')}${kpi('noise', 'Noise filtered · 24h')}
        ${kpi('failed', 'Failed logins · 24h', 'click')}${kpi('conns', 'Active connections', 'click')}${kpi('dns', 'DNS queries · 24h', 'click')}
      </div>
      <div class="covstrip" id="ov-cov"><span class="cov-l">Coverage</span><span class="muted small">checking module health…</span></div>
      <div id="ov-covwarn"></div>
      <div class="grid">
        <div class="panel c8"><div class="panel-h">Live bandwidth <span class="sub">last 15 min</span><div class="tools"><span class="pill mute" id="ov-bwnow"></span></div></div>
          <div class="panel-b"><div class="chart" id="ov-bw"></div></div></div>
        <div class="panel c4 r2"><div class="panel-h">Needs attention <span class="sub" id="ov-attn-n"></span><div class="tools"><a href="#alerts">all alerts →</a></div></div>
          <div class="panel-b flush scroll tall" id="ov-attn"><div class="skel" style="margin:12px"></div></div></div>
        <div class="panel c8"><div class="panel-h">Alert timeline <span class="sub">per hour · 24h · by severity</span></div>
          <div class="panel-b"><div class="chart" id="ov-tl"></div></div></div>
        <div class="panel c4"><div class="panel-h">Open alerts by severity</div><div class="panel-b"><div class="chart" id="ov-donut"></div></div></div>
        <div class="panel c4"><div class="panel-h">Top talkers <span class="sub">remote hosts · 1h</span></div><div class="panel-b"><div class="chart" id="ov-talk"></div></div></div>
        <div class="panel c4"><div class="panel-h">Connections by country <span class="sub">1h</span></div><div class="panel-b"><div class="chart" id="ov-geo"></div></div></div>
        <div class="panel c12"><div class="panel-h">Recent notable events <span class="sub">severity ≥ medium</span><div class="tools"><a href="#alerts">triage →</a></div></div>
          <div class="panel-b flush scroll" id="ov-events"><div class="skel" style="margin:12px"></div></div></div>
      </div></div>`;
    const go = (id, v) => { const n = el.querySelector('#k-' + id); if (n) n.onclick = () => (location.hash = v); };
    go('alerts', '#alerts'); go('failed', '#logins'); go('conns', '#traffic'); go('dns', '#traffic?tab=dns');
    el._ov = { base: null, busy: false };
  }

  function setKpi(el, id, v, d, cls) {
    const n = el.querySelector('#k-' + id); if (!n) return;
    n.querySelector('.v').textContent = v;
    if (d !== undefined) n.querySelector('.d').innerHTML = d;
    if (cls !== undefined) { n.classList.remove('ok', 'warn', 'sev3', 'sev4'); if (cls) n.classList.add(cls); }
  }
  const delta = (cur, base) => {
    if (base == null || cur == null) return '';
    const d = cur - base; return d ? `<span class="${d > 0 ? 'warn-t' : 'ok-t'}">${d > 0 ? '▲' : '▼'} ${SOC.fmt.num(Math.abs(d))}</span> since opened` : 'no change since opened';
  };

  async function update(el) {
    const st = el._ov; if (!st || st.busy) return; st.busy = true;
    try {
      const now = X.now();
      const [sum, live, alerts, evs, bw, talk, geo] = await Promise.all([
        X.get('/api/summary', {}), X.get('/api/traffic/live'), X.get(`/api/alerts?since=${now - 86400}&limit=1000`, []),
        X.get('/api/events?min_severity=2&limit=30', []), X.bandwidth(900),
        X.get(`/api/traffic/top?by=remote&since=${now - 3600}`), X.get(`/api/traffic/top?by=country&since=${now - 3600}`),
      ]);
      const cov = await X.coverage();
      if (!el.isConnected || !el.querySelector('.ov-root')) return;
      const s = sum || {};
      const conns = live ? X.arr(live) : null;
      if (!st.base) st.base = { events: s.events_24h, failed: s.failed_logins_24h, dns: s.dns_24h, conns: conns && conns.length };

      // KPIs
      const bySev = s.alerts_by_severity || {};
      const sevPills = [4, 3, 2, 1, 0].map(i => sevKey(bySev, i) ? `<span class="pill sev${i}">${sevKey(bySev, i)} ${SOC.SEV[i]}</span>` : '').join('') || '<span class="ok-t">all clear</span>';
      const crit = sevKey(bySev, 4), high = sevKey(bySev, 3);
      const partial = cov && cov.degraded.length;
      setKpi(el, 'alerts', SOC.fmt.num(s.open_alerts ?? 0), (!s.open_alerts && partial) ? '<span class="warn-t">none, but coverage is partial</span>' : sevPills,
        crit ? 'sev4' : high ? 'sev3' : s.open_alerts ? 'warn' : partial ? 'warn' : 'ok');
      setKpi(el, 'events', SOC.fmt.num(s.events_24h ?? 0), `${SOC.fmt.num((s.events_24h || 0) - (s.noise_24h || 0))} signal · ${delta(s.events_24h, st.base.events)}`);
      const pct = s.events_24h ? Math.round(100 * (s.noise_24h || 0) / s.events_24h) : 0;
      setKpi(el, 'noise', pct + '%', `${SOC.fmt.num(s.noise_24h || 0)} bot/background events hidden`);
      setKpi(el, 'failed', SOC.fmt.num(s.failed_logins_24h ?? 0), delta(s.failed_logins_24h, st.base.failed), (s.failed_logins_24h || 0) >= 10 ? 'sev3' : (s.failed_logins_24h ? 'warn' : ''));
      if (conns) {
        const out = conns.filter(c => (c.direction || '') === 'out').length, inn = conns.filter(c => (c.direction || '') === 'in').length;
        const bad = conns.filter(c => (X.pick(c, 'blocklists', 'bad') || []).length).length;
        setKpi(el, 'conns', SOC.fmt.num(conns.length), `↑ ${out} out · ↓ ${inn} in${bad ? ` · <span class="bad-t">${bad} blocklisted</span>` : ''}`, bad ? 'sev4' : '');
      } else setKpi(el, 'conns', '–', '<span class="muted">collector offline</span>');
      if (cov && !cov.capture) setKpi(el, 'dns', 'n/a', `<span class="warn-t">capture ${SOC.esc(cov.dns.mode || 'off')}: DNS not collected</span><span class="mono">sudo ./setup_capture.sh</span>`, 'warn');
      else setKpi(el, 'dns', SOC.fmt.num(s.dns_24h ?? 0), delta(s.dns_24h, st.base.dns) + ' · DoH lookups not visible', '');

      // coverage strip + degraded warning
      const cs = el.querySelector('#ov-cov'); if (cs && cov) cs.innerHTML = X.covStrip(cov) + `<span class="spacer"></span><a href="#settings" class="small">module health →</a>`;
      const cw = el.querySelector('#ov-covwarn');
      if (cw && cov) {
        const sig = cov.degraded.join('|');
        if (cw.dataset.sig !== sig) { cw.dataset.sig = sig; cw.innerHTML = cov.degraded.length ? `<div class="banner warn">⚠ <b>Partial visibility.</b> Not monitored right now: ${cov.degraded.map(SOC.esc).join(', ')}. Hover a coverage item for how to fix it.
          ${cov.capture ? '' : ' To monitor DNS lookups and inbound scans, run <code>sudo ./setup_capture.sh</code> and restart SENTINEL.'}${X.blindSpots(false)}</div>` : X.blindSpots(false); }
      }

      // bandwidth
      const bwc = X.chart(el.querySelector('#ov-bw'), X.bwOption(bw));
      const last = a => { const s2 = X.series(a); return s2.length ? s2[s2.length - 1][1] : null; };
      const lr = last(bw && bw.recv), ls = last(bw && bw.sent);
      el.querySelector('#ov-bwnow').textContent = lr == null && ls == null ? 'no samples' : `↓ ${X.bps(lr || 0)}  ↑ ${X.bps(ls || 0)}`;

      // donut (open alerts by severity)
      const donutData = [4, 3, 2, 1, 0].map(i => ({ name: SOC.SEV[i], value: sevKey(bySev, i), itemStyle: { color: SEVC[i] } })).filter(d => d.value);
      X.chart(el.querySelector('#ov-donut'), donutData.length ? {
        tooltip: X.tooltip({ trigger: 'item' }),
        legend: { orient: 'vertical', right: 4, top: 'middle', textStyle: { color: '#9aa7b8', fontSize: 11 }, itemWidth: 10, itemHeight: 10 },
        graphic: { type: 'text', left: '28%', top: 'middle', style: { text: String(s.open_alerts || 0), fill: '#fff', fontSize: 24, fontWeight: 700, textAlign: 'center' } },
        series: [{ type: 'pie', radius: ['55%', '80%'], center: ['33%', '50%'], data: donutData, label: { show: false },
          itemStyle: { borderColor: '#111823', borderWidth: 2 } }],
      } : X.emptyChart('No open alerts ✓'));

      // alert timeline: bucket alerts created in last 24h by hour and severity
      const hours = []; const h0 = Math.floor(now / 3600) * 3600 - 23 * 3600;
      for (let i = 0; i < 24; i++) hours.push(h0 + i * 3600);
      const grid = [0, 1, 2, 3, 4].map(() => new Array(24).fill(0));
      for (const a of (Array.isArray(alerts) ? alerts : [])) {
        const idx = Math.floor((a.ts - h0) / 3600); if (idx >= 0 && idx < 24) grid[Math.min(4, Math.max(0, a.severity | 0))][idx] += 1;
      }
      X.chart(el.querySelector('#ov-tl'), {
        grid: { left: 8, right: 12, top: 28, bottom: 4, containLabel: true },
        legend: { top: 0, right: 8, textStyle: { color: '#9aa7b8', fontSize: 11 }, itemWidth: 10, itemHeight: 8 },
        tooltip: X.tooltip({ trigger: 'axis', axisPointer: { type: 'shadow' } }),
        xAxis: { type: 'category', data: hours.map(h => new Date(h * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })), ...X.baseAxis(), splitLine: { show: false } },
        yAxis: { type: 'value', minInterval: 1, ...X.baseAxis() },
        series: [0, 1, 2, 3, 4].map(i => ({ name: SOC.SEV[i], type: 'bar', stack: 'a', data: grid[i], color: SEVC[i], barMaxWidth: 18 })),
      });

      // top talkers
      const trows = X.topRows(talk, ['remote', 'remote_ip', 'ip', 'host', 'dst_ip', 'addr']);
      const tc = X.chart(el.querySelector('#ov-talk'), trows.length ? X.hbar(trows, { name: 'connections' }) : X.emptyChart('No traffic data yet'));
      el._talkRows = trows.slice(0, 10).reverse();
      X.onClick(tc, p => { const r = (el._talkRows || [])[p.dataIndex]; if (r && /[\d:.]/.test(r.label)) SOC.investigate('ip', r.label.split(' ')[0]); });

      // countries
      let grows = X.topRows(geo, ['country', 'cc', 'code']).filter(r => r.label);
      if (grows.some(r => !/^(unknown|\?|none|null)$/i.test(r.label))) grows = grows.filter(r => !/^(unknown|\?|none|null)$/i.test(r.label));
      X.chart(el.querySelector('#ov-geo'), grows.length ? X.hbar(grows, { color: '#a78bfa', name: 'connections' }) : X.emptyChart('No country data yet'));

      // needs attention
      const open = (Array.isArray(alerts) ? alerts : []).filter(a => a.status === 'open' || a.status === 'investigating');
      let openAll = open;
      if (!open.length && s.open_alerts) openAll = (await X.get('/api/alerts?limit=50', [])).filter(a => a.status === 'open' || a.status === 'investigating');
      openAll.sort((a, b) => (b.severity - a.severity) || (b.updated || b.ts) - (a.updated || a.ts));
      el.querySelector('#ov-attn-n').textContent = openAll.length ? `${openAll.length} open` : '';
      el.querySelector('#ov-attn').innerHTML = openAll.length ? `<ul class="list">${openAll.slice(0, 25).map(a => `
        <li class="click" data-id="${a.id}">${SOC.sevBadge(a.severity)}
          <div class="t"><div>${SOC.esc(a.title)}</div><div class="m">${SOC.esc(a.rule || '')}${a.entity ? ' · <span class="mono">' + SOC.esc(a.entity) + '</span>' : ''}${a.count > 1 ? ' · ×' + a.count : ''}</div></div>
          <span class="m">${SOC.fmt.ago(a.updated || a.ts)}</span></li>`).join('')}</ul>`
        : (cov && cov.degraded.length ? `<div class="empty"><div class="big">◐</div>No open alerts. <b class="warn-t">Coverage is partial</b>, so this is not an all-clear.</div>${X.covWarn(cov)}`
          : X.empty('Nothing needs your attention right now (all monitored sources healthy)', '✓'));
      el.querySelectorAll('#ov-attn li[data-id]').forEach(li => li.onclick = () => SOC.go('alerts', { id: li.dataset.id }));

      // notable events
      const ev = Array.isArray(evs) ? evs : [];
      el.querySelector('#ov-events').innerHTML = ev.length ? `<table class="tbl"><thead><tr><th>Time</th><th>Sev</th><th>Source</th><th>Kind</th><th>Entity</th><th>Process / user</th><th>Summary</th></tr></thead><tbody>
        ${ev.map(e => `<tr><td class="mono">${SOC.fmt.dt(e.ts)}</td><td>${SOC.sevBadge(e.severity)}</td><td>${SOC.esc(e.source)}</td><td class="mono">${SOC.esc(e.kind)}</td>
          <td>${X.evEntity(e)}</td><td class="mono">${SOC.esc(e.process || e.user || '')}</td><td class="trunc" title="${SOC.esc(e.summary)}">${SOC.esc(e.summary || '')}</td></tr>`).join('')}</tbody></table>`
        : (cov && cov.degraded.length ? X.empty(`No notable events from monitored sources. Not collected: ${cov.degraded.join(', ')}`, '◐')
          : X.empty('No notable events (severity ≥ medium) yet', '✓'));
    } catch (e) { console.error('overview', e); }
    finally { st.busy = false; }
  }

  SOC.registerView('overview', {
    label: 'Overview', icon: '◉', order: 1, refreshMs: 5000,
    async render(el, params, isRefresh) {
      if (!isRefresh || !el.querySelector('.ov-root')) layout(el);
      await update(el);
      return () => X.disposeCharts(el);
    },
  });
})();

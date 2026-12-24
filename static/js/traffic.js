/* SENTINEL — Network view (W7): live connections, listeners, DNS, top talkers, bandwidth.
   Uses SOC.x helpers from overview.js. Tab/filter state is kept in ST so it survives refreshes and navigation. */
(() => {
  const X = () => SOC.x;
  const TABS = [['live', 'Live connections'], ['listeners', 'Listeners'], ['dns', 'DNS'], ['top', 'Top'], ['bandwidth', 'Bandwidth']];
  const RANGES = [['15m', 900], ['1h', 3600], ['24h', 86400]];
  const ST = { tab: 'live', q: '', dir: '', proc: '', noise: false, dnsQ: '', dnsNoise: false, topBy: 'remote', topRange: 3600, bwRange: 900, cache: {} };
  const esc = s => SOC.esc(s);
  const dirPill = d => d === 'in' ? '<span class="pill sev3" title="inbound">↓ in</span>' : d === 'out' ? '<span class="pill acc" title="outbound">↑ out</span>' : `<span class="pill mute">${esc(d || '—')}</span>`;
  const tags = l => (Array.isArray(l) ? l : []).map(b => `<span class="tag bad">${esc(b)}</span>`).join('');
  const seg = (name, items, cur) => `<div class="seg" data-seg="${name}">${items.map(([k, v]) => `<button data-v="${v}" class="${String(v) === String(cur) ? 'active' : ''}">${k}</button>`).join('')}</div>`;
  const dur = s => s == null ? '' : s < 60 ? Math.round(s) + 's' : s < 3600 ? Math.round(s / 60) + 'm' : s < 86400 ? (s / 3600).toFixed(1) + 'h' : (s / 86400).toFixed(1) + 'd';
  const ipPort = (ip, port) => ip ? `${SOC.ent('ip', ip)}<span class="muted mono">:${esc(port ?? '')}</span>` : '<span class="muted">—</span>';

  function layout(el) {
    el.innerHTML = `<div class="tr-root">
      <div class="tabs">${TABS.map(([k, l]) => `<button data-tab="${k}">${l}<span class="pill mute" data-cnt="${k}" style="display:none"></span></button>`).join('')}</div>

      <div class="tr-pane" data-pane="live">
        <div class="panel"><div class="toolbar">
          <input type="search" id="tr-q" placeholder="Filter: process, IP, port, country…">
          <select id="tr-dir"><option value="">All directions</option><option value="out">Outbound</option><option value="in">Inbound</option><option value="local">Local</option></select>
          <select id="tr-proc"><option value="">All processes</option></select>
          <label class="chk"><input type="checkbox" id="tr-noise"> show noise</label>
          <span class="spacer"></span><span class="muted small" id="tr-live-meta"></span>
        </div><div class="panel-b flush scroll tall" id="tr-live"><div class="skel" style="margin:12px"></div></div></div>
        <div class="blindwrap" style="margin-top:12px">${SOC.x.blindSpots ? SOC.x.blindSpots(false) : ''}</div>
      </div>

      <div class="tr-pane" data-pane="listeners">
        <div class="banner warn hidden" id="tr-expo"></div>
        <div class="panel"><div class="panel-h">Listening ports <span class="sub">services accepting connections on this host</span></div>
          <div class="panel-b flush scroll tall" id="tr-listen"><div class="skel" style="margin:12px"></div></div></div>
      </div>

      <div class="tr-pane" data-pane="dns">
        <div id="tr-dns-banner"></div>
        <div class="blindwrap">${SOC.x.blindSpots ? SOC.x.blindSpots(false) : ''}</div>
        <div class="grid">
          <div class="panel c8"><div class="toolbar">
              <input type="search" id="tr-dq" placeholder="Filter domains…">
              <label class="chk"><input type="checkbox" id="tr-dnoise"> show noise</label>
              <span class="spacer"></span><span id="tr-dns-status"></span></div>
            <div class="panel-b flush scroll tall" id="tr-dns"><div class="skel" style="margin:12px"></div></div></div>
          <div class="panel c4"><div class="panel-h">Top domains <span class="sub">24h</span></div>
            <div class="panel-b"><div class="chart lg" id="tr-dns-top"></div></div>
            <div class="panel-b flush scroll" id="tr-dns-bad"></div></div>
        </div>
      </div>

      <div class="tr-pane" data-pane="top">
        <div class="panel"><div class="panel-h">Top
            <div class="tools">${seg('topBy', [['Remote host', 'remote'], ['Process', 'process'], ['Port', 'port'], ['Country', 'country']], ST.topBy)}
            ${seg('topRange', RANGES, ST.topRange)}</div></div>
          <div class="grid" style="margin:0"><div class="c7 panel-b"><div class="chart lg" id="tr-top-chart"></div></div>
            <div class="c5 panel-b flush scroll" id="tr-top-tbl" style="max-height:384px"></div></div></div>
      </div>

      <div class="tr-pane" data-pane="bandwidth">
        <div class="grid">
          <div class="panel c12"><div class="panel-h">Bandwidth <span class="sub">bytes/s · drag to zoom</span><div class="tools"><span class="pill mute" id="tr-bw-sum"></span>${seg('bwRange', RANGES, ST.bwRange)}</div></div>
            <div class="panel-b"><div class="chart xl" id="tr-bw"></div></div></div>
          <div class="panel c12"><div class="panel-h">Active connection count</div><div class="panel-b"><div class="chart sm" id="tr-bw-conns"></div></div></div>
          <div class="panel c12"><div class="panel-h">Interfaces</div><div class="panel-b flush" id="tr-ifaces"></div></div>
        </div>
      </div></div>`;

    // restore control state
    const $ = s => el.querySelector(s);
    $('#tr-q').value = ST.q; $('#tr-dir').value = ST.dir; $('#tr-noise').checked = ST.noise;
    $('#tr-dq').value = ST.dnsQ; $('#tr-dnoise').checked = ST.dnsNoise;
    const debounce = fn => () => { clearTimeout(el._trDebounce); el._trDebounce = setTimeout(() => el.querySelector('.tr-root') && fn(), 250); };
    $('#tr-q').oninput = () => { ST.q = $('#tr-q').value; drawLive(el); };
    $('#tr-dir').onchange = () => { ST.dir = $('#tr-dir').value; drawLive(el); };
    $('#tr-proc').onchange = () => { ST.proc = $('#tr-proc').value; drawLive(el); };
    $('#tr-noise').onchange = () => { ST.noise = $('#tr-noise').checked; load(el); };
    $('#tr-dq').oninput = debounce(() => { ST.dnsQ = $('#tr-dq').value; load(el); });
    $('#tr-dnoise').onchange = () => { ST.dnsNoise = $('#tr-dnoise').checked; load(el); };
    el.querySelectorAll('.tabs button').forEach(b => b.onclick = () => { ST.tab = b.dataset.tab; showTab(el); load(el); });
    el.querySelectorAll('.seg').forEach(sg => sg.onclick = e => {
      const b = e.target.closest('button'); if (!b) return;
      const name = sg.dataset.seg; ST[name] = name === 'topBy' ? b.dataset.v : +b.dataset.v;
      sg.querySelectorAll('button').forEach(x => x.classList.toggle('active', x === b)); load(el);
    });
    el._tr = { busy: false };
    showTab(el);
  }

  function showTab(el) {
    el.querySelectorAll('.tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === ST.tab));
    el.querySelectorAll('.tr-pane').forEach(p => p.classList.toggle('hidden', p.dataset.pane !== ST.tab));
  }
  function setCnt(el, tab, n, cls = 'mute') {
    const c = el.querySelector(`[data-cnt="${tab}"]`); if (!c) return;
    if (n == null) { c.style.display = 'none'; return; }
    c.style.display = ''; c.className = 'pill ' + cls; c.textContent = n;
  }

  /* ---------- Live ---------- */
  function drawLive(el) {
    const box = el.querySelector('#tr-live'); if (!box) return;
    const all = ST.cache.live;
    if (all == null) { box.innerHTML = X().empty('Connections collector not available (yet)', '⇄'); return; }
    // process dropdown (preserve selection)
    const sel = el.querySelector('#tr-proc');
    const procs = [...new Set(all.map(c => c.process || '?'))].sort();
    const want = ['', ...procs].join('\u0001');
    if (sel._opts !== want) {
      sel.innerHTML = '<option value="">All processes</option>' + procs.map(p => `<option>${esc(p)}</option>`).join('');
      if (ST.proc && !procs.includes(ST.proc)) sel.insertAdjacentHTML('beforeend', `<option>${esc(ST.proc)}</option>`);
      sel.value = ST.proc; sel._opts = want;
    }
    const q = ST.q.trim().toLowerCase();
    const rows = all.filter(c => (!ST.dir || c.direction === ST.dir) && (!ST.proc || (c.process || '?') === ST.proc) &&
      (!q || [c.process, c.pid, c.user, c.local, c.remote, c.remote_ip, c.remote_port, c.local_port, c.country, c.status, c.proto, ...(c.blocklists || [])]
        .some(v => v != null && String(v).toLowerCase().includes(q))))
      .sort((a, b) => ((b.blocklists || []).length - (a.blocklists || []).length) || ((a.direction === 'in') ? -1 : 0) - ((b.direction === 'in') ? -1 : 0) || (a.age_s ?? 0) - (b.age_s ?? 0));
    const bad = all.filter(c => (c.blocklists || []).length).length;
    const unk = all.filter(c => !c.process || c.process === '?' || c.process === 'unknown').length;
    el.querySelector('#tr-live-meta').innerHTML = `${rows.length} of ${all.length} shown${bad ? ` · <span class="bad-t">${bad} blocklisted</span>` : ''}${unk ? ` · <span class="warn-t" title="Sockets owned by root or other users: process name/cmdline need root. Run 'sudo ss -tnp' to identify them.">${unk} with unknown process</span>` : ''} · updated ${new Date().toLocaleTimeString()}`;
    const scroll = box.scrollTop;
    box.innerHTML = rows.length ? `<table class="tbl"><thead><tr><th>Dir</th><th>Process</th><th class="num">PID</th><th>User</th><th>Proto</th>
        <th>Local</th><th>Remote</th><th>Country</th><th>State</th><th>Intel</th><th class="num">Age</th></tr></thead><tbody>
      ${rows.slice(0, 1000).map(c => `<tr class="${(c.blocklists || []).length ? 'bad' : ''}${c.is_noise ? ' dim' : ''}">
        <td>${dirPill(c.direction)}</td><td class="mono">${c.process && c.process !== '?' ? esc(c.process) : '<span class="muted" title="owned by root/another user: process info needs root (try: sudo ss -tnp)">system / unknown</span>'}</td><td class="num mono">${esc(c.pid ?? '')}</td>
        <td>${c.user ? SOC.ent('user', c.user) : ''}</td><td class="mono">${esc((c.proto || '').toUpperCase())}</td>
        <td class="mono muted">${esc(c.local || (c.local_ip ? c.local_ip + ':' + c.local_port : ''))}</td>
        <td>${ipPort(c.remote_ip, c.remote_port)}</td><td>${esc(c.country || '')}</td><td class="small muted">${esc(c.status || '')}</td>
        <td>${tags(c.blocklists)}</td><td class="num mono">${dur(c.age_s)}</td></tr>`).join('')}</tbody></table>`
      : X().empty(all.length ? 'No connections match the filters' : 'No active connections');
    box.scrollTop = scroll;
  }

  /* ---------- Listeners ---------- */
  function drawListeners(el, ls) {
    const box = el.querySelector('#tr-listen'); if (!box) return;
    if (ls == null) { box.innerHTML = X().empty('Listener data not available (yet)', '⇄'); return; }
    const exposed = ls.filter(l => l.public);
    const banner = el.querySelector('#tr-expo');
    banner.classList.toggle('hidden', !exposed.length);
    if (exposed.length) banner.innerHTML = `⚠ <b>${exposed.length}</b> service(s) listen on all interfaces (0.0.0.0 / ::) and may be reachable from your network: ${
      [...new Set(exposed.map(l => `${l.process || 'system'}:${l.port}`))].slice(0, 12).map(esc).join(', ')}. If you don't need remote access, bind them to 127.0.0.1 or firewall the port.`;
    ls = ls.slice().sort((a, b) => (b.public - a.public) || (a.port - b.port));
    box.innerHTML = ls.length ? `<table class="tbl"><thead><tr><th>Exposure</th><th>Proto</th><th>Address</th><th class="num">Port</th><th>Process</th><th class="num">PID</th><th>User</th><th>Executable</th><th>First seen</th><th></th></tr></thead><tbody>
      ${ls.map(l => `<tr class="${l.public ? 'warn' : ''}"><td>${l.public ? '<span class="pill sev3">exposed · all ifaces</span>' : '<span class="pill ok">local only</span>'}</td>
        <td class="mono">${esc((l.proto || '').toUpperCase())}</td><td class="mono">${esc(l.ip ?? l.address ?? '')}</td><td class="num mono">${esc(l.port ?? '')}</td>
        <td class="mono">${l.process ? esc(l.process) : '<span class="muted" title="owned by another user; process info needs root">system</span>'}</td><td class="num mono">${esc(l.pid ?? '')}</td><td>${esc(l.user || '')}</td>
        <td class="mono muted trunc" title="${esc(l.exe)}">${esc(l.exe || '')}</td><td class="small muted">${l.first_seen ? SOC.fmt.ago(l.first_seen) : ''}</td>
        <td>${l.baseline === false || (!l.baseline && l.first_seen) ? '<span class="pill sev2">new</span>' : ''}</td></tr>`).join('')}</tbody></table>`
      : X().empty('No listening ports');
    setCnt(el, 'listeners', ls.length, exposed.length ? 'sev3' : 'mute');
  }

  /* ---------- DNS ---------- */
  function drawDns(el, status, recent, top) {
    const b = el.querySelector('#tr-dns-banner'); if (!b) return;
    const mode = status && status.mode;
    if (!status) b.innerHTML = '<div class="banner warn">DNS sniffer is not responding. DNS visibility unavailable.</div>';
    else if (mode === 'unprivileged') b.innerHTML = `<div class="banner warn"><b>Packet capture is not enabled.</b> DNS queries and inbound SYN scans can't be observed without the
      CAP_NET_RAW capability. Run once in a terminal: <code>sudo ./setup_capture.sh</code> then restart SENTINEL.
      ${status.detail ? `<div class="small muted" style="margin-top:4px">${esc(status.detail)}</div>` : ''}</div>`;
    else if (mode === 'unavailable') b.innerHTML = `<div class="banner bad"><b>Packet capture unavailable</b> (scapy/libpcap missing). ${esc(status.detail || '')}</div>`;
    else b.innerHTML = `<div class="banner">Capture is on. Lookups made over <b>encrypted DNS (DoH/DoT)</b>, e.g. browser "secure DNS", are not visible here. If a domain is missing, check Live connections by IP and the browser's history before ruling a visit out.</div>`;
    el.querySelector('#tr-dns-status').innerHTML = status ? `<span class="pill ${mode === 'capture' ? 'ok' : 'warn'}">${esc(mode || '?')}</span>
      ${status.pps != null ? `<span class="pill mute">${(+status.pps).toFixed(1)} pkt/s</span>` : ''}
      ${(status.iface || []).length ? `<span class="pill mute" title="${esc((status.iface || []).join(', '))}">${status.iface.length} iface</span>` : ''}` : '';

    const box = el.querySelector('#tr-dns');
    const rs = recent || [];
    const scroll = box.scrollTop;
    box.innerHTML = rs.length ? `<table class="tbl"><thead><tr><th>Time</th><th>Domain</th><th>Type</th><th>Answers</th><th>Rcode</th><th>Client</th><th class="num">×</th><th>Intel</th></tr></thead><tbody>
      ${rs.map(e => { const d = e.data || {}; const bl = d.blocklists || [];
        const ans = (d.answers || []).map(a => typeof a === 'object' ? a.value : a).filter(Boolean);
        return `<tr class="${bl.length || e.severity >= 2 ? 'bad' : ''}${e.is_noise ? ' dim' : ''}"><td class="mono">${SOC.fmt.time(e.ts)}</td><td>${SOC.ent('domain', e.domain)}</td>
          <td class="mono">${esc(d.qtype || '')}</td>
          <td class="trunc mono" title="${esc(ans.join(', '))}">${ans.slice(0, 3).map(a => /^[\d.:a-f]+$/i.test(a) ? SOC.ent('ip', a) : esc(a)).join(', ')}${ans.length > 3 ? ` <span class="muted">+${ans.length - 3}</span>` : ''}</td>
          <td class="small ${d.rcode === 'NXDOMAIN' ? 'warn-t' : d.rcode && d.rcode !== 'NOERROR' ? 'bad-t' : 'muted'}">${esc(d.rcode || (d.rcode === null ? 'timeout' : ''))}</td>
          <td class="mono muted">${esc(e.src_ip || '')}</td><td class="num mono">${esc(d.count || 1)}</td><td>${tags(bl)}</td></tr>`; }).join('')}</tbody></table>`
      : X().empty(mode === 'capture' ? (ST.dnsQ ? 'No captured lookups match this filter. Encrypted DNS (DoH) lookups are not captured, so a miss is not proof the domain was never visited.' : 'No DNS queries captured yet')
          : 'DNS is NOT being collected (packet capture off). An empty list does not mean no lookups happened. Run: sudo ./setup_capture.sh', mode === 'capture' ? '⌁' : '◐');
    box.scrollTop = scroll;

    const tr = (top || []).map(t => ({ label: t.domain, value: +t.count || 0, color: (t.blocklists || []).length ? '#ef4444' : undefined, raw: t }));
    const ch = X().chart(el.querySelector('#tr-dns-top'), tr.length ? X().hbar(tr, { color: '#a78bfa', name: 'queries' }) : X().emptyChart(mode === 'capture' ? 'No DNS data yet' : 'Not collected (capture off)'));
    el._dnsTop = tr.slice(0, 10).reverse();
    X().onClick(ch, p => { const r = (el._dnsTop || [])[p.dataIndex]; if (r) SOC.investigate('domain', r.label); });
    const bad = (top || []).filter(t => (t.blocklists || []).length || t.nx);
    el.querySelector('#tr-dns-bad').innerHTML = bad.length ? `<table class="tbl"><thead><tr><th>Flagged domain</th><th class="num">Queries</th><th>Why</th></tr></thead><tbody>
      ${bad.slice(0, 30).map(t => `<tr class="${(t.blocklists || []).length ? 'bad' : ''}"><td>${SOC.ent('domain', t.domain)}</td><td class="num">${SOC.fmt.num(t.count)}</td>
        <td>${tags(t.blocklists)}${t.nx ? `<span class="tag">${t.nx} NXDOMAIN</span>` : ''}</td></tr>`).join('')}</tbody></table>` : '';
    setCnt(el, 'dns', rs.length ? rs.length : null);
  }

  /* ---------- Top ---------- */
  function drawTop(el, resp) {
    if (!el.querySelector('#tr-top-chart')) return;
    const rows = X().topRows(resp, ['key', ST.topBy]);
    const isIp = ST.topBy === 'remote';
    const ch = X().chart(el.querySelector('#tr-top-chart'), rows.length ? X().hbar(rows, { name: 'connections', color: isIp ? '#22d3ee' : '#a78bfa' }) : X().emptyChart('No data for this range'));
    el._topRows = rows.slice(0, 10).reverse();
    X().onClick(ch, p => { const r = (el._topRows || [])[p.dataIndex]; if (r && ST.topBy === 'remote') SOC.investigate('ip', r.label); });
    const total = rows.reduce((a, r) => a + r.value, 0) || 1;
    const lbl = { remote: 'Remote host', process: 'Process', port: 'Port', country: 'Country' }[ST.topBy];
    el.querySelector('#tr-top-tbl').innerHTML = rows.length ? `<table class="tbl"><thead><tr><th>#</th><th>${lbl}</th><th class="num">New connections</th><th class="num">Share</th></tr></thead><tbody>
      ${rows.map((r, i) => `<tr><td class="muted">${i + 1}</td><td class="mono">${isIp ? SOC.ent('ip', r.label) : esc(r.label)}</td><td class="num">${SOC.fmt.num(r.value)}</td>
        <td class="num muted">${(100 * r.value / total).toFixed(1)}%</td></tr>`).join('')}</tbody></table>` : X().empty('No data for this range');
  }

  /* ---------- Bandwidth ---------- */
  function drawBw(el, bw, ifs) {
    const bwEl = el.querySelector('#tr-bw'); if (!bwEl) return;
    const inst = echarts.getInstanceByDom(bwEl);
    let z = { start: 0, end: 100 };
    try { const dz = inst && inst.getOption().dataZoom; if (dz && dz[0] && ST.bwZoomRange === ST.bwRange) z = { start: dz[0].start, end: dz[0].end }; } catch (e) {}
    ST.bwZoomRange = ST.bwRange;
    X().chart(bwEl, X().bwOption(bw, { zoom: true, ...z }));
    const avg = a => { const s = X().series(a); return s.length ? s.reduce((t, p) => t + p[1], 0) / s.length : 0; };
    const peak = a => X().series(a).reduce((m, p) => Math.max(m, p[1]), 0);
    el.querySelector('#tr-bw-sum').textContent = bw ? `avg ↓ ${X().bps(avg(bw.recv))} ↑ ${X().bps(avg(bw.sent))} · peak ↓ ${X().bps(peak(bw.recv))} ↑ ${X().bps(peak(bw.sent))}` : 'no samples';
    const cs = X().series(bw && bw.conns);
    X().chart(el.querySelector('#tr-bw-conns'), cs.length ? {
      grid: { left: 8, right: 16, top: 10, bottom: 4, containLabel: true }, tooltip: X().tooltip({ trigger: 'axis' }),
      xAxis: { type: 'time', ...X().baseAxis(), splitLine: { show: false } }, yAxis: { type: 'value', minInterval: 1, ...X().baseAxis() },
      series: [{ type: 'line', name: 'connections', data: cs, showSymbol: false, step: 'end', color: '#eab308', lineStyle: { width: 1.2 } }],
    } : X().emptyChart('No connection-count samples'));
    const box = el.querySelector('#tr-ifaces');
    const list = ifs || [];
    box.innerHTML = list.length ? `<table class="tbl"><thead><tr><th>Interface</th><th>State</th><th>Addresses</th><th class="num">Speed</th><th class="num">Sent</th><th class="num">Received</th><th class="num">Pkts out / in</th><th class="num">Errors</th><th class="num">Drops</th></tr></thead><tbody>
      ${list.map(i => `<tr class="${!i.isup ? 'dim' : ''}"><td class="mono">${esc(i.name)}</td><td>${i.isup ? '<span class="pill ok">up</span>' : '<span class="pill mute">down</span>'}</td>
        <td class="mono small wrap">${(i.addresses || []).filter(a => !/AF_PACKET|^17$|mac/i.test(String(a.family))).map(a => esc(a.address)).join('<br>')}</td>
        <td class="num">${i.speed_mbps ? i.speed_mbps + ' Mb/s' : '—'}</td><td class="num">${SOC.fmt.bytes(i.bytes_sent)}</td><td class="num">${SOC.fmt.bytes(i.bytes_recv)}</td>
        <td class="num muted">${SOC.fmt.num(i.packets_sent)} / ${SOC.fmt.num(i.packets_recv)}</td>
        <td class="num ${(i.errin || 0) + (i.errout || 0) ? 'warn-t' : 'muted'}">${(i.errin || 0) + (i.errout || 0)}</td>
        <td class="num ${(i.dropin || 0) + (i.dropout || 0) ? 'warn-t' : 'muted'}">${(i.dropin || 0) + (i.dropout || 0)}</td></tr>`).join('')}</tbody></table>`
      : X().empty('Interface data not available');
  }

  /* ---------- loader (only the active tab) ---------- */
  async function load(el) {
    const st = el._tr; if (!st || st.busy) { if (st) st.again = true; return; }
    st.busy = true;
    try {
      const x = X(), now = x.now(), tab = ST.tab;
      if (tab === 'live' || !ST.cache.liveTs || now - ST.cache.liveTs > 15) {
        const r = await x.get('/api/traffic/live' + (ST.noise ? '?noise=1' : ''));
        ST.cache.live = r ? x.arr(r, ['connections']) : null; ST.cache.liveTs = now;
        setCnt(el, 'live', ST.cache.live ? ST.cache.live.length : null, ST.cache.live && ST.cache.live.some(c => (c.blocklists || []).length) ? 'sev4' : 'mute');
        if (tab === 'live') drawLive(el);
      }
      if (tab === 'listeners') { const r = await x.get('/api/traffic/listeners'); drawListeners(el, r ? x.arr(r, ['listeners']) : null); }
      if (tab === 'dns') {
        const qs = `limit=300${ST.dnsQ ? '&q=' + encodeURIComponent(ST.dnsQ) : ''}${ST.dnsNoise ? '&noise=1' : ''}`;
        const [s, r, t] = await Promise.all([x.get('/api/dns/status'), x.get('/api/dns/recent?' + qs, []), x.get(`/api/dns/top?since=${now - 86400}&limit=25${ST.dnsNoise ? '&noise=1' : ''}`, [])]);
        if (ST.tab === 'dns') drawDns(el, s, x.arr(r), x.arr(t));
      }
      if (tab === 'top') {
        const r = await x.get(`/api/traffic/top?by=${ST.topBy}&since=${now - ST.topRange}&limit=25${ST.noise ? '&noise=1' : ''}`);
        if (ST.tab === 'top') drawTop(el, r);
      }
      if (tab === 'bandwidth') {
        const [bw, ifs] = await Promise.all([x.bandwidth(ST.bwRange), x.get('/api/traffic/interfaces')]);
        if (ST.tab === 'bandwidth') drawBw(el, bw, ifs ? x.arr(ifs) : null);
      }
    } catch (e) { console.error('traffic', e); }
    finally { st.busy = false; if (st.again) { st.again = false; if (el.querySelector('.tr-root')) load(el); } }
  }

  SOC.registerView('traffic', {
    label: 'Network', icon: '⇄', order: 2, refreshMs: 5000,
    async render(el, params, isRefresh) {
      if (!isRefresh || !el.querySelector('.tr-root')) {
        if (params && params.tab && TABS.some(t => t[0] === params.tab)) ST.tab = params.tab;
        if (params && params.q) ST.q = params.q;
        layout(el);
      }
      if (!el.querySelector('.tr-root')) return;
      await load(el);
      return () => { clearTimeout(el._trDebounce); SOC.x.disposeCharts(el); };
    },
  });
})();

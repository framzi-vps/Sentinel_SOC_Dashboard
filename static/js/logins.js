/* SENTINEL · Logins & Sessions (W8). View id 'logins'. */
(() => {
  const E = s => SOC.esc(s);
  const st = { kind: '', sudoNoise: false };
  const SUCCESS = ['login_success', 'ssh_success', 'su', 'session_open'];
  const FAILED = ['login_failed', 'ssh_failed', 'sudo_failed'];
  const KINDS = ['', 'failed', 'success', 'privilege', 'session', 'account', 'login_success', 'login_failed', 'ssh_success', 'ssh_failed', 'sudo', 'sudo_failed', 'su',
                 'session_open', 'session_close', 'user_added'];
  const W = () => window.W8 || {};
  const safe = async (p, d) => { try { return await SOC.api(p); } catch (e) { return d; } };
  const pick = (o, ...ks) => { for (const k of ks) if (o && o[k] != null && o[k] !== '') return o[k]; return null; };
  const toTs = v => (v == null ? null : typeof v === 'number' ? (v > 1e12 ? v / 1000 : v) : (Date.parse(v) / 1000 || null));
  const kindPill = k => `<span class="pill ${FAILED.includes(k) ? 'sev3' : k === 'user_added' ? 'sev4' : SUCCESS.includes(k) || k === 'sudo' ? 'ok' : 'mute'} mono">${E(k)}</span>`;

  function layout(el) {
    el.innerHTML = `
      <div class="kpis lg-kpis">
        ${['Successful logins', 'Failed logins', 'Sudo commands', 'Unique source IPs'].map((l, i) =>
          `<div class="kpi" data-k="${i}"><div class="v">–</div><div class="l">${l}</div><div class="d">last 24h</div></div>`).join('')}
      </div>
      <div class="grid">
        <div class="panel c7"><div class="panel-h">Authentication timeline <span class="sub">success vs failed · 24h</span></div><div class="panel-b"><div class="w8-chart lg-tl"></div></div></div>
        <div class="panel c5"><div class="panel-h">Active sessions</div><div class="panel-b flush lg-sess"></div></div>
        <div class="panel c6"><div class="panel-h">Failed logins by source IP <span class="sub">click to investigate</span></div><div class="panel-b"><div class="w8-chart lg-fip"></div></div></div>
        <div class="panel c6"><div class="panel-h">Failed logins by user</div><div class="panel-b"><div class="w8-chart lg-fuser"></div></div></div>
        <div class="panel c12"><div class="panel-h">Recent authentication events
          <span class="tools"><select class="lg-kind">${KINDS.map(k => `<option value="${k}">${k || 'all kinds'}</option>`).join('')}</select></span></div>
          <div class="panel-b flush lg-recent"></div></div>
        <div class="panel c12"><div class="panel-h">Sudo command log <span class="sub lg-sudo-sub"></span>
          <span class="tools"><label class="chk w8-switch small"><input type="checkbox" class="lg-sudo-noise"> show automated</label></span></div><div class="panel-b flush lg-sudo"></div></div>
      </div>`;
    const sel = el.querySelector('.lg-kind'); sel.value = st.kind;
    sel.addEventListener('change', () => { st.kind = sel.value; loadRecent(el); });
    const sn = el.querySelector('.lg-sudo-noise'); sn.checked = st.sudoNoise;
    sn.addEventListener('change', () => { st.sudoNoise = sn.checked; loadStats(el); });
  }

  const AX = () => (SOC.x && SOC.x.baseAxis) ? SOC.x.baseAxis() : {};
  const TT = o => (SOC.x && SOC.x.tooltip) ? SOC.x.tooltip(o) : o;
  function bar(node, items, color, entType) {
    if (!node) return;
    if (!items.length) { const c = echarts.getInstanceByDom(node); if (c) c.dispose(); node.innerHTML = '<div class="empty">No failed logins 🎉</div>'; return; }
    if (node.querySelector('.empty')) node.innerHTML = '';
    items = items.slice(0, 12).reverse();
    const c = SOC.chart(node, {
      grid: { left: 120, right: 30, top: 10, bottom: 20 },
      tooltip: TT({ trigger: 'axis', axisPointer: { type: 'shadow' } }),
      xAxis: { type: 'value', minInterval: 1, ...AX() },
      yAxis: { type: 'category', data: items.map(x => x.name), ...AX(), axisLabel: { color: '#b6c2d1', fontSize: 11, fontFamily: 'JetBrains Mono, ui-monospace, monospace', width: 110, overflow: 'truncate' } },
      series: [{ type: 'bar', data: items.map(x => x.count), itemStyle: { color }, barMaxWidth: 16,
                 label: { show: true, position: 'right', color: '#9aa7b8' } }],
    });
    c.off('click'); c.on('click', p => p.name && SOC.investigate(entType, p.name));
  }

  async function loadStats(el) {
    const since = Date.now() / 1000 - 86400;
    const [stats, recent, sudo] = await Promise.all([
      safe('/api/logins/stats?since=' + since, null),
      safe('/api/logins/recent?limit=1000&since=' + since, []),
      safe('/api/logins/sudo?limit=300&noise=1', []),
    ]);
    if (!el.querySelector('.lg-kpis')) return;
    const bk = (stats && stats.by_kind) || {};
    const recent24 = (Array.isArray(recent) ? recent : (recent && recent.events) || []).filter(e => (e.ts || 0) >= since);
    const countKinds = ks => stats ? ks.reduce((s, k) => s + (bk[k] || 0), 0) : recent24.filter(e => ks.includes(e.kind)).length;
    const ips = new Set(recent24.map(e => e.src_ip).filter(Boolean));
    ((stats && stats.failed_by_ip) || []).forEach(x => x.ip && ips.add(x.ip));
    const vals = [stats && stats.success_total != null ? stats.success_total : countKinds(['login_success', 'ssh_success']),
                  stats && stats.failed_total != null ? stats.failed_total : countKinds(FAILED), ((sudo && !Array.isArray(sudo) && sudo.commands) || []).filter(x => (x.ts || 0) >= since && !x.is_noise).length,
                  stats && stats.unique_ips != null ? stats.unique_ips : ips.size];
    el.querySelectorAll('.lg-kpis .kpi').forEach((k, i) => {
      k.querySelector('.v').textContent = SOC.fmt.num(vals[i]);
      k.classList.toggle('kpi-bad', i === 1 && vals[1] > 0);
      if (i === 1) k.querySelector('.v').style.color = vals[1] > 20 ? '#ef4444' : vals[1] > 0 ? '#f97316' : '';
    });
    const sudoAuto = ((sudo && !Array.isArray(sudo) && sudo.commands) || []).filter(x => (x.ts || 0) >= since && x.is_noise).length;
    el.querySelector('.lg-kpis .kpi[data-k="2"] .d').textContent = 'last 24h' + (sudoAuto ? ` · +${sudoAuto} automated hidden` : '');
    if (!stats) el.querySelector('.lg-kpis .kpi[data-k="0"] .d').textContent = 'last 24h (stats API unavailable)';

    // timeline
    const tl = (stats && stats.timeline) || [];
    const tlEl = el.querySelector('.lg-tl');
    if (!tl.length) { const c = echarts.getInstanceByDom(tlEl); if (c) c.dispose(); tlEl.innerHTML = '<div class="empty">No authentication activity in the last 24h</div>'; }
    else {
      if (tlEl.querySelector('.empty')) tlEl.innerHTML = '';
      SOC.chart(tlEl, {
        grid: { left: 40, right: 15, top: 30, bottom: 30 }, legend: { top: 0, right: 8, textStyle: { color: '#9aa7b8', fontSize: 11 }, itemWidth: 10, itemHeight: 8 },
        tooltip: TT({ trigger: 'axis', axisPointer: { type: 'shadow' } }),
        xAxis: { type: 'time', ...AX(), splitLine: { show: false } },
        yAxis: { type: 'value', minInterval: 1, ...AX() },
        series: [
          { name: 'Success', type: 'bar', stack: 'a', data: tl.map(r => [toTs(r[0]) * 1000, r[1] || 0]), itemStyle: { color: '#22c55e' }, barMaxWidth: 14 },
          { name: 'Failed', type: 'bar', stack: 'a', data: tl.map(r => [toTs(r[0]) * 1000, r[2] || 0]), itemStyle: { color: '#ef4444' }, barMaxWidth: 14 },
        ],
      });
    }
    // bars
    const fip = ((stats && stats.failed_by_ip) || []).map(x => ({ name: x.ip || x.name || '?', count: x.count || 0 }));
    const fu = ((stats && stats.failed_by_user) || []).map(x => ({ name: x.user || x.name || '?', count: x.count || 0 }));
    bar(el.querySelector('.lg-fip'), fip, '#f97316', 'ip');
    bar(el.querySelector('.lg-fuser'), fu, '#eab308', 'user');

    // sudo log
    const slAll = Array.isArray(sudo) ? sudo : sudo ? [...(sudo.commands || sudo.items || sudo.events || []),
      ...(sudo.failed || []).map(x => ({ ...x, kind: 'sudo_failed', command: x.command || x.reason || x.summary }))].sort((a, b) => (b.ts || 0) - (a.ts || 0)) : [];
    const hidden = slAll.filter(x => x.is_noise).length;
    const sl = st.sudoNoise ? slAll : slAll.filter(x => !x.is_noise);
    el.querySelector('.lg-sudo-sub').innerHTML = hidden ? (st.sudoNoise ? `${hidden} automated (noise) entries shown, dimmed`
      : `<a href="javascript:void 0" class="lg-sudo-show">${hidden} automated sudo/pkexec entries hidden — show</a>`) : '';
    const shw = el.querySelector('.lg-sudo-show');
    if (shw) shw.onclick = () => { st.sudoNoise = true; el.querySelector('.lg-sudo-noise').checked = true; loadStats(el); };
    el.querySelector('.lg-sudo').innerHTML = !sl.length ? `<div class="empty">${hidden ? `No interactive sudo activity (${hidden} automated hidden)` : 'No sudo activity recorded'}</div>` :
      `<div class="w8-tblwrap" style="max-height:320px"><table class="tbl"><thead><tr><th>Time</th><th>User</th><th>As</th><th>TTY</th><th>Result</th><th>Command</th></tr></thead><tbody>
      ${sl.slice(0, 300).map(s => { const d = s.data || {}; const ok = s.kind ? s.kind !== 'sudo_failed' : s.success !== false;
        return `<tr class="${s.is_noise ? 'dim' : ''}" title="${s.is_noise ? 'classified as automated/background noise' : ''}"><td class="mono w8-small">${E(SOC.fmt.dt(toTs(pick(s, 'ts', 'time'))))}${s.is_noise ? ' <span class="pill mute">auto</span>' : ''}</td><td>${SOC.ent('user', pick(s, 'user') || d.user)}</td>
        <td class="mono">${E(pick(s, 'target_user', 'runas') || d.target_user || d.runas || (s.kind === 'sudo_failed' ? '' : 'root'))}</td><td class="mono w8-small">${E(pick(s, 'tty') || d.tty || '')}</td>
        <td>${ok ? '<span class="pill ok">ok</span>' : '<span class="pill sev3">failed</span>'}</td>
        <td class="mono" style="word-break:break-all">${E(pick(s, 'command', 'cmd') || d.command || d.cmd || s.summary || '')}</td></tr>`; }).join('')}
      </tbody></table></div>`;
  }

  async function loadSessions(el) {
    const s = await safe('/api/logins/sessions', null);
    if (!el.querySelector('.lg-sess')) return;
    const box = el.querySelector('.lg-sess');
    const list = Array.isArray(s) ? s : (s && (s.sessions || s.items)) || [];
    if (s === null) { box.innerHTML = '<div class="empty">Sessions API unavailable</div>'; return; }
    if (!list.length) { box.innerHTML = '<div class="empty">No active sessions</div>'; return; }
    box.innerHTML = `<div class="w8-tblwrap" style="max-height:240px"><table class="tbl"><thead><tr><th>User</th><th>Terminal</th><th>From</th><th>Since</th><th>Type</th></tr></thead><tbody>
      ${list.map(x => { const host = pick(x, 'host', 'src_ip', 'remote', 'from'); const t = toTs(pick(x, 'started', 'ts', 'since', 'login_time'));
        const local = x.remote != null ? !x.remote : (!host || host === 'localhost' || /^:\d/.test(host));
        return `<tr><td>${SOC.ent('user', pick(x, 'user', 'name'))}</td><td class="mono">${E(pick(x, 'terminal', 'tty', 'line') || '')}</td>
          <td class="mono">${local ? `<span class="w8-muted">${E(host || 'local')}</span>` : W().entAuto ? W().entAuto(host) : E(host)}</td>
          <td class="w8-small" title="${t ? E(SOC.fmt.dt(t)) : ''}">${t ? E(SOC.fmt.ago(t)) : ''}</td>
          <td>${local ? '<span class="pill mute">local</span>' : '<span class="pill sev2">remote</span>'} ${x.type ? `<span class="pill mute">${E(x.type)}</span>` : ''}</td></tr>`; }).join('')}
      </tbody></table></div>`;
  }

  async function loadRecent(el) {
    const r = await safe('/api/logins/recent?limit=200' + (st.kind ? '&kind=' + encodeURIComponent(st.kind) : ''), null);
    if (!el.querySelector('.lg-recent')) return;
    const box = el.querySelector('.lg-recent');
    if (r === null) { box.innerHTML = '<div class="empty">Logins API unavailable</div>'; return; }
    const list = Array.isArray(r) ? r : r.items || r.events || [];
    if (!list.length) { box.innerHTML = '<div class="empty">No authentication events</div>'; return; }
    box.innerHTML = `<div class="w8-tblwrap" style="max-height:420px"><table class="tbl"><thead><tr><th>Time</th><th>Sev</th><th>Kind</th><th>User</th><th>Source IP</th><th>Service</th><th>Detail</th></tr></thead><tbody>
      ${list.map(e => { const d = e.data || {}; return `<tr><td class="mono w8-small" title="${E(SOC.fmt.ago(e.ts))}">${E(SOC.fmt.dt(e.ts))}</td>
        <td>${SOC.sevBadge(e.severity)}</td><td>${kindPill(e.kind)}</td><td>${SOC.ent('user', e.user)}</td>
        <td class="mono">${e.src_ip ? SOC.ent('ip', e.src_ip) : '<span class="w8-muted">local</span>'}</td>
        <td class="mono w8-small">${E(d.service || e.process || '')}</td>
        <td class="w8-small" title="${E(d.raw || '')}">${E(e.summary || d.raw || '')}</td></tr>`; }).join('')}
      </tbody></table></div>`;
  }

  SOC.registerView('logins', {
    label: 'Logins & Sessions', icon: '⚿', order: 4, refreshMs: 10000,
    async render(el, params, isRefresh) {
      if (window.W8 && W8.injectStyle) W8.injectStyle();
      if (!isRefresh || !el.querySelector('.lg-kpis')) layout(el);
      await Promise.all([loadStats(el), loadSessions(el), loadRecent(el)].map(p => p.catch(e => console.error(e))));
      return () => SOC.x && SOC.x.disposeCharts(el);
    },
  });
})();

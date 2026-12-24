/* SENTINEL · Investigate (W8). View id 'investigate'. params: type, value, tab ('inbox').
   Analyze IPs (intel + related events), domains/URLs (phishing analysis, WHOIS, DNS, TLS, redirects),
   .eml files (header/auth/URL/attachment analysis), users/hashes (event search). Also an Inbox (Thunderbird) tab. */
(() => {
  const E = s => SOC.esc(s);
  const RKEY = 'sentinel.w8.recent';
  const st = { tab: 'analyze', cur: null, token: 0, inboxVerdict: '' };
  const SEVW = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const sevNum = s => typeof s === 'number' ? s : (SEVW[String(s || '').toLowerCase()] ?? 0);
  const safe = async (p, opts, d = null) => { try { return await SOC.api(p, opts); } catch (e) { return d; } };
  const toTs = v => (v == null || v === '' ? null : typeof v === 'number' ? (v > 1e12 ? v / 1000 : v) : (Date.parse(v) / 1000 || null));
  const W = () => window.W8 || {};
  const toast = (m, bad) => (window.W8 && W8.toast) ? W8.toast(m, bad) : console.log(m);
  const guess = v => (W().guessType ? W().guessType(v) : 'domain');
  const VERDICT_LABEL = { malicious: 'MALICIOUS', suspicious: 'SUSPICIOUS', likely_safe: 'LIKELY SAFE', unknown: 'UNKNOWN' };

  /* ---------- small renderers ---------- */
  const fmtVal = v => {
    if (v == null || v === '') return '<span class="muted">—</span>';
    if (Array.isArray(v)) return v.length ? v.map(x => typeof x === 'object' ? `<code>${E(JSON.stringify(x))}</code>` : `<span class="tag">${E(x)}</span>`).join(' ') : '<span class="muted">none</span>';
    if (typeof v === 'object') return `<code class="mono small">${E(JSON.stringify(v))}</code>`;
    if (typeof v === 'boolean') return v ? '<span class="pill ok">yes</span>' : '<span class="pill mute">no</span>';
    return E(v);
  };
  const kv = (obj, opts = {}) => {
    const ent = Object.entries(obj || {}).filter(([k, v]) => !(opts.skip || []).includes(k) && v !== undefined);
    if (!ent.length) return `<div class="empty">${E(opts.empty || 'No data')}</div>`;
    return `<div class="kv">${ent.map(([k, v]) => `<b>${E(k.replace(/_/g, ' '))}</b><span>${(opts.fmt && opts.fmt[k]) ? opts.fmt[k](v) : fmtVal(v)}</span>`).join('')}</div>`;
  };
  const panel = (title, body, cls = 'c12', sub = '') =>
    `<div class="panel ${cls}"><div class="panel-h">${title}${sub ? ` <span class="sub">${sub}</span>` : ''}</div><div class="panel-b">${body}</div></div>`;
  const entPivot = v => {
    const t = guess(v);
    return SOC.ent(t === 'email' ? 'user' : t === 'hash' ? 'user' : t, v);
  };
  const gauge = (node, score, name) => {
    if (!node) return;
    SOC.chart(node, {
      series: [{
        type: 'gauge', min: 0, max: 100, startAngle: 210, endAngle: -30, radius: '95%', center: ['50%', '58%'],
        axisLine: { lineStyle: { width: 14, color: [[0.3, '#22c55e'], [0.6, '#eab308'], [0.8, '#f97316'], [1, '#ef4444']] } },
        pointer: { width: 4, length: '60%', itemStyle: { color: '#d5dde8' } }, progress: { show: false },
        axisTick: { show: false }, splitLine: { length: 8, lineStyle: { color: '#0a0e14', width: 2 } },
        axisLabel: { color: '#7d8ca1', distance: 18, fontSize: 9 },
        title: { offsetCenter: [0, '72%'], color: '#7d8ca1', fontSize: 11 },
        detail: { valueAnimation: true, offsetCenter: [0, '38%'], fontSize: 26, fontWeight: 700, color: '#fff', formatter: '{value}' },
        data: [{ value: Math.max(0, Math.min(100, Math.round(score || 0))), name: name || 'risk score' }],
      }],
    });
  };
  const alertLink = r => r && Number.isFinite(+r.alert_id) && +r.alert_id > 0
    ? `<div class="banner bad" style="margin-top:8px">Alert <a href="#alerts?id=${+r.alert_id}">#${+r.alert_id}</a> was raised for this result — triage it in Alerts.</div>` : '';
  const verdictBanner = (v, score, extra = '') => {
    v = v || 'unknown';
    return `<div class="w8-banner ${E(v)}"><span style="font-size:18px">${v === 'malicious' ? '⛔' : v === 'suspicious' ? '⚠' : v === 'likely_safe' ? '✔' : '?'}
      ${E(VERDICT_LABEL[v] || v.toUpperCase())}</span><span class="small">${extra} score <b>${E(score ?? '—')}</b>/100</span></div>`;
  };
  const findingsHtml = fs => {
    fs = (fs || []).slice().sort((a, b) => sevNum(b.severity) - sevNum(a.severity));
    if (!fs.length) return '<div class="empty">No findings</div>';
    return fs.map(f => { const n = sevNum(f.severity);
      return `<div class="w8-find s${n}">${SOC.sevBadge(n)} <b>${E(f.title)}</b>${f.detail ? `<div class="small muted" style="margin-top:3px;word-break:break-word">${E(f.detail)}</div>` : ''}</div>`; }).join('');
  };
  const iocsHtml = iocs => {
    iocs = iocs || {};
    const groups = [['domains', 'domain'], ['ips', 'ip'], ['urls', 'url'], ['emails', 'user'], ['hashes', 'user']];
    const out = groups.filter(([k]) => (iocs[k] || []).length).map(([k, t]) =>
      `<div style="margin-bottom:6px"><div class="small muted" style="text-transform:uppercase">${k} (${iocs[k].length})</div>
       ${iocs[k].slice(0, 200).map(v => `<div class="mono small" style="word-break:break-all">${t === 'user' ? E(v) : SOC.ent(t, v)}</div>`).join('')}</div>`).join('');
    return out || '<div class="empty">No IOCs extracted</div>';
  };
  const ageDays = w => {
    if (!w) return null;
    if (w.age_days != null) return +w.age_days;
    let c = w.creation_date || w.created;
    if (Array.isArray(c)) c = c[0];
    const t = toTs(c); return t ? Math.floor((Date.now() / 1000 - t) / 86400) : null;
  };
  const whoisHtml = w => {
    if (!w || !Object.keys(w).length) return '<div class="empty">WHOIS not available</div>';
    if (w.error && Object.keys(w).length <= 2) return `<div class="empty">WHOIS failed: ${E(w.error)}</div>`;
    const age = ageDays(w);
    const ageH = age == null ? '' : `<div class="banner ${age < 30 ? 'bad' : age < 180 ? 'warn' : 'ok'}" style="margin-bottom:8px">
      Domain age: <b>${age} days</b>${age < 30 ? ' — very newly registered (common for phishing)' : age < 180 ? ' — relatively new' : ''}</div>`;
    return ageH + kv(w, { skip: ['raw', 'text'] });
  };
  const dnsHtml = d => {
    if (!d || (typeof d === 'object' && !Object.keys(d).length)) return '<div class="empty">No DNS records</div>';
    if (Array.isArray(d)) return d.map(r => `<div class="mono small">${E(typeof r === 'object' ? JSON.stringify(r) : r)}</div>`).join('');
    return `<table class="tbl"><thead><tr><th>Type</th><th>Records</th></tr></thead><tbody>${Object.entries(d).map(([k, v]) =>
      `<tr><td class="mono">${E(k)}</td><td class="wrap">${(Array.isArray(v) ? v : [v]).map(x => {
        const s = typeof x === 'object' ? JSON.stringify(x) : String(x);
        return `<div class="mono small">${/^(A|AAAA)$/i.test(k) ? SOC.ent('ip', s) : E(s)}</div>`; }).join('') || '<span class="muted">none</span>'}</td></tr>`).join('')}</tbody></table>`;
  };
  const tlsHtml = t => {
    if (!t || !Object.keys(t).length) return '<div class="empty">No TLS information</div>';
    const exp = toTs(t.not_after || t.notAfter || t.expires);
    let warn = '';
    if (t.error) warn = `<div class="banner bad" style="margin-bottom:8px">TLS error: ${E(t.error)}</div>`;
    else if (t.verified === false) warn = `<div class="banner bad" style="margin-bottom:8px">Certificate NOT trusted${t.verify_error ? ': ' + E(t.verify_error) : ''}</div>`;
    else if (exp && exp < Date.now() / 1000) warn = '<div class="banner bad" style="margin-bottom:8px">Certificate expired</div>';
    const nb = toTs(t.not_before || t.notBefore);
    if (nb && Date.now() / 1000 - nb < 7 * 86400) warn += '<div class="banner warn" style="margin-bottom:8px">Certificate issued less than 7 days ago</div>';
    return warn + kv(t, { skip: t.error ? [] : ['error'] });
  };
  const redirectsHtml = r => {
    if (!r || !r.length) return '<div class="empty">No redirects</div>';
    return `<ol style="margin:0;padding-left:18px">${r.map(x => {
      const u = typeof x === 'string' ? x : x.url || x.location || JSON.stringify(x);
      const code = typeof x === 'object' ? (x.status || x.code || '') : '';
      const err = typeof x === 'object' && x.error ? ` <span class="bad-t small">${E(x.error)}</span>` : '';
      return `<li class="mono small" style="word-break:break-all;margin-bottom:3px">${code ? `<span class="pill mute">${E(code)}</span> ` : ''}${/^https?:/i.test(u) ? SOC.ent('url', u) : E(u)}${err}</li>`; }).join('')}</ol>`;
  };

  /* ---------- recent ---------- */
  const recentGet = () => { try { return JSON.parse(localStorage.getItem(RKEY) || '[]'); } catch (e) { return []; } };
  const recentAdd = (type, value, verdict) => {
    try {
      const r = recentGet().filter(x => !(x.type === type && x.value === value));
      r.unshift({ type, value, verdict: verdict || '', ts: Date.now() / 1000 });
      localStorage.setItem(RKEY, JSON.stringify(r.slice(0, 15)));
    } catch (e) {}
    renderRecent();
  };
  function renderRecent() {
    const box = document.querySelector('#view .inv-recent'); if (!box) return;
    const r = recentGet();
    box.innerHTML = r.length ? `<span class="small muted">Recent:</span> ${r.map(x => x.type === 'email'
      ? `<span class="tag" title="${E(SOC.fmt.dt(x.ts))}">✉ ${E(x.value)}</span>`
      : `<a class="tag ${x.verdict === 'malicious' ? 'bad' : ''}" href="#investigate?type=${encodeURIComponent(x.type)}&value=${encodeURIComponent(x.value)}"
           title="${E(x.type)} · ${E(x.verdict || '')} · ${E(SOC.fmt.ago(x.ts))}">${E(x.value.length > 50 ? x.value.slice(0, 50) + '…' : x.value)}</a>`).join(' ')}
      <button class="ghost btn-sm inv-rclear">clear</button>` : '';
  }

  /* ---------- related events + alerts ---------- */
  function eventsTimeline(node, evs) {
    if (!node) return;
    if (!evs.length) { node.style.height = 'auto'; node.innerHTML = '<div class="empty">No related events</div>'; return; }
    const tmin = Math.min(...evs.map(e => e.ts)), tmax = Math.max(...evs.map(e => e.ts));
    const span = Math.max(tmax - tmin, 60);
    const step = span > 2 * 86400 ? 3600 : span > 6 * 3600 ? 900 : span > 3600 ? 300 : 60;
    const buckets = {};
    evs.forEach(e => { const b = Math.floor(e.ts / step) * step; const k = e.direction === 'in' ? 'in' : e.direction === 'out' ? 'out' : 'other';
      (buckets[b] = buckets[b] || { in: 0, out: 0, other: 0 })[k]++; });
    const keys = Object.keys(buckets).map(Number).sort((a, b) => a - b);
    const ser = (name, k, color) => ({ name, type: 'bar', stack: 'a', barMaxWidth: 14, itemStyle: { color }, data: keys.map(t => [t * 1000, buckets[t][k]]) });
    SOC.chart(node, {
      grid: { left: 36, right: 12, top: 28, bottom: 26 }, legend: { top: 0, textStyle: { color: '#9aa7b8' } }, tooltip: { trigger: 'axis' },
      xAxis: { type: 'time' }, yAxis: { type: 'value', minInterval: 1, splitLine: { lineStyle: { color: '#1e2a3a' } } },
      series: [ser('inbound', 'in', '#f97316'), ser('outbound', 'out', '#22d3ee'), ser('other', 'other', '#64748b')],
    });
  }
  const evTable = (evs, empty) => W().eventsTable ? W().eventsTable(evs, { empty, maxH: 420 }) : `<pre class="code">${E(JSON.stringify(evs, null, 2))}</pre>`;
  async function relatedAlerts(entity) {
    const al = await safe('/api/alerts?limit=1000', undefined, []);
    const v = String(entity).toLowerCase();
    return (al || []).filter(a => String(a.entity || '').toLowerCase() === v ||
      (String(a.entity || '').toLowerCase().endsWith('.' + v)) || String(a.title || '').toLowerCase().includes(v));
  }
  const alertsHtml = al => !al.length ? '<div class="empty">No alerts reference this entity</div>' :
    `<table class="tbl"><thead><tr><th>Sev</th><th>Title</th><th>Rule</th><th>Status</th><th>Last seen</th></tr></thead><tbody>${al.map(a =>
      `<tr class="click" data-alert="${a.id}"><td>${SOC.sevBadge(a.severity)}</td><td>${E(a.title)}</td><td class="mono">${E(a.rule)}</td>
       <td><span class="pill ${a.status === 'open' ? 'sev3' : 'mute'}">${E(a.status)}</span></td><td>${E(SOC.fmt.ago(a.updated || a.ts))}</td></tr>`).join('')}</tbody></table>`;

  /* ---------- result header (toolbar with copy/export) ---------- */
  const resultHead = (type, value) => `<div class="toolbar row" style="display:flex;gap:8px;align-items:center;margin-bottom:10px">
      <span class="pill acc">${E(type.toUpperCase())}</span><span class="mono" style="font-size:15px;word-break:break-all">${E(value)}</span>
      <span class="spacer" style="flex:1"></span>
      <button class="btn inv-copy">⧉ Copy IOCs</button><button class="btn inv-export">⇩ Export report (JSON)</button></div>`;

  function collectIocs(cur) {
    const s = { ips: new Set(), domains: new Set(), urls: new Set(), hashes: new Set(), emails: new Set() };
    const add = (k, v) => v && s[k].add(String(v));
    if (!cur) return s;
    if (cur.type === 'ip') add('ips', cur.value);
    if (cur.type === 'domain') add('domains', cur.value);
    if (cur.type === 'url') add('urls', cur.value);
    const r = cur.result || {};
    const io = r.iocs || {};
    ['ips', 'domains', 'urls', 'hashes', 'emails'].forEach(k => (io[k] || []).forEach(v => add(k, v)));
    if (r.registrable) add('domains', r.registrable);
    (r.urls || []).forEach(u => add('urls', typeof u === 'string' ? u : u.url));
    (r.attachments || []).forEach(a => add('hashes', a.sha256));
    return s;
  }
  function copyText(t) {
    const fallback = () => { const ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); toast('IOCs copied'); } catch (e) { toast('Copy failed', true); } ta.remove(); };
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(t).then(() => toast('IOCs copied'), fallback);
    else fallback();
  }

  /* ---------- analyzers ---------- */
  /* A3-17: a PTR (reverse DNS) query reaches the IP owner's — possibly the attacker's — DNS server, so it is an explicit
     opt-in (rdns=0 by default, also on link navigation / reload). Results list every outside party contacted. */
  async function doIp(out, ip, tok, online, rdns) {
    out.innerHTML = resultHead('ip', ip) + `<div class="muted"><span class="w8-spin"></span>Looking up ${E(ip)}…</div>`;
    const qs = new URLSearchParams(); if (online) qs.set('online', '1'); if (!rdns) qs.set('rdns', '0');
    const [intel, evs, settings, al] = await Promise.all([
      safe('/api/intel/ip/' + encodeURIComponent(ip) + (String(qs) ? '?' + qs : ''), undefined, null),
      safe('/api/events?ip=' + encodeURIComponent(ip) + '&noise=1&limit=1000', undefined, []),
      safe('/api/settings', undefined, {}),
      relatedAlerts(ip),
    ]);
    if (tok !== st.token) return;
    const i = intel || {};
    st.cur = { type: 'ip', value: ip, result: i, related_events: (evs || []).length, related_alerts: al };
    const bl = i.blocklists || [];
    const keys = (settings && settings.api_keys) || {};
    const anyKey = Object.values(keys).some(Boolean);
    const onlineBox = settings && settings.online_lookups
      ? `<button class="btn primary inv-online" ${online ? 'disabled' : ''}>${online ? '✓ Online reputation included' : '☁ Online reputation lookup'}</button>
         <div class="small muted" style="margin-top:4px">${anyKey ? 'Uses: ' + Object.entries(keys).filter(([, v]) => v).map(([k]) => k).join(', ') : 'No API keys set — only ASN/org lookups will run.'} Sends this IP to third parties.</div>`
      : `<div class="banner small">Online reputation (AbuseIPDB / VirusTotal) is <b>disabled</b>. Enable "online lookups" and add API keys in <a href="#settings">Settings</a>.</div>`;
    const contacted = intel && i.sources && Array.isArray(i.sources.contacted) ? i.sources.contacted : null;
    const contactHtml = `<div class="inv-contacted small" style="margin-top:8px"><b>Outside sources contacted by this lookup:</b> ${
      !intel ? '<span class="muted">unknown (intel API unavailable)</span>'
      : contacted == null ? '<span class="muted">not reported by the intel API</span>'
      : contacted.length ? contacted.map(c => `<span class="tag warn">${E(typeof c === 'object' && c ? JSON.stringify(c) : c)}</span>`).join(' ')
      : '<span class="pill ok">none</span> <span class="muted">— offline blocklists / local cache only</span>'}</div>`;
    const rdnsBox = rdns
      ? `<div class="small muted" style="margin-top:6px">Reverse DNS (PTR) was requested for this lookup.</div>`
      : `<div style="margin-top:6px"><button class="btn inv-rdns" title="Sends a PTR query for this IP through your system resolver">⇄ Reverse DNS lookup (PTR)</button>
         <span class="small muted">${i.is_private ? 'Off by default: asks your local resolver for this LAN address.'
           : "Off by default: the PTR query reaches the IP owner's DNS server, which can tell an attacker someone looked them up."}</span></div>`;
    const srcs = Object.entries(i.sources || {}).filter(([k]) => k !== 'contacted').filter(([, v]) => v != null && v !== '' && !(Array.isArray(v) && !v.length) && !(typeof v === 'object' && !Object.keys(v).length));
    const verdict = (i.score || 0) >= 70 || bl.length ? 'malicious' : (i.score || 0) >= 30 ? 'suspicious' : i.is_private ? 'unknown' : 'likely_safe';
    out.innerHTML = resultHead('ip', ip) + `
      ${intel ? '' : '<div class="banner warn" style="margin-bottom:10px">Intel API unavailable — showing local events only.</div>'}
      <div class="grid">
        <div class="panel c4"><div class="panel-h">Risk score</div><div class="panel-b"><div class="chart inv-gauge"></div>
          ${bl.length ? `<div class="banner bad small">Listed on ${bl.length} blocklist(s)</div>` : i.is_private ? '<div class="banner small">Private / local address</div>' : '<div class="banner ok small">Not on any loaded blocklist</div>'}</div></div>
        ${panel('Intel', kv({ ip: i.ip || ip, country: i.country, rdns: i.rdns || (rdns ? i.rdns : 'not looked up'), asn: i.asn, org: i.org, private: i.is_private,
            blocklists: bl, tags: i.tags }, { fmt: { blocklists: v => v && v.length ? v.map(b => `<span class="tag bad">${E(b)}</span>`).join(' ') : '<span class="muted">none</span>' } })
            + rdnsBox + `<div style="margin-top:8px">${onlineBox}</div>` + contactHtml, 'c8')}
        ${srcs.length ? panel('Reputation sources', srcs.map(([k, v]) =>
            `<div style="margin-bottom:8px"><div class="small muted" style="text-transform:uppercase">${E(k)}</div>${typeof v === 'object' && v ? kv(v) : fmtVal(v)}</div>`).join(''), 'c12') : ''}
        ${panel('Related alerts', alertsHtml(al), 'c12', String(al.length))}
        ${panel('Activity timeline', '<div class="chart inv-tl"></div>', 'c12', `${(evs || []).length} events incl. noise`)}
        <div class="panel c12"><div class="panel-h">Related events</div><div class="panel-b flush">${evTable(evs || [], 'No events involve this IP')}</div></div>
      </div>`;
    gauge(out.querySelector('.inv-gauge'), i.score, 'risk score');
    eventsTimeline(out.querySelector('.inv-tl'), evs || []);
    const ob = out.querySelector('.inv-online');
    if (ob) ob.onclick = () => { disposeCharts(out); doIp(out, ip, ++st.token, true, rdns); };
    const rb = out.querySelector('.inv-rdns');
    if (rb) rb.onclick = () => { disposeCharts(out); doIp(out, ip, ++st.token, online, true); };
    recentAdd('ip', ip, verdict);
  }

  /* Strip query string + fragment (may carry victim-unique tokens) before any request that reaches the target. */
  const stripUrl = v => { try { const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : 'http://' + v); u.search = ''; u.hash = ''; return u.toString(); } catch (e) { return v.split(/[?#]/)[0]; } };
  const VRANK = { unknown: 0, likely_safe: 1, suspicious: 2, malicious: 3 };
  /* Merge offline findings into a deep result (deep may have analysed the stripped URL). */
  function mergeDeep(deep, off) {
    if (!off) return deep;
    const seen = new Set((deep.findings || []).map(f => f.title));
    const findings = [...(deep.findings || []), ...(off.findings || []).filter(f => !seen.has(f.title))];
    const verdict = (VRANK[off.verdict] || 0) > (VRANK[deep.verdict] || 0) ? off.verdict : deep.verdict;
    return { ...deep, findings, verdict, score: Math.max(deep.score || 0, off.score || 0), iocs: deep.iocs || off.iocs };
  }
  /* deep=false (default): offline analysis only — NOTHING is sent to the target or to WHOIS/DNS.
     deep runs only from the explicit "Run deep checks" button (never from a link, reload or Back). */
  async function doDomain(out, type, value, tok, deepOpts) {
    const deep = !!deepOpts;
    let host = value;
    if (type === 'url') { try { host = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : 'http://' + value).hostname; } catch (e) {} }
    out.innerHTML = resultHead(type, value) + `<div class="panel"><div class="panel-b"><span class="w8-spin"></span>
      ${deep ? `Running deep checks on ${E(host)} — WHOIS, DNS, TLS and redirect checks can take several seconds…` : `Analyzing ${E(value)} offline…`}</div></div>`;
    let phishErr = '';
    const target = deep && type === 'url' && !deepOpts.keepQuery ? stripUrl(value) : value;
    const [res, intel, evs] = await Promise.all([
      SOC.api('/api/phish/analyze', { method: 'POST', body: { target, deep } }).catch(e => { phishErr = e.message; return null; }),
      safe('/api/intel/domain/' + encodeURIComponent(host), undefined, null),
      safe('/api/events?domain=' + encodeURIComponent(host.replace(/^www\./, '')) + '&noise=1&limit=1000', undefined, []),
    ]);
    if (tok !== st.token) return;
    // fetched after the analysis so an alert raised by this very analysis is included
    // A3-02: pivot on the attacker indicator (entity), not the wrapper/redirector's registrable domain (e.g. google.com)
    const al = await relatedAlerts((res && (res.entity || res.registrable)) || host);
    if (tok !== st.token) return;
    const r = deep && res ? mergeDeep(res, deepOpts.offline) : (res || {});
    const ranDeep = !!(res && (res.deep || deep));
    st.cur = { type, value, deep: ranDeep, deep_target: ranDeep ? target : null, result: r, intel, related_events: (evs || []).length, related_alerts: al };
    const verdict = r.verdict || ((intel && (intel.blocklists || []).length) ? 'malicious' : 'unknown');
    const bl = (intel && intel.blocklists) || [];
    const brand = r.brand_match ? (typeof r.brand_match === 'object' ? (r.brand_match.brand || r.brand_match.name || JSON.stringify(r.brand_match)) : r.brand_match) : '';
    out.innerHTML = resultHead(type, value) + `
      ${res ? '' : `<div class="banner warn" style="margin-bottom:10px">Phishing analyzer unavailable (${E(phishErr)}). Showing intel and local events only.</div>`}
      ${verdictBanner(verdict, r.score ?? (intel && intel.score), (r.entity && r.entity !== host ? `attacker: <b class="mono">${E(r.entity)}</b>${r.via ? ` <span class="inv-via">via ${E(r.via)}</span>` : ''} · ` : r.via ? `<span class="inv-via">via ${E(r.via)}</span> · ` : '') +
          (brand ? `brand impersonation: <b>${E(brand)}</b> ·` : ''))}
      ${alertLink(r)}
      <div class="grid" style="margin-top:12px">
        <div class="panel c4"><div class="panel-h">Phishing score</div><div class="panel-b"><div class="chart inv-gauge"></div>
          ${kv({ host, ...(r.entity && r.entity !== r.registrable ? { entity: r.entity } : {}), ...(r.via ? { via: r.via } : {}), registrable: r.registrable, type: r.type || type, blocklists: bl, tags: intel && intel.tags },
               { fmt: { host: v => SOC.ent('domain', v), entity: v => SOC.ent(guess(v) === 'ip' ? 'ip' : 'domain', v), via: v => `<span class="mono">${E(v)}</span> <span class="muted small">(redirector)</span>`, registrable: v => v ? SOC.ent('domain', v) : '—',
                        blocklists: v => v && v.length ? v.map(b => `<span class="tag bad">${E(b)}</span>`).join(' ') : '<span class="muted">none</span>' } })}</div></div>
        ${panel('Findings', findingsHtml(r.findings), 'c8', `${(r.findings || []).length} · sorted by severity`)}
        ${ranDeep ? `
        <div class="panel c12"><div class="panel-b small muted">Deep checks were run against <span class="mono">${E(target)}</span> — WHOIS, DNS, a TLS handshake and HTTP HEAD requests contacted the target's infrastructure.</div></div>
        ${panel('WHOIS', whoisHtml(r.whois), 'c6')}
        ${panel('DNS records', dnsHtml(r.dns), 'c6')}
        ${panel('TLS certificate', tlsHtml(r.tls), 'c6')}
        ${panel('Redirect chain', redirectsHtml(r.redirects), 'c6')}` : res ? `
        <div class="panel c12"><div class="panel-h">Deep checks <span class="sub">not run — this analysis was fully offline</span></div><div class="panel-b">
          <div class="banner warn small" style="margin-bottom:8px"><b>Opsec warning:</b> deep checks <b>contact the suspect's infrastructure</b>:
            a WHOIS query for <span class="mono">${E(r.registrable || host)}</span>, DNS lookups (A/AAAA/MX/NS/TXT) through your resolver,
            a TLS handshake to <span class="mono">${E(host)}:443</span> and HTTP HEAD requests${type === 'url' ? ` to <span class="mono">${E(stripUrl(value))}</span>` : ` to <span class="mono">https://${E(host)}/</span>`}
            (following up to 5 redirects). The attacker can see your IP address and that this indicator is being examined.</div>
          ${type === 'url' && stripUrl(value) !== value ? `<label class="chk w8-switch small" style="margin-bottom:8px"><input type="checkbox" class="inv-keepq">
            also send the query string / fragment (may contain a victim-unique tracking token — leave off unless needed)</label><br>` : ''}
          <button class="btn danger inv-deep">⚠ Run deep checks (contacts the target)</button>
          <span class="small muted" style="margin-left:8px">WHOIS age, DNS records, TLS certificate and redirect chain.</span></div></div>` : ''}
        ${panel('Indicators of compromise', iocsHtml(r.iocs), 'c6', 'click to pivot')}
        ${panel('Related alerts', alertsHtml(al), 'c6', String(al.length))}
        ${panel('Local DNS / traffic activity', '<div class="chart sm inv-tl"></div>', 'c12', `${(evs || []).length} events for ${E(host)}`)}
        <div class="panel c12"><div class="panel-h">Related events</div><div class="panel-b flush">${evTable(evs || [], 'This host was never seen in local DNS/traffic')}</div></div>
        <div class="panel c12"><details class="panel-b"><summary class="muted small">Raw analyzer output</summary><pre class="code">${E(JSON.stringify(r, null, 2))}</pre></details></div>
      </div>`;
    gauge(out.querySelector('.inv-gauge'), r.score ?? (intel && intel.score) ?? 0, 'phish score');
    eventsTimeline(out.querySelector('.inv-tl'), evs || []);
    const db = out.querySelector('.inv-deep');
    if (db) db.onclick = () => {
      const kq = out.querySelector('.inv-keepq'); const keepQuery = !!(kq && kq.checked);
      const sent = type === 'url' && !keepQuery ? stripUrl(value) : type === 'url' ? value : 'https://' + host + '/';
      if (!confirm(`Run deep checks? This CONTACTS THE TARGET's infrastructure:\n\n• WHOIS query for ${r.registrable || host}\n• DNS queries for ${host}\n` +
                   `• TLS connection to ${host}:443\n• HTTP HEAD request(s) to ${sent} (up to 5 redirects)\n\nThe attacker may see your IP and learn the indicator is being investigated.`)) return;
      disposeCharts(out); doDomain(out, type, value, ++st.token, { keepQuery, offline: res });
    };
    recentAdd(type, value, verdict);
  }

  /* email analysis (used for .eml upload and mailbox messages) — returns HTML only (no charts) */
  function emailHtml(r) {
    r = r || {};
    const h = r.headers || r.email || r.message || {};
    const auth = r.auth || r.authentication || r.auth_results || h.auth || {};
    const urls = r.urls || (r.iocs && r.iocs.urls && r.iocs.urls.map(u => ({ url: u }))) || [];
    const atts = r.attachments || [];
    const risky = a => (a.risk || 0) >= 3 || a.risky || a.dangerous || a.suspicious;
    const authPill = v => { const s = String(typeof v === 'object' && v ? (v.result || v.status || JSON.stringify(v)) : v ?? 'not present').toLowerCase();
      return `<span class="pill ${s.startsWith('pass') ? 'ok' : /fail|none|softfail|neutral|permerror|temperror/.test(s) ? 'sev3' : 'mute'}">${E(s)}</span>`; };
    const authRaw = typeof auth === 'object' && auth && typeof auth.raw === 'string' ? auth.raw : '';
    const authEntries = typeof auth === 'object' && auth ? Object.entries(auth).filter(([k]) => k !== 'raw') : [];
    const authTbl = authEntries.length
      ? `<div class="kv">${authEntries.map(([k, v]) => `<b>${E(k.toUpperCase())}</b><span>${authPill(v)}${typeof v === 'object' && v && v.detail ? ` <span class="small muted">${E(v.detail)}</span>` : ''}</span>`).join('')}</div>`
        + (authRaw ? `<details><summary class="small muted">Authentication-Results header</summary><pre class="code">${E(authRaw)}</pre></details>` : '')
      : typeof auth === 'string' ? `<pre class="code">${E(auth)}</pre>` : '<div class="empty">No authentication results</div>';
    const urlTbl = !urls.length ? '<div class="empty">No URLs in message</div>' :
      `<table class="tbl"><thead><tr><th>Verdict</th><th>Score</th><th>URL</th><th>Text / note</th></tr></thead><tbody>${urls.map(u => {
        u = typeof u === 'string' ? { url: u } : u; const v = u.verdict || 'unknown';
        return `<tr class="${v === 'malicious' ? 'bad' : v === 'suspicious' ? 'warn' : ''}"><td><span class="verdict-${E(v)}"><b>${E(VERDICT_LABEL[v] || v)}</b></span></td>
          <td class="num">${E(u.score ?? '')}</td><td class="mono trunc" style="max-width:420px" title="${E(u.url)}">${SOC.ent('url', u.url)}</td>
          <td class="small wrap">${E(u.text || u.display || u.reason || (u.findings || []).map(f => f.title).join('; ') || '')}</td></tr>`; }).join('')}</tbody></table>`;
    const attTbl = !atts.length ? '<div class="empty">No attachments</div>' :
      `<table class="tbl"><thead><tr><th>File</th><th>Type</th><th>Size</th><th>SHA-256</th><th>Risk</th></tr></thead><tbody>${atts.map(a =>
        `<tr class="${risky(a) ? 'bad' : (a.risk || 0) >= 2 ? 'warn' : ''}"><td class="mono">${E(a.filename || a.name || '(unnamed)')}</td>
         <td class="mono small">${E(a.content_type || a.type || '')}</td><td class="num">${a.size != null ? E(SOC.fmt.bytes(a.size)) : ''}</td>
         <td class="mono small" style="word-break:break-all;white-space:normal">${E(a.sha256 || '')}</td>
         <td class="wrap">${a.risk != null ? SOC.sevBadge(Math.max(0, Math.min(4, a.risk | 0))) : risky(a) ? '<span class="pill sev4">risky type</span>' : ''}
           ${(a.reasons || []).length ? `<div class="small muted">${a.reasons.map(E).join('; ')}</div>` : ''}</td></tr>`).join('')}</tbody></table>`;
    const hdrSkip = ['received', 'raw', 'auth', 'body'];
    const received = h.received || r.received || [];
    return {
      banner: verdictBanner(r.verdict, r.score, r.brand_match ? `brand: <b>${E(typeof r.brand_match === 'object' ? (r.brand_match.brand || r.brand_match.name) : r.brand_match)}</b> ·` : ''),
      headers: kv(h, { skip: hdrSkip, fmt: { from: v => E(v), reply_to: v => E(v), return_path: v => E(v) } }) +
        (received.length ? `<details><summary class="small muted">Received chain (${received.length} hops, origin first)</summary>
          <table class="tbl"><thead><tr><th>#</th><th>From</th><th>By</th><th>IP</th><th>Date</th></tr></thead><tbody>${received.map((x, i) => typeof x === 'object' && x
            ? `<tr><td class="muted">${i + 1}</td><td class="mono wrap">${E(x.from || '')}</td><td class="mono wrap">${E(x.by || '')}</td>
               <td>${x.ip ? SOC.ent('ip', x.ip) : ''}</td><td class="small">${E(x.date || '')}</td></tr>`
            : `<tr><td class="muted">${i + 1}</td><td colspan="4" class="mono wrap">${E(x)}</td></tr>`).join('')}</tbody></table></details>` : ''),
      auth: authTbl, findings: findingsHtml(r.findings), urls: urlTbl, atts: attTbl, iocs: iocsHtml(r.iocs), count: { urls: urls.length, atts: atts.length },
    };
  }

  async function doEml(out, file, tok) {
    out.innerHTML = resultHead('email', file.name) + `<div class="panel"><div class="panel-b"><span class="w8-spin"></span>Analyzing ${E(file.name)} (${E(SOC.fmt.bytes(file.size))})…</div></div>`;
    const fd = new FormData(); fd.append('eml', file, file.name);
    let r = null, err = '';
    try { r = await SOC.api('/api/phish/analyze', { method: 'POST', body: fd }); } catch (e) { err = e.message; }
    if (tok !== st.token) return;
    if (!r) { out.innerHTML = resultHead('email', file.name) + `<div class="banner bad">Email analysis failed: ${E(err)}</div>`; return; }
    st.cur = { type: 'email', value: file.name, result: r };
    const x = emailHtml(r);
    out.innerHTML = resultHead('email', file.name) + x.banner + alertLink(r) + `<div class="grid" style="margin-top:12px">
      ${panel('Header analysis', x.headers, 'c7')}
      ${panel('Authentication (SPF / DKIM / DMARC)', x.auth, 'c5')}
      ${panel('Findings', x.findings, 'c12', 'sorted by severity')}
      <div class="panel c12"><div class="panel-h">URLs <span class="sub">${x.count.urls}</span></div><div class="panel-b flush">${x.urls}</div></div>
      <div class="panel c12"><div class="panel-h">Attachments <span class="sub">${x.count.atts}</span></div><div class="panel-b flush">${x.atts}</div></div>
      ${panel('Indicators of compromise', x.iocs, 'c12', 'click to pivot')}
      <div class="panel c12"><details class="panel-b"><summary class="muted small">Raw analyzer output</summary><pre class="code">${E(JSON.stringify(r, null, 2))}</pre></details></div>
    </div>`;
    recentAdd('email', file.name, r.verdict);
  }

  async function doSearch(out, type, value, tok) {
    out.innerHTML = resultHead(type, value) + '<div class="muted"><span class="w8-spin"></span>Searching events…</div>';
    const [evs, al, logins] = await Promise.all([
      safe('/api/events?q=' + encodeURIComponent(value) + '&noise=1&limit=1000', undefined, []),
      relatedAlerts(value),
      type === 'user' ? safe('/api/logins/recent?limit=500&noise=1&user=' + encodeURIComponent(value), undefined, []) : Promise.resolve([]),
    ]);
    if (tok !== st.token) return;
    const lg = (Array.isArray(logins) ? logins : (logins && logins.events) || []).filter(e => e.user === value);
    const all = [...(evs || [])]; const seen = new Set(all.map(e => e.id)); lg.forEach(e => !seen.has(e.id) && all.push(e));
    all.sort((a, b) => b.ts - a.ts);
    st.cur = { type, value, result: { events: all.length }, related_alerts: al };
    const failed = all.filter(e => /failed/.test(e.kind || '')).length;
    const succ = all.filter(e => /success|session_open/.test(e.kind || '')).length;
    const ips = [...new Set(all.map(e => e.src_ip).filter(Boolean))];
    out.innerHTML = resultHead(type, value) + `<div class="grid">
      ${type === 'user' ? panel('User summary', kv({ events: all.length, successful_logins: succ, failed_logins: failed,
          sudo: all.filter(e => e.kind === 'sudo').length, source_ips: ips }, { fmt: { source_ips: v => v.length ? v.map(i => SOC.ent('ip', i)).join(' ') : '<span class="muted">local only</span>' } }), 'c4') : ''}
      ${panel('Related alerts', alertsHtml(al), type === 'user' ? 'c8' : 'c12', String(al.length))}
      ${panel('Activity timeline', '<div class="chart sm inv-tl"></div>', 'c12')}
      <div class="panel c12"><div class="panel-h">Matching events <span class="sub">${all.length}</span></div><div class="panel-b flush">${evTable(all, 'No events match')}</div></div>
    </div>`;
    eventsTimeline(out.querySelector('.inv-tl'), all);
    recentAdd(type, value, '');
  }

  const disposeCharts = n => (SOC.x && SOC.x.disposeCharts) ? SOC.x.disposeCharts(n) : null;
  function run(el, type, value, file) {
    const out = el.querySelector('.inv-out'); if (!out) return;
    disposeCharts(out);
    const tok = ++st.token;
    st.cur = null;
    if (file) return doEml(out, file, tok);
    value = String(value || '').trim(); if (!value) return;
    type = type || guess(value);
    if (type === 'email') type = 'user';
    if (type === 'ip') return doIp(out, value, tok, false, false);
    if (type === 'domain' || type === 'url') return doDomain(out, type, value, tok);
    return doSearch(out, type, value, tok);
  }

  /* ---------- inbox tab ---------- */
  async function loadInbox(el) {
    const box = el.querySelector('.inv-inbox'); if (!box) return;
    const [stt, msgs] = await Promise.all([
      safe('/api/mailbox/status', undefined, null),
      safe('/api/mailbox/messages' + (st.inboxVerdict ? '?verdict=' + encodeURIComponent(st.inboxVerdict) : ''), undefined, null),
    ]);
    if (!el.querySelector('.inv-inbox .inb-list')) return;
    const s = stt || {};
    const list = Array.isArray(msgs) ? msgs : (msgs && (msgs.messages || msgs.items)) || [];
    const rel = t => { const d = Math.round(t - Date.now() / 1000); return d > 0 ? 'in ' + (d < 90 ? d + 's' : Math.round(d / 60) + 'm') : SOC.fmt.ago(t); };
    const when = v => v ? `${E(SOC.fmt.dt(toTs(v)))} <span class="muted">(${E(rel(toTs(v)))})</span>` : '<span class="muted">never</span>';
    const folders = Array.isArray(s.folders) ? s.folders : [];
    const profiles = Array.isArray(s.profiles) ? s.profiles : [];
    box.querySelector('.inb-status').innerHTML = !stt ? '<div class="banner warn">Mailbox module unavailable.</div>' :
      (s.last_error ? `<div class="banner bad small">${E(s.last_error)}</div>` : '') +
      (!profiles.length ? '<div class="banner warn small">No Thunderbird profile found. Set <code>thunderbird_profile</code> in data/config.json if it lives elsewhere.</div>' : '') +
      kv({ state: s.running ? 'scanning…' : 'idle', last_scan: s.last_scan, next_scan: s.next_scan,
           profiles: profiles.map(p => p.name || p.path), folders: folders.length },
         { fmt: { last_scan: when, next_scan: when, state: v => `<span class="pill ${s.running ? 'acc' : 'mute'}">${E(v)}</span>` } }) +
      (folders.length ? `<details><summary class="small muted">Scanned folders (${folders.length})</summary><table class="tbl"><thead><tr><th>Folder</th><th>Type</th><th class="num">Size</th><th>Scanned</th></tr></thead><tbody>
        ${folders.map(f => `<tr><td class="mono" title="${E(f.path)}">${E(f.folder || f.path)}</td><td class="small">${E(f.type || '')}</td>
          <td class="num">${f.size != null ? E(SOC.fmt.bytes(f.size)) : ''}</td><td class="small">${f.last_scanned ? E(SOC.fmt.ago(f.last_scanned)) : '—'}</td></tr>`).join('')}</tbody></table></details>` : '');
    const sc = s.counts || null;
    const cnt = sc || { malicious: 0, suspicious: 0, likely_safe: 0 }; if (!sc) list.forEach(m => cnt[m.verdict] = (cnt[m.verdict] || 0) + 1);
    box.querySelector('.inb-counts').innerHTML = ['malicious', 'suspicious', 'likely_safe'].map(v =>
      `<span class="pill ${v === 'malicious' ? 'sev4' : v === 'suspicious' ? 'sev3' : 'ok'}">${VERDICT_LABEL[v]} ${cnt[v] || 0}</span>`).join(' ');
    box.querySelector('.inb-list').innerHTML = !list.length ? `<div class="empty">${msgs === null ? 'Messages API unavailable' : 'No scanned messages yet — click “Scan now”.'}</div>` :
      `<div class="w8-tblwrap" style="max-height:600px"><table class="tbl w8-click"><thead><tr><th>Verdict</th><th class="num">Score</th><th>From</th><th>Subject</th><th>Date</th><th>Folder</th></tr></thead><tbody>
      ${list.map(m => { const v = m.verdict || 'unknown'; const t = toTs(m.date_ts || m.ts || m.date);
        return `<tr class="click ${v === 'malicious' ? 'bad' : v === 'suspicious' ? 'warn' : ''}" data-mid="${E(m.id)}">
        <td><b class="verdict-${E(v)}">${E(VERDICT_LABEL[v] || v)}</b></td><td class="num">${E(m.score ?? '')}</td>
        <td class="trunc mono" style="max-width:260px" title="${E(m.from || m.sender)}">${E(m.from || m.sender || '')}</td>
        <td class="trunc" style="max-width:420px" title="${E(m.subject)}">${E(m.subject || '(no subject)')}</td>
        <td class="small">${t ? E(SOC.fmt.dt(t)) : E(m.date || '')}</td><td class="small muted">${E(m.folder || '')}</td></tr>`; }).join('')}</tbody></table></div>`;
  }
  async function openMessage(id) {
    SOC.openDrawer('<div class="muted"><span class="w8-spin"></span>Loading message…</div>');
    const m = await safe('/api/mailbox/message/' + encodeURIComponent(id), undefined, null);
    if (!m) { SOC.openDrawer('<div class="empty">Message could not be loaded</div>'); return; }
    const r = m.analysis || m.result || m;
    const x = emailHtml(r);
    SOC.openDrawer(`<h3>${E(m.subject || (r.headers || {}).subject || '(no subject)')}</h3>
      <div class="small muted mono" style="margin-bottom:8px">${E(m.from || (r.headers || {}).from || '')}</div>
      ${x.banner}
      <div class="w8-sec"><h4>Findings</h4>${x.findings}</div>
      <div class="w8-sec"><h4>Authentication</h4>${x.auth}</div>
      <div class="w8-sec"><h4>Headers</h4>${x.headers}</div>
      <div class="w8-sec"><h4>URLs (${x.count.urls})</h4><div class="w8-tblwrap">${x.urls}</div></div>
      <div class="w8-sec"><h4>Attachments (${x.count.atts})</h4><div class="w8-tblwrap">${x.atts}</div></div>
      <div class="w8-sec"><h4>IOCs</h4>${x.iocs}</div>`);
  }

  /* ---------- layout ---------- */
  function layout(el) {
    el.innerHTML = `
      <div class="tabs inv-tabs"><button data-tab="analyze">⌕ Analyze</button><button data-tab="inbox">✉ Inbox (Thunderbird)</button></div>
      <div class="inv-pane-analyze">
        <div class="panel" style="margin-bottom:12px"><div class="panel-b">
          <form class="inv-form" style="display:flex;gap:8px;align-items:center">
            <input class="inv-q mono" type="text" style="flex:1;font-size:15px;padding:10px 12px" autocomplete="off" spellcheck="false"
              placeholder="Paste an IP, domain, URL, username or hash…  (or drop an .eml file below)">
            <select class="inv-type" title="Type (auto-detected)"><option value="">auto</option><option value="ip">IP</option>
              <option value="domain">domain</option><option value="url">URL</option><option value="user">user</option><option value="hash">hash / text</option></select>
            <button class="btn primary" type="submit" style="padding:10px 18px">Analyze</button>
          </form>
          <div class="small muted inv-detected" style="margin:4px 2px 8px;min-height:16px"></div>
          <div class="w8-drop inv-drop">Drop a suspicious <b>.eml</b> email here, or <label style="color:#22d3ee;cursor:pointer;text-decoration:underline">browse
            <input type="file" class="inv-file" accept=".eml,message/rfc822,.msg,.txt" style="display:none"></label>
            <div class="small">Headers, SPF/DKIM/DMARC, links and attachments are analyzed locally.</div></div>
          <div class="inv-recent" style="margin-top:8px"></div>
        </div></div>
        <div class="inv-out"><div class="empty"><div class="big" style="font-size:30px">⌕</div>Enter an indicator above, or click any IP / domain / user link anywhere in SENTINEL to pivot here.</div></div>
      </div>
      <div class="inv-pane-inbox inv-inbox" style="display:none">
        <div class="grid">
          <div class="panel c4"><div class="panel-h">Mailbox status <span class="tools"><button class="btn primary btn-sm inb-scan">⟳ Scan now</button></span></div>
            <div class="panel-b"><div class="inb-status"></div><div class="inb-counts" style="margin-top:8px"></div>
            <div class="small muted" style="margin-top:8px">Reads your local Thunderbird profile read-only. Nothing is sent anywhere.</div></div></div>
          <div class="panel c8"><div class="panel-h">Scanned messages
              <span class="tools"><select class="inb-verdict"><option value="">all verdicts</option><option value="flagged">flagged (susp.+mal.)</option><option value="malicious">malicious</option>
                <option value="suspicious">suspicious</option><option value="likely_safe">likely safe</option></select></span></div>
            <div class="panel-b flush inb-list"></div></div>
        </div>
      </div>`;
    const q = el.querySelector('.inv-q'), ty = el.querySelector('.inv-type'), det = el.querySelector('.inv-detected');
    const showDet = () => { const v = q.value.trim(); det.textContent = v ? `Detected type: ${ty.value || guess(v)}` : ''; };
    q.addEventListener('input', showDet);
    el.querySelector('.inv-form').addEventListener('submit', ev => {
      ev.preventDefault(); const v = q.value.trim(); if (!v) return;
      let t = ty.value || guess(v); if (t === 'email') t = 'user';
      const target = '#investigate?' + new URLSearchParams({ type: t, value: v });
      if (location.hash === target) run(el, t, v); else location.hash = target;
    });
    const drop = el.querySelector('.inv-drop'), fileIn = el.querySelector('.inv-file');
    const takeFile = f => { if (!f) return; run(el, null, null, f); };
    fileIn.addEventListener('change', () => { takeFile(fileIn.files[0]); fileIn.value = ''; });
    ['dragenter', 'dragover'].forEach(n => drop.addEventListener(n, e => { e.preventDefault(); drop.classList.add('over'); }));
    ['dragleave', 'drop'].forEach(n => drop.addEventListener(n, e => { e.preventDefault(); drop.classList.remove('over'); }));
    drop.addEventListener('drop', e => takeFile(e.dataTransfer && e.dataTransfer.files[0]));
    el.querySelector('.inv-tabs').addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b) setTab(el, b.dataset.tab); });
    if (el._invClick) el.removeEventListener('click', el._invClick);   // #view is shared by all views: never stack listeners
    el._invClick = e => {
      if (!el.querySelector('.inv-out')) return;
      if (e.target.closest('.inv-rclear')) { localStorage.removeItem(RKEY); renderRecent(); return; }
      if (e.target.closest('.inv-copy')) {
        const s = collectIocs(st.cur);
        const txt = Object.entries(s).filter(([, v]) => v.size).map(([k, v]) => `# ${k}\n${[...v].join('\n')}`).join('\n\n');
        if (txt) copyText(txt); else toast('No IOCs to copy', true);
        return;
      }
      if (e.target.closest('.inv-export')) {
        if (!st.cur) return toast('Nothing to export yet', true);
        const iocs = Object.fromEntries(Object.entries(collectIocs(st.cur)).map(([k, v]) => [k, [...v]]));
        const rep = { tool: 'SENTINEL local SOC', generated: new Date().toISOString(), ...st.cur, iocs };
        const blob = new Blob([JSON.stringify(rep, null, 2)], { type: 'application/json' });
        const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
        a.download = `sentinel-${st.cur.type}-${String(st.cur.value).replace(/[^a-z0-9._-]+/gi, '_').slice(0, 60)}-${Date.now()}.json`;
        document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
        return;
      }
      const ar = e.target.closest('tr[data-alert]');
      if (ar && !e.target.closest('a')) { if (W().openAlert) W8.openAlert(ar.dataset.alert); else SOC.go('alerts', { id: ar.dataset.alert }); return; }
      const mr = e.target.closest('tr[data-mid]');
      if (mr && !e.target.closest('a')) openMessage(mr.dataset.mid);
    };
    el.addEventListener('click', el._invClick);
    el.querySelector('.inb-scan').addEventListener('click', async ev => {
      const b = ev.target; b.disabled = true; const old = b.textContent; b.innerHTML = '<span class="w8-spin"></span>Scanning…';
      try { const r = await SOC.api('/api/mailbox/scan', { method: 'POST', body: { force: true } });
        toast(r && r.started ? 'Scan started in background' : r && r.running ? 'A scan is already running' : 'Scan requested');
      } catch (e) { toast('Scan failed: ' + e.message, true); }
      b.disabled = false; b.textContent = old; loadInbox(el);
      setTimeout(() => el.querySelector('.inv-inbox') && loadInbox(el), 4000);
    });
    const iv = el.querySelector('.inb-verdict'); iv.value = st.inboxVerdict;
    iv.addEventListener('change', () => { st.inboxVerdict = iv.value; loadInbox(el); });
    renderRecent();
  }
  function setTab(el, tab) {
    st.tab = tab;
    el.querySelectorAll('.inv-tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    el.querySelector('.inv-pane-analyze').style.display = tab === 'analyze' ? '' : 'none';
    el.querySelector('.inv-pane-inbox').style.display = tab === 'inbox' ? '' : 'none';
    if (tab === 'inbox') loadInbox(el);
  }

  SOC.registerView('investigate', {
    label: 'Investigate', icon: '⌕', order: 5,
    render(el, params) {
      if (W().injectStyle) W8.injectStyle();
      layout(el);
      let tab = params.tab || (params.value ? 'analyze' : st.tab);
      setTab(el, tab);
      if (params.value) {
        el.querySelector('.inv-q').value = params.value;
        if (params.type) { const sel = el.querySelector('.inv-type'); if ([...sel.options].some(o => o.value === params.type)) sel.value = params.type; }
        el.querySelector('.inv-detected').textContent = `Type: ${params.type || guess(params.value)}`;
        run(el, params.type, params.value);
      }
      const t = setInterval(() => { if (st.tab === 'inbox' && !document.hidden && el.querySelector('.inv-inbox')) loadInbox(el); }, 30000);
      return () => {
        clearInterval(t); st.token++; disposeCharts(el); SOC.closeDrawer();
        if (el._invClick) { el.removeEventListener('click', el._invClick); el._invClick = null; }
      };
    },
  });
})();

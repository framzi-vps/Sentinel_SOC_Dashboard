/* SENTINEL · Alerts triage queue (W8). View id 'alerts'. */
(() => {
  const E = s => SOC.esc(s);
  const STATUSES = ['open', 'investigating', 'resolved', 'closed', 'false_positive'];
  const STATUS_LABEL = { open: 'Open', investigating: 'Investigating', resolved: 'Resolved (true positive)', closed: 'Closed', false_positive: 'False positive' };
  /* persists across re-renders and navigation */
  const st = { status: 'active', minSev: 0, q: '', selected: null, alerts: [] };

  /* styles now live in static/css/app.css (w8-* classes); kept as no-op for callers */
  function injectStyle() {}
  window.W8 = window.W8 || {};
  W8.injectStyle = injectStyle;
  /* shared helpers (used by other W8 views too) */
  W8.guessType = v => {
    v = String(v || '').trim();
    if (/^(tcp|udp)6?\/\d{1,5}$/i.test(v) || /^port:\d+$/i.test(v)) return 'port';
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (/^[0-9a-f:]+$/i.test(v) && v.includes(':') && v.split(':').length > 2)) return 'ip';
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return 'url';
    if (/^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(v)) return 'email';
    if (/^(?=.{1,253}$)([a-z0-9_]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\.?$/i.test(v)) return 'domain';
    if (/^[a-z0-9_.-]+\.[a-z]{2,}\/\S*$/i.test(v)) return 'url';
    if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(v)) return 'hash';
    return 'user';
  };
  W8.mitre = (m, name) => {
    if (!m) return [];
    const arr = Array.isArray(m) ? m : typeof m === 'string' ? m.split(/[\/,\s]+/).filter(Boolean) : [m];
    return arr.map(x => typeof x === 'string' ? { id: x, name: arr.length === 1 ? name || '' : '' }
      : (x && { id: x.id || x.technique || '', name: x.name || x.tactic || '' })).filter(x => x && x.id);
  };
  W8.mitreHtml = (m, name) => W8.mitre(m, name).map(x => {
    const path = String(x.id).toUpperCase().split('.').map(encodeURIComponent).join('/');
    return `<a class="pill mono" target="_blank" rel="noopener noreferrer" href="https://attack.mitre.org/techniques/${path}/"
      title="Open ${E(x.id)} on attack.mitre.org">${E(x.id)}${x.name ? ' · ' + E(x.name) : ''}</a>`;
  }).join(' ');
  W8.entAuto = v => {
    if (!v) return '<span class="w8-muted">—</span>';
    const t = W8.guessType(v);
    return t === 'port' ? `<span class="mono">${E(v)}</span>` : SOC.ent(t === 'email' ? 'user' : t, v);
  };
  W8.eventsTable = (evs, opts = {}) => {
    if (!evs || !evs.length) return `<div class="empty">${E(opts.empty || 'No events')}</div>`;
    const rows = evs.map(e => `<tr${e.is_noise ? ' class="w8-muted"' : ''}>
      <td class="mono" title="${E(SOC.fmt.dt(e.ts))}">${E(SOC.fmt.dt(e.ts))}</td>
      <td>${SOC.sevBadge(e.severity)}</td><td>${E(e.source)}</td><td class="mono">${E(e.kind)}</td>
      <td>${e.direction ? `<span class="pill mute">${E(e.direction)}</span>` : ''}</td>
      <td class="mono">${e.src_ip ? SOC.ent('ip', e.src_ip) + (e.src_port ? ':' + E(e.src_port) : '') : ''}</td>
      <td class="mono">${e.dst_ip ? SOC.ent('ip', e.dst_ip) + (e.dst_port ? ':' + E(e.dst_port) : '') : ''}</td>
      <td>${e.domain ? SOC.ent('domain', e.domain) : ''}${e.user ? ' ' + SOC.ent('user', e.user) : ''}</td>
      <td class="mono">${E(e.process || '')}${e.pid ? ' <span class="w8-muted">[' + E(e.pid) + ']</span>' : ''}</td>
      <td>${E(e.summary || '')}${e.is_noise ? ' <span class="pill mute">noise</span>' : ''}</td></tr>`).join('');
    return `<div class="w8-tblwrap" style="max-height:${opts.maxH || 360}px"><table class="tbl"><thead><tr><th>Time</th><th>Sev</th><th>Source</th><th>Kind</th>
      <th>Dir</th><th>Src</th><th>Dst</th><th>Domain/User</th><th>Process</th><th>Summary</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  };
  /* SOC.api only reports "<status> <path>"; this variant surfaces the server's {"error": ...} text (A1-12: the
     allowlist API explains WHY a pattern is refused). Same headers/token as SOC.api. */
  W8.apiErr = async (path, opts = {}) => {
    const tok = (document.cookie.match(/(?:^|; )soc_token=([^;]+)/) || [])[1] || '';
    const o = { credentials: 'same-origin', ...opts, headers: { 'Content-Type': 'application/json', 'X-SOC-Token': decodeURIComponent(tok), ...(opts.headers || {}) } };
    if (o.body && typeof o.body !== 'string') o.body = JSON.stringify(o.body);
    const r = await fetch(path, o);
    let j = null; try { j = await r.json(); } catch (e) {}
    if (!r.ok) { const e = new Error((j && j.error) || `${r.status} ${path}`); e.status = r.status; throw e; }
    return j;
  };
  /* Allowlist blast-radius preview (A1-12): POST dry_run -> {matched_24h} or 400 {error}. */
  W8.allowPreview = async pattern => {
    try { const r = await W8.apiErr('/api/detect/allowlist', { method: 'POST', body: { pattern, dry_run: true } });
          return { ok: true, matched: r && typeof r.matched_24h === 'number' ? r.matched_24h : null }; }
    catch (e) { return { ok: false, error: e.message, status: e.status }; }
  };
  /* Mirror of phishing.brands.legit_domains() (A3-02): brand / globally-safe registrable domains that must never be
     pre-filled as an allowlist pattern (a wrapper like google.com/url?q=... is not the attacker). No API exposes the
     list yet; tests/test_w8_ui.py fails if this copy drifts from brands.py. */
  W8.LEGIT = new Set([
    '1e100.net','a2z.com','aaplimg.com','acceptance.interac.ca','acrobat.com','adobe.com','adobe.io','adobecc.com','adobelogin.com','adobesign.com',
    'aka.ms','akamai.net','akamaiedge.net','akamaihd.net','akamaized.net','amazon-adsystem.com','amazon.ca','amazon.co.uk','amazon.com','amazon.de',
    'amazon.dev','amazonalexa.com','amazonaws.com','amazonpay.com','amazontrust.com','amazonvideo.com','android.com','anthropic.com','apple-cloudkit.com','apple-dns.net',
    'apple.com','apple.news','appspot.com','aws.amazon.com','awsstatic.com','azure.com','azureedge.net','bankofamerica.com','binance.com','binance.us',
    'bing.com','blogger.com','bmo.com','bmoharris.com','bmoinvestorline.com','bnbstatic.com','bofa.com','brave.com','canada.ca','canadapost-postescanada.ca',
    'canadapost.ca','canonical.com','cb-cdn.com','cdn-apple.com','cdninstagram.com','cdnjs.com','chase.com','chasecdn.com','chrome.com','chromium.org',
    'cibc.com','cibconline.cibc.com','claude.ai','claude.com','claudeusercontent.com','cloud.microsoft','cloudflare-dns.com','cloudflare.com','cloudfront.net','coinbase.com',
    'consensys.io','consensys.net','cra-arc.gc.ca','db.tt','debian.org','dhl.ca','dhl.com','dhl.de','dhlparcel.com','digicert.com',
    'discord.com','discord.gg','discord.media','discordapp.com','discordapp.net','discordcdn.com','docusign.com','docusign.net','doubleclick.net','dropbox.com',
    'dropboxapi.com','dropboxstatic.com','dropboxusercontent.com','duckduckgo.com','edgekey.net','edgesuite.net','facebook.com','facebook.net','fastly.com','fastly.net',
    'fb.com','fbcdn.net','fbsbx.com','fedex.com','firebaseio.com','firefox.com','g.co','gc.ca','ggpht.com','github.com',
    'github.io','githubassets.com','githubusercontent.com','gitlab.com','globalsign.com','gmail.com','goo.gl','google-analytics.com','google.ca','google.co.uk',
    'google.com','google.dev','googleadservices.com','googleapis.com','googledomains.com','googlemail.com','googlesyndication.com','googletagmanager.com','googleusercontent.com','googlevideo.com',
    'gstatic.com','gvt1.com','gvt2.com','hotmail.com','icloud-content.com','icloud.com','instagram.com','interac.ca','irs.gov','itunes.com',
    'jpmorgan.com','jpmorganchase.com','jsdelivr.net','kernel.org','launchpad.net','lencr.org','letsencrypt.org','licdn.com','linkedin.com','linuxmint.com',
    'live.com','lnkd.in','me.com','media-amazon.com','messenger.com','meta.com','metamask.io','microsoft.com','microsoft365.com','microsoftonline.com',
    'microsoftstore.com','ml.com','mozgcp.net','mozilla.com','mozilla.net','mozilla.org','msauth.net','msedge.net','msftauth.net','msftconnecttest.com',
    'msn.com','mzstatic.com','netflix.com','netflix.net','nflxext.com','nflximg.net','nflxso.net','nflxvideo.net','nordaccount.com','nordcdn.com',
    'nordlayer.com','nordpass.com','nordsec.com','nordvpn.com','nordvpn.net','npmjs.com','npmjs.org','ocsp.digicert.com','office.com','office.net',
    'office365.com','onedrive.com','onmicrosoft.com','openai.com','outlook.com','payments.ca','paypal-community.com','paypal.ca','paypal.com','paypal.me',
    'paypalobjects.com','pki.goog','postescanada.ca','primevideo.com','proton.me','protonmail.com','pypi.org','python.org','pythonhosted.org','rbc.com',
    'rbcinvesting.com','rbcroyalbank.com','rbx.com','rbxcdn.com','redd.it','reddit.com','redditmedia.com','roblox.com','scdn.co','scotiabank.com',
    'scotiaitrade.com','scotiaonline.scotiabank.com','sectigo.com','sentry.io','sharepoint.com','simplii.com','skype.com','slack.com','snapcraft.io','spotify.com',
    'ssl-images-amazon.com','stackexchange.com','stackoverflow.com','steamcommunity.com','steamcontent.com','steamgames.com','steampowered.com','steamserver.net','steamstatic.com','stream.com',
    'td.com','tdameritrade.com','tdassets.com','tdbank.com','tdcanadatrust.com','team.com','thunderbird.net','twimg.com','twitch.tv','twitter.com',
    'typekit.net','ubuntu.com','unpkg.com','ups.com','usps.com','usps.gov','valvesoftware.com','visualstudio.com','wa.me','wellsfargo.com',
    'wf.com','whatsapp.com','whatsapp.net','wikimedia.org','wikipedia.org','windows.com','windows.net','withgoogle.com','x.com','xbox.com',
    'yahoo.com','youtube.com','ytimg.com','zoom.us',
  ]);
  W8.isLegit = h => {
    h = String(h || '').toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    if (!h) return false;
    const parts = h.split('.');
    for (let i = 0; i < parts.length - 1; i++) if (W8.LEGIT.has(parts.slice(i).join('.'))) return true;
    return false;
  };
  /* Per-rule next steps (A3-14). Source of truth: docs/RUNBOOK.md (not served by the app, so mirrored here;
     tests/test_w8_ui.py checks every rule in the runbook table and in detectors.rules.RULES has an entry). */
  W8.RUNBOOK = {
    ssh_bruteforce: ['Source IP, usernames tried, any later ssh_success', 'Block IP (sudo ufw deny from IP), disable password SSH, check `last`', 'SSH is not even installed / IP is your own device'],
    local_auth_bruteforce: ['Which user/service, time — were you at the keyboard?', 'Lock screen, change password, check the sudo log', 'You mistyped your password'],
    privilege_change: ['Which account/group changed and by whom', 'Revert (sudo deluser x, gpasswd -d), review the sudo log', 'You installed software that adds a group'],
    port_scan: ['Source IP intel, ports probed, any accepted connection', 'Firewall the source; check listeners', 'Internet scanners (Shodan/Censys) against a public IP'],
    blocklisted_ip: ['Which process, which feed, how much data', 'Kill the process, block the IP, scan the binary', 'Shared CDN/VPN IPs on noisy lists (low severity)'],
    blocklisted_domain: ['Which process, which feed, how much data', 'Kill the process, block the domain, scan the binary', 'Shared CDN/VPN hosts on noisy lists (low severity)'],
    new_listener: ['Process, exe path, parent, bind address', 'Kill it, remove the binary, check persistence (cron, systemd --user, ~/.config/autostart)', 'You started a dev server or test'],
    suspicious_port_outbound: ['Process and destination', 'Kill, block, investigate the binary', 'Admin tools to LAN devices'],
    beaconing: ['Process, interval, destination owner', 'Kill, block, check persistence', 'Sync clients / updaters (low severity for big providers)'],
    dga_like_domain: ['Which process resolved it; NXDOMAIN burst?', 'Find and remove the process', 'CDN hash-like hostnames'],
    phishing_domain: ['Findings list (why), how you reached it', "Don't enter credentials; if you did, change the password + enable 2FA", "Brand's own defensive domains"],
    phishing_analysis: ['Findings list (why), how you reached it; the entity is the attacker host, “via” is only the redirector', "Don't enter credentials; if you did, change the password + enable 2FA", "Brand's own defensive domains"],
    unusual_process_network: ['Exe in /tmp, /dev/shm or deleted', 'Kill, preserve the file for analysis, reboot-check persistence', 'Rare: some installers unpack to /tmp'],
    dns_tunnel: ['Which process sends the long/high-entropy queries, to which parent domain, how many', 'Kill the process, block the parent domain, check persistence', 'Some security / telemetry agents encode data in DNS'],
    bandwidth_spike: ['Which process was sending or receiving, and to which address (Network page)', 'Stop the process, block the destination, work out what data left', 'Backups, cloud sync, big downloads, video calls'],
    persistence: ['Which file changed, its owner and content, and whether a package update explains it', 'Remove the entry, stop what it starts, look for how it got there', 'You installed or configured software'],
    sniffer_flood: ['Event source, rate and whether it is spoofed LAN traffic', 'Find the noisy device; firewall it', 'A misbehaving LAN device or a scan of your network'],
  };
  W8.runbookHtml = rule => {
    const r = W8.RUNBOOK[rule];
    const steps = `<ol class="small" style="margin:0 0 6px;padding-left:18px"><li>Read the evidence</li><li>Check the timeline (what else happened ±5 min)</li>
      <li>Pivot on the entity (Investigate)</li><li>Decide: <b>Resolved</b> = real threat, handled · <b>Closed</b> = benign/expected · <b>False positive</b> = rule was wrong</li><li>Write a note saying why</li></ol>`;
    return (r ? `<dl class="w8-kv"><dt>Verify</dt><dd>${E(r[0])}</dd><dt>Contain if real</dt><dd>${E(r[1])}</dd><dt>Usually benign when</dt><dd>${E(r[2])}</dd></dl>`
      : `<div class="small muted">No rule-specific guidance for ${E(rule)} yet.</div>`) + steps +
      `<div class="small muted">Full runbook: <span class="mono">docs/RUNBOOK.md</span> in the SENTINEL folder.</div>`;
  };
  /* Append-only alert history (A3-14): [{ts, field:'status'|'notes', old, new}], oldest first. All values escaped;
     long notes are truncated with the full text in a <details>. */
  W8.historyHtml = h => {
    if (!Array.isArray(h) || !h.length) return '<div class="small muted">No changes recorded yet.</div>';
    const val = (field, v) => {
      if (v == null || v === '') return '<span class="w8-muted">—</span>';
      const t = String(v);
      if (field === 'status') return statusPill(t);
      if (t.length <= 80) return `<span class="w8-hval">${E(t)}</span>`;
      return `<details class="w8-hval" style="display:inline-block;max-width:100%"><summary>${E(t.slice(0, 80))}…</summary><pre class="w8-pre">${E(t)}</pre></details>`;
    };
    return `<table class="tbl w8-history"><tbody>${h.map(x => `<tr><td class="w8-small" title="${E(SOC.fmt.dt(x.ts))}">${E(SOC.fmt.dt(x.ts))}</td>
      <td class="mono w8-small">${E(x.field)}</td><td class="wrap">${val(x.field, x.old)} → ${val(x.field, x.new)}</td></tr>`).join('')}</tbody></table>`;
  };
  W8.pretty = o => { try { return JSON.stringify(o, null, 2); } catch (e) { return String(o); } };
  W8.toast = (msg, bad) => {
    const t = document.createElement('div');
    t.textContent = msg;
    t.style.cssText = `position:fixed;bottom:18px;right:18px;z-index:9999;padding:8px 14px;border-radius:6px;font-size:13px;
      background:${bad ? '#7f1d1d' : '#0f2f1f'};border:1px solid ${bad ? '#ef4444' : '#22c55e'};color:#e5e7eb`;
    document.body.appendChild(t); setTimeout(() => t.remove(), 2600);
  };

  const isActive = a => a.status === 'open' || a.status === 'investigating';
  function filtered() {
    const q = st.q.toLowerCase();
    return st.alerts.filter(a =>
      (st.status === 'all' || (st.status === 'active' ? isActive(a) : a.status === st.status)) &&
      (a.severity || 0) >= st.minSev &&
      (!q || [a.title, a.entity, a.rule, a.description, W8.mitre((a.data || {}).mitre).map(m => m.id).join(' ')]
        .some(x => String(x || '').toLowerCase().includes(q))));
  }
  function statusPill(s) {
    const cls = s === 'open' ? 'sev3' : s === 'investigating' ? 'sev2' : s === 'resolved' ? 'sev1' : s === 'false_positive' ? 'mute' : 'ok';
    return `<span class="pill ${cls}">${E(STATUS_LABEL[s] || s)}</span>`;
  }

  function renderCounts(el) {
    const c = { active: 0, all: st.alerts.length }; STATUSES.forEach(s => c[s] = 0);
    st.alerts.forEach(a => { c[a.status] = (c[a.status] || 0) + 1; if (isActive(a)) c.active++; });
    const keys = ['active', ...STATUSES, 'all'];
    const lab = { active: 'Active', all: 'All', ...STATUS_LABEL };
    el.querySelector('.w8-counts').innerHTML = keys.map(k =>
      `<span class="pill ${k === 'open' && c[k] ? 'sev3' : 'mute'} ${st.status === k ? 'sel' : ''}" data-st="${k}">${lab[k]} <b>${c[k] || 0}</b></span>`).join('');
    const sv = [0, 0, 0, 0, 0]; st.alerts.filter(isActive).forEach(a => sv[a.severity || 0]++);
    el.querySelector('.w8-kpis').innerHTML = [4, 3, 2, 1, 0].map(n =>
      `<div class="kpi click ${n >= 3 && sv[n] ? 'sev' + n : ''}" data-sev="${n}"><div class="v">${sv[n]}</div><div class="l">${SOC.SEV[n]}</div><div class="d">active alerts</div></div>`).join('');
  }

  function renderTable(el) {
    const rows = filtered();
    const tb = el.querySelector('.w8-atbl');
    if (!rows.length) {
      tb.innerHTML = `<div class="empty">${st.alerts.length ? 'No alerts match the current filters.' : 'No alerts yet — detections will appear here.'}</div>`;
      return;
    }
    tb.innerHTML = `<table class="tbl w8-click"><thead><tr><th>Sev</th><th>Title</th><th>Entity</th><th>Rule</th><th>MITRE</th>
      <th>Count</th><th>First seen</th><th>Last seen</th><th>Status</th></tr></thead><tbody>${rows.map(a => `
      <tr data-id="${a.id}" class="${st.selected == a.id ? 'sel' : ''}">
        <td>${SOC.sevBadge(a.severity)}</td><td>${E(a.title)}</td><td class="mono">${W8.entAuto(a.entity)}</td>
        <td class="mono w8-small">${E(a.rule)}</td>
        <td class="mono w8-small">${W8.mitre((a.data || {}).mitre).map(m => E(m.id)).join(', ')}</td>
        <td>${SOC.fmt.num(a.count || 1)}</td>
        <td class="w8-small" title="${E(SOC.fmt.dt(a.ts))}">${E(SOC.fmt.ago(a.ts))}</td>
        <td class="w8-small" title="${E(SOC.fmt.dt(a.updated || a.ts))}">${E(SOC.fmt.ago(a.updated || a.ts))}</td>
        <td>${statusPill(a.status)}</td></tr>`).join('')}</tbody></table>`;
  }

  async function load(el) {
    let err = '';
    try { const r = await SOC.api('/api/alerts?limit=1000'); st.alerts = Array.isArray(r) ? r : []; }
    catch (e) { err = 'Could not load alerts: ' + e.message; }
    if (!el.querySelector('.w8-atbl')) return;   // user navigated away while fetching
    el.querySelector('.w8-err').textContent = err;
    renderCounts(el); renderTable(el);
  }

  let openTok = 0;
  async function openAlert(id, el) {
    st.selected = id;
    if (el) el.querySelectorAll('tr[data-id]').forEach(tr => tr.classList.toggle('sel', tr.dataset.id == id));
    SOC.openDrawer(`<div class="w8-muted"><span class="w8-spin"></span>Loading alert #${E(id)}…</div>`);
    let a; const tok = ++openTok;
    try { a = await SOC.api('/api/alerts/' + encodeURIComponent(id)); }
    catch (e) { if (tok !== openTok) return; SOC.openDrawer(`<div class="empty">Alert #${E(id)} could not be loaded (${E(e.message)})</div>`); return; }
    if (tok !== openTok) return;   // a newer alert was opened meanwhile
    const d = a.data || {};
    const etype = d.entity_type || W8.guessType(a.entity);
    const invType = etype === 'email' ? 'user' : etype;
    const evs = a.events || [];
    /* What can actually suppress this alert (A3-07):
       - listener alerts -> listener baseline (/api/detect/baseline/listeners); botfilter port: matches REMOTE ports only
       - ip / domain / url host -> botfilter allowlist pattern
       - users, hashes, local ports -> nothing; say so instead of offering a dead-end allowlist */
    const lm = /^(tcp|udp)6?\/(\d{1,5})$/i.exec(String(a.entity || ''));
    const ev0 = (d.evidence || {});
    const listener = (a.rule === 'new_listener' || etype === 'port') && (lm || ev0.port)
      ? { proto: String((lm && lm[1]) || ev0.proto || 'tcp').toLowerCase().replace(/6$/, ''), port: +((lm && lm[2]) || ev0.port) } : null;
    /* Phishing alerts (A3-02): the entity is the attacker indicator (evidence.entity); "via" is only the redirector /
       wrapper (e.g. www.google.com) and must never become the allowlist pattern, nor may any brand / legit domain. */
    const phishing = /^phishing_/.test(a.rule || '');
    const via = phishing ? String(ev0.via || d.via || '') : '';
    const subject = phishing ? String(a.entity || ev0.entity || '') : String(a.entity || '');
    const subType = phishing ? W8.guessType(subject) : etype;
    let allowPat = '', legitBlocked = '';
    if (subType === 'ip' || subType === 'domain') allowPat = subject;
    else if (subType === 'url') { try { allowPat = new URL(subject).hostname; } catch (e) {} }
    const viaHost = via.toLowerCase().replace(/^www\./, '');
    if (allowPat && (W8.isLegit(allowPat) || (viaHost && (allowPat.toLowerCase() === viaHost || allowPat.toLowerCase().endsWith('.' + viaHost))))) {
      legitBlocked = allowPat; allowPat = '';
    }
    SOC.openDrawer(`
      <div class="w8-alert" data-id="${a.id}">
        <div class="w8-muted w8-small mono">ALERT #${a.id} · ${E(a.rule)}</div>
        <h2 style="margin:4px 0 8px">${SOC.sevBadge(a.severity)} ${E(a.title)}</h2>
        <dl class="w8-kv">
          <dt>Status</dt><dd>${statusPill(a.status)}</dd>
          <dt>Entity</dt><dd class="mono">${a.entity ? W8.entAuto(a.entity) + ` <span class="w8-muted">(${E(etype)})</span>` : '—'}${via ? ` <span class="w8-via w8-muted">via ${E(via)}</span>` : ''}</dd>
          <dt>Occurrences</dt><dd>${SOC.fmt.num(a.count || 1)}</dd>
          <dt>First seen</dt><dd>${E(SOC.fmt.dt(a.ts))} <span class="w8-muted">(${E(SOC.fmt.ago(a.ts))})</span></dd>
          <dt>Last seen</dt><dd>${E(SOC.fmt.dt(a.updated || a.ts))} <span class="w8-muted">(${E(SOC.fmt.ago(a.updated || a.ts))})</span></dd>
          ${W8.mitre(d.mitre).length ? `<dt>MITRE ATT&amp;CK</dt><dd>${W8.mitreHtml(d.mitre, d.mitre_name)}</dd>` : ''}
        </dl>
        <div class="w8-actions">
          ${a.entity && etype !== 'port' ? `<button class="btn primary" data-act="inv">⌕ Investigate ${E(etype)}</button>` : ''}
          <button class="btn" data-act="investigating" ${a.status === 'investigating' ? 'disabled' : ''}>Mark investigating</button>
          <button class="btn" data-act="resolved" ${a.status === 'resolved' ? 'disabled' : ''} title="Real threat, handled (true positive)">✓ Resolved</button>
          <button class="btn" data-act="closed" ${a.status === 'closed' ? 'disabled' : ''} title="Benign / expected">Close</button>
          <button class="btn danger" data-act="fp" ${a.status === 'false_positive' ? 'disabled' : ''}>False positive</button>
          ${a.status !== 'open' ? `<button class="btn" data-act="open">Reopen</button>` : ''}
          ${listener ? `<button class="btn" data-act="baseline" title="Add ${E(listener.proto + '/' + listener.port)} to the listener baseline">✓ Accept listener (baseline)</button>` : ''}
        </div>
        <div class="w8-fp" style="display:none;border:1px solid rgba(255,255,255,.1);border-radius:6px;padding:10px;margin-bottom:8px">
          <div style="margin-bottom:6px">Mark as <b>false positive</b>?</div>
          ${listener ? `<label class="w8-switch"><input type="checkbox" class="w8-fp-base" checked> also accept <span class="mono">${E(listener.proto + '/' + listener.port)}</span> into the listener baseline</label>
          <div class="small muted" style="margin:4px 0 0 22px">The new_listener rule stops alerting for this port (any process). Undo in Settings → Listener baseline.</div>`
          : allowPat ? `<label class="w8-switch"><input type="checkbox" class="w8-fp-allow"> also add to the allowlist</label>
          <div class="small muted" style="margin:4px 0 0 22px">Events matching an allowlisted IP / CIDR / domain glob are treated as background noise, so most rules stop alerting on them
            (blocklist and unusual-process rules still run). Pattern: <input type="text" class="w8-fp-pat mono" value="${E(allowPat)}" style="width:220px">
            <div class="w8-fp-prev" style="margin-top:4px"></div></div>`
          : legitBlocked ? `<div class="small muted w8-fp-legit"><span class="mono">${E(legitBlocked)}</span> is a well-known legitimate${via ? ' / redirector' : ''} domain, so it is not offered for the allowlist
            (that would silence it everywhere). The alert is closed as a false positive only.</div>`
          : a.entity ? `<div class="small muted">No automatic suppression exists for ${E(etype)} entities — the alert is closed as a false positive only; it can fire again.</div>` : ''}
          <div style="margin-top:6px"><button class="btn danger" data-act="fp-confirm">Confirm false positive</button>
          <button class="btn" data-act="fp-cancel">Cancel</button></div>
        </div>
        ${a.description ? `<div class="w8-sec"><h4>Description</h4><div>${E(a.description)}</div></div>` : ''}
        <div class="w8-sec w8-runbook"><h4>What to do</h4>${W8.runbookHtml(a.rule)}</div>
        <div class="w8-sec"><h4>Analyst notes</h4>
          <textarea class="w8-notes" rows="4" style="width:100%" placeholder="Findings, actions taken, ticket refs…">${E(a.notes || '')}</textarea>
          <div style="margin-top:4px"><button class="btn" data-act="notes">Save notes</button> <span class="w8-small w8-muted w8-notes-st"></span></div></div>
        <div class="w8-sec"><h4>History</h4><div class="w8-hist">${W8.historyHtml(a.history)}</div></div>
        <div class="w8-sec"><h4>Evidence</h4><pre class="w8-pre">${E(W8.pretty(d))}</pre></div>
        <div class="w8-sec"><h4>Related events (${evs.length})</h4>${W8.eventsTable(evs, { empty: 'No linked events', maxH: 400 })}</div>
      </div>`);
    const root = document.querySelector('#drawerbody .w8-alert');
    if (!root) return;
    const patch = async body => {
      try {
        const r = await W8.apiErr('/api/alerts/' + a.id, { method: 'PATCH', body });
        const hb = root.querySelector('.w8-hist'); if (hb && r && Array.isArray(r.history)) hb.innerHTML = W8.historyHtml(r.history);
        return true;
      } catch (e) {
        const ns = root.querySelector('.w8-notes-st'); if (ns && 'notes' in body) ns.textContent = 'not saved: ' + e.message;
        W8.toast('Update failed: ' + e.message, true); return false;
      }
    };
    const acceptListener = async () => {
      try {
        const r = await SOC.api('/api/detect/baseline/listeners', { method: 'POST', body: { port: listener.port, proto: listener.proto } });
        const ok = r && Array.isArray(r.ports) && r.ports.includes(`${listener.proto}/${listener.port}`);
        W8.toast(ok ? `${listener.proto}/${listener.port} accepted into listener baseline` : 'Baseline did not confirm the port', !ok);
        return ok;
      } catch (e) { W8.toast('Baseline update failed: ' + e.message, true); return false; }
    };
    const refreshAll = async () => {
      const v = document.querySelector('#view.view-alerts'); if (v) await load(v);
      if (document.querySelector(`#drawerbody .w8-alert[data-id="${a.id}"]`)) openAlert(a.id, v);
    };
    const prevBox = root.querySelector('.w8-fp-prev');
    let prevTok = 0;
    const preview = async () => {
      const box = prevBox, allow = root.querySelector('.w8-fp-allow'); if (!box) return;
      if (!allow || !allow.checked) { box.textContent = ''; return; }
      const pat = (root.querySelector('.w8-fp-pat').value || '').trim(); const t = ++prevTok;
      if (!pat) { box.textContent = 'Enter a pattern'; return; }
      if (W8.isLegit(pat)) { box.innerHTML = `<span class="bad-t">${E(pat)} is a well-known legitimate domain — allowlisting it would hide it everywhere.</span>`; return; }
      box.textContent = 'checking…';
      const r = await W8.allowPreview(pat); if (t !== prevTok) return;
      box.innerHTML = r.ok ? (r.matched == null ? '' : `Would have matched <b>${SOC.fmt.num(r.matched)}</b> event(s) in the last 24 h.`)
        : `<span class="bad-t">Refused: ${E(r.error)}</span>`;
    };
    if (prevBox) {
      root.querySelector('.w8-fp-allow').addEventListener('change', preview);
      let deb = null; root.querySelector('.w8-fp-pat').addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(preview, 300); });
    }
    root.addEventListener('click', async ev => {
      const b = ev.target.closest('[data-act]'); if (!b) return;
      const act = b.dataset.act;
      if (act === 'inv') { SOC.closeDrawer(); SOC.investigate(invType, a.entity); return; }
      if (act === 'fp') { root.querySelector('.w8-fp').style.display = ''; return; }
      if (act === 'fp-cancel') { root.querySelector('.w8-fp').style.display = 'none'; return; }
      if (act === 'notes') {
        if (await patch({ notes: root.querySelector('.w8-notes').value })) {
          root.querySelector('.w8-notes-st').textContent = 'saved ' + new Date().toLocaleTimeString();
        }
        return;
      }
      const notes = root.querySelector('.w8-notes').value;
      if (act === 'fp-confirm') {
        const allow = root.querySelector('.w8-fp-allow');
        if (allow && allow.checked) {
          const pat = ((root.querySelector('.w8-fp-pat') || {}).value || '').trim();
          if (!pat) { W8.toast('Enter an allowlist pattern or untick “also add to the allowlist”', true); return; }
          if (W8.isLegit(pat) && !confirm(`${pat} is a well-known legitimate domain.\nAllowlisting it hides ALL its traffic from most rules. Continue?`)) return;
          try {
            const r = await W8.apiErr('/api/detect/allowlist', { method: 'POST', body: { pattern: pat } });
            W8.toast(`${pat} added to allowlist` + (r && typeof r.matched_24h === 'number' ? ` (matched ${r.matched_24h} event(s) in 24 h)` : ''));
          } catch (e) {
            if (prevBox) prevBox.innerHTML = `<span class="bad-t">Refused: ${E(e.message)}</span>`;
            W8.toast('Allowlist add failed: ' + e.message, true); return;   // keep the dialog open so the pattern can be fixed
          }
        }
        const base = root.querySelector('.w8-fp-base');
        if (base && base.checked && listener && !(await acceptListener())) return;
        if (await patch({ status: 'false_positive', notes })) { W8.toast('Marked false positive'); refreshAll(); }
        return;
      }
      if (act === 'baseline') {
        if (!confirm(`Accept ${listener.proto}/${listener.port} as a known listener?\nThe new_listener rule will no longer alert for this port.`)) return;
        if (await acceptListener() && await patch({ status: 'closed', notes: notes || `Accepted ${listener.proto}/${listener.port} into listener baseline` })) refreshAll();
        return;
      }
      if (STATUSES.includes(act)) {
        if (await patch({ status: act, notes })) { W8.toast('Status → ' + STATUS_LABEL[act]); refreshAll(); }
      }
    });
  }
  W8.openAlert = openAlert;

  SOC.registerView('alerts', {
    label: 'Alerts', icon: '⚠', order: 3, refreshMs: 8000,
    async render(el, params, isRefresh) {
      injectStyle();
      if (!isRefresh || !el.querySelector('.w8-atbl')) {
        el.innerHTML = `
          <div class="kpis w8-kpis"></div>
          <div class="panel"><div class="panel-h">Triage queue <span class="w8-err sub" style="color:#ef4444"></span></div>
            <div class="panel-b"><div class="w8-bar">
              <div class="w8-counts"></div>
              <span style="flex:1"></span>
              <select class="w8-minsev" title="Minimum severity">
                ${SOC.SEV.map((s, i) => `<option value="${i}">≥ ${s}</option>`).join('')}</select>
              <input type="search" class="w8-q" placeholder="Filter title / entity / rule / MITRE…">
            </div>
            <div class="w8-atbl"></div></div>
          </div>`;
        const ms = el.querySelector('.w8-minsev'), q = el.querySelector('.w8-q');
        ms.value = String(st.minSev); q.value = st.q;
        ms.addEventListener('change', () => { st.minSev = +ms.value; renderTable(el); });
        q.addEventListener('input', () => { st.q = q.value; renderTable(el); });
        el.querySelector('.w8-counts').addEventListener('click', e => {
          const p = e.target.closest('[data-st]'); if (!p) return;
          st.status = p.dataset.st; renderCounts(el); renderTable(el);
        });
        el.querySelector('.w8-kpis').addEventListener('click', e => {
          const k = e.target.closest('[data-sev]'); if (!k) return;
          st.minSev = +k.dataset.sev; st.status = 'active'; ms.value = String(st.minSev); renderCounts(el); renderTable(el);
        });
        el.querySelector('.w8-atbl').addEventListener('click', e => {
          if (e.target.closest('a')) return;
          const tr = e.target.closest('tr[data-id]'); if (tr) openAlert(tr.dataset.id, el);
        });
        if (params.status) st.status = params.status;
        if (params.min_severity) { st.minSev = +params.min_severity || 0; ms.value = String(st.minSev); }
        await load(el);
        if (params.id && !isRefresh) openAlert(params.id, el);
        return () => SOC.closeDrawer();
      }
      await load(el);
    },
  });
})();

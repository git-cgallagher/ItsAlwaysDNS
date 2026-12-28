/* ItsAlwaysDNS dashboard. Plain JavaScript, no dependencies; embedded in the daemon binary.
 * Every /api call carries the bearer token the daemon substitutes into the page. */
'use strict';
(() => {
  // ================================================================ basics
  const TOKEN = (document.querySelector('meta[name="iad-token"]') || {}).content || '';
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const SVGNS = 'http://www.w3.org/2000/svg';

  /** Builds an element. Strings become text nodes, so untrusted data is never parsed as HTML. */
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    setAttrs(el, attrs);
    addKids(el, kids);
    return el;
  }
  function svg(tag, attrs, ...kids) {
    const el = document.createElementNS(SVGNS, tag);
    setAttrs(el, attrs);
    addKids(el, kids);
    return el;
  }
  function setAttrs(el, attrs) {
    if (!attrs) return;
    for (const k of Object.keys(attrs)) {
      const v = attrs[k];
      if (v == null || v === false) continue;
      if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (k === 'props') Object.assign(el, v);
      else el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  function addKids(el, kids) {
    for (const k of kids) {
      if (k == null || k === false || k === '') continue;
      if (Array.isArray(k)) addKids(el, k);
      else el.append(k instanceof Node ? k : String(k));
    }
  }

  const store = {
    get(key, dflt) {
      try {
        const v = localStorage.getItem('itsalwaysdns.' + key);
        return v == null ? dflt : JSON.parse(v);
      } catch (_) { return dflt; }
    },
    set(key, value) {
      try { localStorage.setItem('itsalwaysdns.' + key, JSON.stringify(value)); } catch (_) { /* storage unavailable */ }
    },
  };

  // ================================================================ formatting
  const numFmt = new Intl.NumberFormat();
  const fmtN = (n) => (n == null || Number.isNaN(n) ? '–' : numFmt.format(n));
  const pad = (n, w = 2) => String(n).padStart(w, '0');

  function fmtMs(v) {
    if (v == null || Number.isNaN(v)) return '–';
    if (v < 1) return v.toFixed(2) + ' ms';
    if (v < 10) return v.toFixed(1) + ' ms';
    if (v < 10000) return Math.round(v) + ' ms';
    return (v / 1000).toFixed(1) + ' s';
  }
  function ago(ts) {
    if (!ts) return 'never';
    const d = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (d < 3) return 'just now';
    if (d < 60) return d + ' s ago';
    if (d < 3600) return Math.floor(d / 60) + ' min ago';
    if (d < 86400) return Math.floor(d / 3600) + ' h ago';
    return Math.floor(d / 86400) + ' d ago';
  }
  function fmtUptime(sec) {
    sec = Math.max(0, Math.floor(sec));
    const d = Math.floor(sec / 86400), hr = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
    if (d) return `${d} d ${hr} h`;
    if (hr) return `${hr} h ${m} min`;
    if (m) return `${m} min ${s} s`;
    return `${s} s`;
  }
  function fmtLeft(ms) {
    const t = Math.max(0, Math.ceil(ms / 1000));
    const hr = Math.floor(t / 3600), m = Math.floor((t % 3600) / 60), s = t % 60;
    return hr ? `${hr}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
  }
  function clock(ts) {
    const d = new Date(ts);
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
  }
  const dateTime = (ts) => (ts ? new Date(ts).toLocaleString() : '–');
  const plural = (n, one, many) => `${fmtN(n)} ${n === 1 ? one : (many || one + 's')}`;

  /** A "12 s ago" label that the 1-second ticker keeps current. */
  const agoEl = (ts) => h('time', { 'data-ago': ts || 0, datetime: ts ? new Date(ts).toISOString() : null, title: ts ? dateTime(ts) : null }, ago(ts));

  // ================================================================ shared widgets
  const STATE_LABEL = { ok: 'OK', degraded: 'Degraded', down: 'Down', unknown: 'Unknown' };
  const stateCls = (st) => (STATE_LABEL[st] ? st : 'unknown');
  const shape = (cls, big) => h('span', { class: `shape ${cls}${big ? ' big' : ''}`, 'aria-hidden': 'true' });
  /** Status label: colour + shape + text, so colour is never the only signal. */
  function statusTag(state, label, title) {
    const c = stateCls(state);
    return h('span', { class: `tag st-${c}`, title }, shape(c), label || STATE_LABEL[c]);
  }

  const ACTION_LABEL = { forward: 'Forward', system: 'Bypass', bypass: 'Bypass', block: 'Block', answer: 'Answer', selftest: 'Self-test', error: 'Error' };
  function actionBadge(a) {
    const k = String(a || '').toLowerCase();
    const cls = k === 'system' ? 'bypass' : ACTION_LABEL[k] ? k : 'other';
    return h('span', { class: `badge act-${cls}` }, ACTION_LABEL[k] || a || '?');
  }
  const chip = (text, cls) => h('span', { class: 'chip' + (cls ? ' ' + cls : '') }, text);
  function chips(list, max, cls) {
    list = list || [];
    if (!list.length) return h('span', { class: 'na' }, '—');
    const box = h('div', { class: 'chips' });
    const shown = max && list.length > max + 1 ? list.slice(0, max) : list;
    shown.forEach((t) => box.append(chip(t, cls)));
    if (shown.length < list.length) {
      const rest = list.slice(shown.length);
      const more = h('button', { class: 'chip more', type: 'button', 'aria-label': `Show ${rest.length} more` }, `+${rest.length} more`);
      more.addEventListener('click', () => {
        box.tabIndex = -1;
        more.replaceWith(...rest.map((t) => chip(t, cls)));
        box.focus({ preventScroll: true });
      });
      box.append(more);
    }
    return box;
  }
  /** Yes/No with a glyph. Neutral by default; red/green only where "no" really is a failure. */
  function yesNo(v, judged) {
    if (v == null) return h('span', { class: 'na' }, '—');
    const cls = judged ? (v ? 'yes' : 'no') : v ? '' : 'na';
    return h('span', { class: cls || null }, h('span', { 'aria-hidden': 'true' }, v ? '✓ ' : judged ? '✗ ' : '– '), v ? 'Yes' : 'No');
  }
  const kv = (label, value) => (value == null || value === false ? null : [h('dt', null, label), h('dd', null, value)]);
  const cell = (label, content, cls) => h('td', { 'data-label': label, class: cls }, h('div', { class: 'cell' }, content));
  const dash = () => h('span', { class: 'na' }, '—');

  function callout(state, title, body) {
    return h('div', { class: `callout st-${state}`, role: state === 'down' ? 'alert' : null },
      shape(state === 'info' ? 'info' : state), h('div', { class: 'body' }, title && h('div', { class: 'title' }, title), body));
  }

  // ================================================================ banners + toasts
  function banner(id, kind, text, actions) {
    let el = document.getElementById('banner-' + id);
    const fresh = h('div', { class: `banner ${kind}`, id: 'banner-' + id, role: 'alert' },
      shape(kind === 'bad' ? 'down' : 'degraded'), h('span', { class: 'grow' }, text), actions || null);
    if (el) el.replaceWith(fresh); else $('#banners').append(fresh);
  }
  function removeBanner(id) {
    const el = document.getElementById('banner-' + id);
    if (el) el.remove();
  }

  function toast(msg, kind = 'ok', opts = {}) {
    const st = { ok: 'ok', info: 'unknown', warn: 'degraded', bad: 'down' }[kind] || 'unknown';
    const close = h('button', { class: 'btn icon', type: 'button', 'aria-label': 'Dismiss' }, '✕');
    const el = h('div', { class: `toast st-${st}` }, h('div', { class: 'msg' }, msg, opts.detail || null), close);
    const remove = () => el.remove();
    close.addEventListener('click', remove);
    $('#toasts').append(el);
    const ttl = opts.ttl != null ? opts.ttl : kind === 'bad' ? 12000 : 5000;
    if (ttl) setTimeout(remove, ttl);
    while ($('#toasts').children.length > 4) $('#toasts').firstElementChild.remove();
  }
  const listDetail = (items) => (items && items.length ? h('ul', null, items.map((w) => h('li', null, w))) : null);

  // ================================================================ API
  const S = {
    view: 'overview',
    status: null, statusAt: 0,
    servers: null, pools: null, rules: null, net: null,
    browsers: null, browsersErr: null, browserSel: null,
    doctor: null, doctorAt: 0, doctorBusy: false,
    checking: new Set(), checkingAll: false,
    offline: false, authFailed: false,
  };

  class ApiError extends Error {
    constructor(message, status, data) { super(message); this.status = status; this.data = data; }
  }

  // Kept in memory only, so it is gone when the page closes.
  let adminToken = '';
  let adminPrompt = null;

  /** Asks for the admin token; resolves to true once one was entered, false when cancelled. */
  function askAdminToken(rejected) {
    if (adminPrompt) return adminPrompt;
    const dlg = $('#adlg');
    const input = $('#adlg-token');
    const win = S.status && S.status.platform === 'windows';
    input.value = '';
    $('#adlg-cmd').textContent = (win ? '' : 'sudo ') + 'itsalwaysdns admin-token';
    $('#adlg-where').textContent = win ? 'an elevated (Run as administrator) terminal' : 'a terminal';
    $('#adlg-error').hidden = !rejected;
    dlg.returnValue = '';
    adminPrompt = new Promise((resolve) => {
      dlg.addEventListener('close', () => {
        adminPrompt = null;
        const ok = dlg.returnValue === 'ok' && !!input.value.trim();
        if (ok) adminToken = input.value.trim();
        input.value = '';
        resolve(ok);
      }, { once: true });
    });
    dlg.showModal();
    input.focus();
    return adminPrompt;
  }

  async function api(method, path, body) {
    for (;;) {
      const used = adminToken;
      try {
        return await request(method, path, body);
      } catch (e) {
        if (!(e.status === 403 && e.data && e.data.admin_required)) throw e;
        if (used && used === adminToken) adminToken = '';
        if (!adminToken && !(await askAdminToken(!!used))) throw new ApiError('Not changed: administrator access is needed.', 403);
      }
    }
  }

  async function request(method, path, body) {
    const opts = { method, headers: { Authorization: 'Bearer ' + TOKEN }, cache: 'no-store' };
    if (adminToken) opts.headers['X-ItsAlwaysDNS-Admin'] = adminToken;
    if (body !== undefined) {
      if (typeof body === 'string') {
        opts.headers['Content-Type'] = 'text/plain; charset=utf-8';
        opts.body = body;
      } else {
        opts.headers['Content-Type'] = 'application/json';
        opts.body = JSON.stringify(body);
      }
    }
    let res;
    try {
      res = await fetch('/api' + path, opts);
    } catch (e) {
      setOffline(true);
      throw new ApiError("Can't reach the ItsAlwaysDNS daemon", 0);
    }
    setOffline(false);
    if (res.status === 401) {
      onAuthFailed();
      throw new ApiError('The API token was rejected; reload the page', 401);
    }
    const text = await res.text();
    let data = null;
    if (text) {
      try { data = JSON.parse(text); } catch (_) { data = text; }
    }
    if (!res.ok) {
      const msg = (data && data.error) || (typeof data === 'string' && data) || `HTTP ${res.status} ${res.statusText}`;
      throw new ApiError(msg, res.status, data);
    }
    return data;
  }

  function onAuthFailed() {
    if (S.authFailed) return;
    S.authFailed = true;
    banner('auth', 'bad',
      'The daemon rejected this page\'s API token (HTTP 401). It has probably restarted with a new token: reload the page.',
      h('button', { class: 'btn', type: 'button', onclick: () => location.reload() }, 'Reload page'));
    renderHeader();
  }

  function setOffline(on) {
    if (on === S.offline) return;
    S.offline = on;
    if (on) banner('offline', 'warn', `Can't reach the ItsAlwaysDNS daemon at ${location.host}. Is it running? Retrying…`);
    else removeBanner('offline');
    renderHeader();
    renderHero();
  }

  /** Runs an action with the button showing a busy state; errors become toasts. */
  async function busy(btn, fn) {
    if (btn && !setBusy(btn, true)) return undefined;
    try {
      return await fn();
    } catch (e) {
      if (e && e.status !== 401) toast(e.message || String(e), 'bad', { detail: e.data && e.data.error && e.data.error.includes('\n') ? h('pre', null, e.data.error) : null });
      return undefined;
    } finally {
      if (btn) setBusy(btn, false);
    }
  }
  /** Marks a button busy without `disabled`, which would drop keyboard focus. Returns false if already busy. */
  function setBusy(btn, on) {
    if (on) {
      if (btn._busy) return false;
      btn._busy = true;
      btn.setAttribute('aria-disabled', 'true');
      btn.setAttribute('aria-busy', 'true');
    } else {
      btn._busy = false;
      btn.removeAttribute('aria-disabled');
      btn.removeAttribute('aria-busy');
    }
    return true;
  }

  // ================================================================ keyed DOM updates (no jank while polling)
  /** Updates `container`'s children to match `items`, re-rendering only items whose signature changed
   *  and keeping keyboard focus on the equivalent element (by data-fk) when a focused item is replaced. */
  function reconcile(container, items, keyFn, sigFn, render) {
    const old = new Map();
    for (const el of Array.from(container.children)) {
      if (el._key != null) old.set(el._key, el); else el.remove();
    }
    const active = document.activeElement;
    let refocus = null;
    let prev = null;
    items.forEach((item, i) => {
      const key = String(keyFn(item, i));
      const sig = sigFn(item, i);
      let el = old.get(key);
      if (el) old.delete(key);
      if (!el || el._sig !== sig) {
        const fresh = render(item, i);
        fresh._key = key;
        fresh._sig = sig;
        if (el) {
          if (active && el.contains(active) && active.dataset && active.dataset.fk) refocus = active.dataset.fk;
          el.replaceWith(fresh);
        }
        el = fresh;
      }
      const want = prev ? prev.nextSibling : container.firstChild;
      if (want !== el) container.insertBefore(el, want);
      prev = el;
    });
    for (const el of old.values()) el.remove();
    if (refocus) {
      const t = $$('[data-fk]', container).find((e) => e.dataset.fk === refocus);
      if (t && !t.disabled) t.focus({ preventScroll: true });
    }
  }
  /** Replaces a container's content only when the signature changes. */
  function swap(container, sig, render) {
    if (container._sig === sig) return;
    container._sig = sig;
    const active = document.activeElement;
    const fk = active && container.contains(active) && active.dataset ? active.dataset.fk : null;
    container.replaceChildren(...[].concat(render()).flat(Infinity).filter((x) => x != null && x !== false && x !== ''));
    if (fk) {
      const t = $$('[data-fk]', container).find((e) => e.dataset.fk === fk);
      if (t) t.focus({ preventScroll: true });
    }
  }

  // ================================================================ views / tabs
  const VIEWS = ['overview', 'servers', 'rules', 'log', 'config', 'network', 'browsers', 'doctor'];
  const onShow = {};

  function showView(v, opts = {}) {
    if (!VIEWS.includes(v)) v = 'overview';
    const changed = S.view !== v;
    S.view = v;
    for (const t of $$('#tabs [role="tab"]')) {
      const on = t.dataset.view === v;
      t.setAttribute('aria-selected', on ? 'true' : 'false');
      t.tabIndex = on ? 0 : -1;
      if (on && opts.scrollTab) t.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
    for (const id of VIEWS) $('#view-' + id).hidden = id !== v;
    store.set('view', v);
    if (location.hash !== '#' + v) {
      try { history.replaceState(null, '', '#' + v); } catch (_) { /* file:// etc. */ }
    }
    if (changed || opts.force) {
      if (!opts.keepScroll) window.scrollTo(0, 0);
      if (onShow[v]) onShow[v](opts);
      for (const p of pollers) if (p.view === v) p.last = 0;
      tick();
    }
  }

  function initTabs() {
    const tabs = $('#tabs');
    tabs.addEventListener('click', (e) => {
      const t = e.target.closest('[role="tab"]');
      if (t) showView(t.dataset.view);
    });
    tabs.addEventListener('keydown', (e) => {
      const list = $$('[role="tab"]', tabs);
      const i = list.indexOf(document.activeElement);
      if (i < 0) return;
      let j = null;
      if (e.key === 'ArrowDown' || e.key === 'ArrowRight') j = (i + 1) % list.length;
      else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') j = (i - 1 + list.length) % list.length;
      else if (e.key === 'Home') j = 0;
      else if (e.key === 'End') j = list.length - 1;
      if (j == null) return;
      e.preventDefault();
      list[j].focus();
      showView(list[j].dataset.view, { scrollTab: true });
    });
    const mq = window.matchMedia('(max-width: 860px)');
    const orient = () => tabs.setAttribute('aria-orientation', mq.matches ? 'horizontal' : 'vertical');
    orient();
    if (mq.addEventListener) mq.addEventListener('change', orient);

    // Deep links (#servers, #doctor, ...) win over the remembered tab, on load and on hashchange.
    window.addEventListener('hashchange', () => routeFromHash(true));
  }

  function routeFromHash(fromEvent) {
    let v = '';
    try { v = decodeURIComponent(location.hash.replace(/^#/, '')).toLowerCase(); } catch (_) { return false; }
    if (!VIEWS.includes(v)) return false;
    showView(v, { scrollTab: true, force: fromEvent && v === S.view });
    if (v === 'doctor') runDoctor();
    return true;
  }

  // ================================================================ polling
  const pollers = [
    { name: 'status', every: 3000, fn: () => loadStatus() },
    { name: 'servers', every: 5000, fn: () => loadServers() },
    { name: 'pools', every: 5000, view: 'servers', fn: () => loadPools() },
    { name: 'rules', every: 10000, view: 'rules', fn: () => loadRules() },
    { name: 'log', every: 1000, view: 'log', fn: () => pollLog() },
    { name: 'network', every: 15000, view: 'network', fn: () => loadNetwork() },
  ];
  for (const p of pollers) { p.last = 0; p.busy = false; }

  /** Runs due pollers. Polling pauses while the tab is hidden, except for the initial load (`force`). */
  function tick(force) {
    if (S.authFailed || (document.hidden && force !== true)) return;
    const now = Date.now();
    for (const p of pollers) {
      if (p.busy || (p.view && p.view !== S.view)) continue;
      // While the daemon is unreachable, only the status poll keeps probing (and more slowly).
      if (S.offline && p.name !== 'status') continue;
      const every = S.offline ? 4000 : p.every;
      if (now - p.last < every) continue;
      p.busy = true;
      p.last = now;
      Promise.resolve()
        .then(p.fn)
        .catch((e) => { if (!(e instanceof ApiError)) console.error(p.name, e); })
        .finally(() => { p.busy = false; p.last = Date.now(); });
    }
  }

  async function loadStatus() {
    const st = await api('GET', '/status');
    const prevPaused = S.status && S.status.interception && S.status.interception.paused;
    S.status = st;
    S.statusAt = Date.now();
    renderHeader();
    renderOverview();
    if (prevPaused != null && prevPaused !== !!(st.interception && st.interception.paused)) loadServers().catch(() => {});
  }
  async function loadServers() {
    S.servers = await api('GET', '/servers');
    renderServers();
  }
  async function loadPools() {
    S.pools = await api('GET', '/pools');
    renderPools();
  }
  async function loadRules() {
    S.rules = await api('GET', '/rules');
    renderRules();
  }
  async function loadNetwork() {
    S.net = await api('GET', '/network');
    renderNetwork();
  }

  // ================================================================ header + overall status
  function problemsOf(st) {
    const ic = st.interception || {};
    const out = [];
    if (ic.selftest_ok === false) out.push('Self-test failed' + (ic.selftest_detail ? `: ${ic.selftest_detail}` : ''));
    for (const l of ic.layers || []) if (!l.active) out.push(`${l.name} is not active` + (l.detail ? `: ${l.detail}` : ''));
    return out;
  }
  function overall() {
    const st = S.status;
    if (S.authFailed) return { cls: 'unknown', label: 'Not authorized' };
    if (S.offline) return { cls: 'unknown', label: 'Offline' };
    if (!st) return { cls: 'unknown', label: 'Connecting…' };
    if (st.state) {
      // The daemon's own verdict (ok | degraded | problem | paused) with its reasons.
      const problems = st.state_reasons || [];
      if (st.state === 'paused') return { cls: 'paused', label: 'Paused' };
      if (st.state === 'problem') return { cls: 'down', label: 'Problem', problems };
      if (st.state === 'degraded') return { cls: 'degraded', label: 'Degraded', problems };
      return { cls: 'ok', label: 'Routing' };
    }
    // Older daemons without `state`: infer it.
    const ic = st.interception || {};
    if (ic.paused) return { cls: 'paused', label: 'Paused' };
    const problems = problemsOf(st);
    if (problems.length) return { cls: 'down', label: 'Problem', problems };
    return { cls: 'ok', label: 'Routing' };
  }

  function renderHeader() {
    const o = overall();
    const pill = $('#pill');
    pill.className = `pill st-${o.cls}`;
    pill.firstElementChild.className = `shape ${o.cls}`;
    $('#pill-label').textContent = o.label;
    pill.setAttribute('aria-label', `Status: ${o.label}`);
    const st = S.status;
    $('#version').textContent = st ? `v${st.version}` : '';
    document.title = `${o.label} · ItsAlwaysDNS`;
    updateCountdowns();
    renderNavBadges();
  }

  function pauseInfo() {
    const ic = (S.status && S.status.interception) || {};
    return { paused: !!ic.paused, until: ic.paused_until_ms || null };
  }

  function updateCountdowns() {
    const { paused, until } = pauseInfo();
    const cd = $('#pause-countdown');
    if (paused && !S.offline && !S.authFailed) {
      cd.hidden = false;
      cd.textContent = until ? `resumes in ${fmtLeft(until - Date.now())}` : 'until resumed';
    } else {
      cd.hidden = true;
    }
    for (const el of $$('[data-until]')) {
      const t = 'in ' + fmtLeft(Number(el.dataset.until) - Date.now());
      if (el.textContent !== t) el.textContent = t;
    }
  }

  function renderNavBadges() {
    const b = $('#badge-servers');
    const list = S.servers || [];
    const down = list.filter((s) => s.enabled && s.health && s.health.state === 'down').length;
    const deg = list.filter((s) => s.enabled && s.health && s.health.state === 'degraded').length;
    if (down || deg) {
      const cls = down ? 'down' : 'degraded';
      const n = down || deg;
      b.className = `tab-badge st-${cls}`;
      b.replaceChildren(shape(cls), String(n));
      b.title = down ? `${plural(down, 'server')} down` : `${plural(deg, 'server')} degraded`;
      b.setAttribute('aria-label', b.title);
      b.hidden = false;
    } else {
      b.hidden = true;
    }
    const w = (S.status && S.status.warnings) || [];
    const bo = $('#badge-overview');
    const o = overall();
    if (S.status && !S.offline && (o.cls === 'down' || o.cls === 'degraded' || w.length)) {
      const cls = o.cls === 'down' ? 'down' : 'degraded';
      const n = (o.problems || []).length + w.length;
      bo.className = `tab-badge st-${cls}`;
      bo.replaceChildren(shape(cls), o.cls === 'down' ? '!' : String(n));
      bo.title = o.cls === 'down' ? 'Routing problem' : o.cls === 'degraded' ? `Degraded: ${plural(n, 'issue')}` : plural(w.length, 'warning');
      bo.setAttribute('aria-label', bo.title);
      bo.hidden = false;
    } else {
      bo.hidden = true;
    }
  }

  // ================================================================ Overview
  function renderHero() {
    const el = $('#ov-hero');
    const o = overall();
    const st = S.status;
    el.className = `hero st-${o.cls}`;
    const ic = (st && st.interception) || {};
    const sig = JSON.stringify([o, ic.mode, ic.paused_until_ms, st && st.listen, st && st.rules, st && st.servers, st && st.routed_domains && st.routed_domains.length]);
    swap(el, sig, () => {
      let text;
      if (o.cls === 'ok') {
        text = ic.mode === 'none'
          ? `Interception is off (mode "none"): only clients that send queries to ${(st.listen || []).join(', ') || 'the listen address'} are routed.`
          : 'Queries for routed domains go to their servers; everything else continues to the DNS the system would have used.';
      } else if (o.cls === 'paused') {
        text = [ 'Interception is removed and every query goes to the system DNS',
          ic.paused_until_ms ? [', resuming ', h('span', { 'data-until': ic.paused_until_ms, class: 'num' }, 'in ' + fmtLeft(ic.paused_until_ms - Date.now())), '.'] : ' until you resume.' ];
      } else if (o.cls === 'down') {
        text = h('ul', null, o.problems.map((p) => h('li', null, p)));
      } else if (o.cls === 'degraded') {
        text = ['Routing is on, but:', h('ul', null, o.problems.map((p) => h('li', null, p)))];
      } else if (S.authFailed) {
        text = 'Reload the page to get a fresh API token.';
      } else if (S.offline) {
        text = 'The daemon is not answering. Start it (or check that it is listening on this address) and this page reconnects by itself.';
      } else {
        text = 'Loading status…';
      }
      const main = h('div', { class: 'hero-main' }, h('div', { class: 'hero-label' }, o.label), h(o.problems ? 'div' : 'p', null, text));
      const meta = st && !S.offline ? h('div', { class: 'hero-meta' },
        h('div', { class: 'metric' }, h('b', null, fmtN(st.rules)), h('span', null, st.rules === 1 ? 'rule' : 'rules')),
        h('div', { class: 'metric' }, h('b', null, fmtN(st.servers)), h('span', null, st.servers === 1 ? 'server' : 'servers')),
        h('div', { class: 'metric' }, h('b', null, fmtN((st.routed_domains || []).length)), h('span', null, 'routed domains'))) : null;
      return [shape(o.cls, true), main, meta];
    });
  }

  function renderOverview() {
    renderHero();
    const st = S.status;
    if (!st) return;
    const ic = st.interception || {};
    $('#btn-resume').disabled = !ic.paused;

    swap($('#ov-interception'), JSON.stringify([ic.mode, ic.layers, st.elevated]), () => {
      const layers = ic.layers || [];
      return [
        h('dl', { class: 'kv' },
          kv('Mode', h('code', null, ic.mode || '?')),
          kv('Privileges', st.elevated ? 'Running elevated' : h('span', null, 'Not elevated', h('span', { class: 'muted' }, ' (interception needs administrator/root)')))),
        h('h3', { class: 'sub' }, 'Layers'),
        layers.length
          ? h('ul', { class: 'layers' }, layers.map((l) => h('li', null,
              statusTag(l.active ? 'ok' : 'down', l.active ? 'Active' : 'Inactive'),
              h('span', { class: 'layer-name' }, l.name),
              l.detail ? h('span', { class: 'ldetail' }, l.detail) : null)))
          : h('p', { class: 'empty' }, ic.mode === 'none' ? 'No interception layers: the system resolver is left alone.' : 'No interception layers reported.'),
      ];
    });

    swap($('#ov-selftest'), JSON.stringify([ic.selftest_ok, ic.selftest_ms, ic.selftest_detail, ic.paused, ic.mode]), () => {
      let tag;
      if (ic.selftest_ok === true) tag = statusTag('ok', 'Passed');
      else if (ic.selftest_ok === false) tag = statusTag('down', 'Failed');
      else tag = statusTag('unknown', ic.paused ? 'Paused' : ic.mode === 'none' ? 'Not applicable' : 'Not run yet');
      return [
        h('p', null, tag),
        h('p', null, ic.selftest_detail || (ic.selftest_ok == null
          ? 'The self-test resolves a canary name through the OS resolver to prove queries reach ItsAlwaysDNS. It is skipped while paused or when interception is off.'
          : '')),
        ic.selftest_ms ? h('p', { class: 'muted' }, 'Last run ', agoEl(ic.selftest_ms), ` (${dateTime(ic.selftest_ms)})`) : null,
      ];
    });

    const warnings = st.warnings || [];
    $('#ov-warn-count').textContent = warnings.length ? `(${warnings.length})` : '';
    swap($('#ov-warnings'), JSON.stringify(warnings), () => (warnings.length
      ? warnings.map((w) => h('li', null, shape('degraded'), h('span', null, w)))
      : [h('li', { class: 'muted' }, shape('ok'), h('span', null, 'No warnings.'))]));

    const s = st.stats || {};
    setTiles($('#ov-stats'), [
      ['total', 'Total', s.total], ['forwarded', 'Forwarded', s.forwarded], ['bypassed', 'Bypassed', s.bypassed],
      ['blocked', 'Blocked', s.blocked], ['answered', 'Answered locally', s.answered], ['cached', 'From cache', s.cached],
      ['failed', 'Failed', s.failed, s.failed > 0], ['selftest', 'Self-tests', s.selftest],
    ]);
    const c = st.cache || {};
    const lookups = (c.hits || 0) + (c.misses || 0);
    setTiles($('#ov-cache'), [
      ['entries', 'Entries', c.entries], ['hits', 'Hits', c.hits], ['misses', 'Misses', c.misses],
      ['rate', 'Hit rate', lookups ? Math.round((c.hits / lookups) * 100) + ' %' : '–'],
    ]);

    swap($('#ov-service'), JSON.stringify([st.version, st.platform, st.listen, st.api, st.config_path, st.routed_domains]), () => [
      kv('Version', `${st.version} (${st.platform})`),
      kv('Uptime', h('span', { id: 'ov-uptime', class: 'num' }, fmtUptime(st.uptime_secs))),
      kv('DNS listens on', chips(st.listen)),
      kv('Control API', h('code', null, st.api)),
      kv('Config file', h('code', null, st.config_path)),
      kv('Routed domains', chips(st.routed_domains, 12)),
    ]);
    updateUptime();
  }

  function setTiles(container, items) {
    reconcile(container, items, (t) => t[0], (t) => t[1], (t) => h('div', { class: 'tile' }, h('span', { class: 'tv' }), h('span', { class: 'tl' }, t[1])));
    items.forEach((t, i) => {
      const el = container.children[i];
      const v = typeof t[2] === 'string' ? t[2] : fmtN(t[2]);
      const tv = el.firstChild;
      if (tv.textContent !== v) tv.textContent = v;
      el.classList.toggle('hot', !!t[3]);
    });
  }

  function updateUptime() {
    const el = $('#ov-uptime');
    if (!el || !S.status) return;
    const t = fmtUptime(S.status.uptime_secs + (Date.now() - S.statusAt) / 1000);
    if (el.textContent !== t) el.textContent = t;
  }

  function initOverview() {
    $('#view-overview').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      const act = btn.dataset.act;
      if (act === 'pause') pause(btn, btn.dataset.min ? Number(btn.dataset.min) : null);
      else if (act === 'resume') resume(btn);
      else if (act === 'flush') flushCaches(btn);
      else if (act === 'reload') reloadConfig(btn);
      else if (act === 'checkall') checkAll(btn);
    });
  }

  async function pause(btn, minutes) {
    const r = await busy(btn, () => api('POST', '/pause', minutes ? { minutes } : {}));
    if (!r) return;
    toast(minutes ? `Paused for ${minutes >= 60 ? plural(minutes / 60, 'hour') : minutes + ' min'}. Every query now goes to the system DNS.` : 'Paused until you resume. Every query now goes to the system DNS.', 'warn');
    await loadStatus().catch(() => {});
  }
  async function resume(btn) {
    const r = await busy(btn, () => api('POST', '/resume'));
    if (!r) return;
    toast('Resumed: routing is back on.');
    await loadStatus().catch(() => {});
  }
  async function flushCaches(btn) {
    const r = await busy(btn, () => api('POST', '/cache/flush'));
    if (!r) return;
    if (r.os_cache_flushed) toast('Flushed the ItsAlwaysDNS cache and the OS resolver cache.');
    else toast('Flushed the ItsAlwaysDNS cache. The OS resolver cache could not be flushed (this usually needs administrator rights).', 'warn');
    loadStatus().catch(() => {});
  }
  async function reloadConfig(btn) {
    const r = await busy(btn, () => api('POST', '/reload'));
    if (!r) return;
    const w = r.warnings || [];
    toast(w.length ? `Config reloaded with ${plural(w.length, 'warning')}:` : 'Config reloaded.', w.length ? 'warn' : 'ok', { detail: listDetail(w) });
    afterConfigChange();
  }
  async function checkAll(btn) {
    if (S.checkingAll) return;
    S.checkingAll = true;
    renderServers();
    const allBtns = [btn, $('#btn-check-all')].filter(Boolean);
    allBtns.forEach((b) => { b.setAttribute('aria-disabled', 'true'); b.setAttribute('aria-busy', 'true'); });
    try {
      const r = await busy(null, () => api('POST', '/check'));
      if (!r) return;
      S.servers = r;
      renderServers();
      const enabled = r.filter((s) => s.enabled && s.health);
      const by = (k) => enabled.filter((s) => s.health.state === k).length;
      const down = by('down'), deg = by('degraded');
      const msg = `Checked ${plural(enabled.length, 'server')}: ${by('ok')} OK` + (deg ? `, ${deg} degraded` : '') + (down ? `, ${down} down` : '') + '.';
      toast(msg, down ? 'bad' : deg ? 'warn' : 'ok', { ttl: 6000 });
    } finally {
      S.checkingAll = false;
      allBtns.forEach((b) => { b.removeAttribute('aria-disabled'); b.removeAttribute('aria-busy'); });
      renderServers();
    }
  }

  function afterConfigChange(formFresh) {
    for (const p of pollers) p.last = 0;
    loadStatus().catch(() => {});
    loadServers().catch(() => {});
    if (S.view === 'servers') loadPools().catch(() => {});
    if (S.rules || S.view === 'rules') loadRules().catch(() => {});
    if (!cfg.dirty && cfg.loaded) loadConfig().catch(() => {});
    if (F.config && !formFresh) loadForm(true).then(() => renderEditors()).catch(() => {});
  }

  // ================================================================ Servers
  function renderServers() {
    const list = S.servers || [];
    renderNavBadges();
    const enabled = list.filter((s) => s.enabled);
    const count = (k) => enabled.filter((s) => (s.health ? s.health.state : 'unknown') === k).length;
    const parts = [plural(list.length, 'server')];
    for (const k of ['ok', 'degraded', 'down', 'unknown']) { const n = count(k); if (n) parts.push(`${n} ${STATE_LABEL[k].toLowerCase()}`); }
    if (list.length - enabled.length) parts.push(`${list.length - enabled.length} disabled`);
    $('#srv-summary').textContent = list.length ? parts.join(' · ') : '';

    const box = $('#srv-list');
    if (!list.length) {
      swap(box, 'empty', () => h('p', { class: 'empty card' }, 'No servers configured. Add [[server]] entries in Config.'));
      return;
    }
    if (box._sig === 'empty') { box._sig = null; box.replaceChildren(); }
    reconcile(box, list, (s) => s.name, (s) => JSON.stringify(s) + (S.checking.has(s.name) ? '#' : '') + (S.checkingAll ? '*' : ''), serverCard);
  }

  function checkMark(label, v) {
    const cls = v === true ? 'yes' : v === false ? 'no' : 'na';
    return h('span', { class: 'chk ' + cls },
      h('span', { class: 'mark', 'aria-hidden': 'true' }, v === true ? '✓' : v === false ? '✗' : '–'),
      label, h('span', { class: 'sr-only' }, v === true ? ': yes' : v === false ? ': no' : ': not checked yet'));
  }

  function serverCard(sv) {
    const hl = sv.health;
    const state = !sv.enabled ? 'disabled' : hl ? stateCls(hl.state) : 'unknown';
    const checking = S.checking.has(sv.name);
    const uses = [];
    if ((sv.used_by || []).length) uses.push(kv('Used by', chips(sv.used_by, 6, 'plain')));
    if ((sv.pools || []).length) uses.push(kv('Pools', chips(sv.pools, 6, 'plain')));
    return h('article', { class: `card srv st-${state}${sv.enabled ? '' : ' is-disabled'}`, 'aria-label': `Server ${sv.name}` },
      h('div', { class: 'srv-head' },
        h('div', { class: 'srv-title' },
          h('h3', null, sv.name), sv.protocol && sv.protocol !== '-' ? h('span', { class: 'proto' }, sv.protocol) : null,
          h('div', { class: 'srv-addr mono' }, sv.address, sv.interface ? h('span', null, ` via ${sv.interface}`) : null)),
        sv.enabled ? statusTag(hl ? hl.state : 'unknown') : h('span', { class: 'tag st-disabled' }, shape('disabled'), 'Disabled')),
      sv.description ? h('p', { class: 'srv-desc' }, sv.description) : null,
      hl ? h('div', { class: 'srv-checks' }, checkMark('Reachable', hl.reachable), checkMark('Resolves', hl.resolves)) : null,
      hl ? h('div', { class: 'srv-lat' },
        h('div', null,
          hl.latency_ms != null ? h('div', { class: 'big' }, fmtMs(hl.latency_ms))
            : h('div', { class: 'big muted' }, hl.state === 'down' ? 'No reply' : hl.last_check_ms ? '–' : 'Not checked'),
          h('div', { class: 'muted' }, 'avg ', fmtMs(hl.avg_ms))),
        sparkline(hl.history)) : null,
      hl && hl.detail ? h('p', { class: 'srv-detail' + (hl.state === 'down' || hl.state === 'degraded' ? ' bad' : '') }, hl.detail) : null,
      h('dl', { class: 'kv' },
        hl ? kv('Last check', hl.last_check_ms ? [agoEl(hl.last_check_ms)] : 'never') : null,
        hl && hl.last_ok_ms && hl.last_ok_ms !== hl.last_check_ms ? kv('Last OK', agoEl(hl.last_ok_ms)) : null,
        hl ? kv('Probe', hl.probe ? h('code', null, hl.probe) : dash()) : null,
        hl && (hl.probe_answers || []).length ? kv('Answers', h('ul', { class: 'answers' }, hl.probe_answers.slice(0, 6).map((a) => h('li', null, a)),
          hl.probe_answers.length > 6 ? h('li', { class: 'muted' }, `+${hl.probe_answers.length - 6} more`) : null)) : null,
        hl ? kv('Queries', h('span', { class: 'num' }, fmtN(hl.queries), ' · ',
          h('span', { class: hl.failures ? 'err-text' : null }, plural(hl.failures, 'failure')),
          hl.consecutive_failures ? h('span', { class: 'err-text' }, ` (${hl.consecutive_failures} in a row)`) : null)) : null,
        uses,
        !sv.enabled ? kv('Health', 'Not checked while disabled') : null),
      h('footer', null,
        h('span', { class: 'btn-row' },
          h('button', { class: 'btn sm', type: 'button', 'data-fk': 'edit:' + sv.name, 'data-edit-server': sv.name, 'aria-label': `Edit ${sv.name}` }, 'Edit'),
          sv.enabled ? null : h('button', { class: 'btn sm primary', type: 'button', 'data-fk': 'enable:' + sv.name, 'data-enable-server': sv.name, 'aria-label': `Enable ${sv.name}` }, 'Enable')),
        h('button', {
          class: 'btn sm', type: 'button', 'data-fk': 'check:' + sv.name, 'data-check': sv.name,
          // Busy buttons stay focusable (aria-disabled, not disabled) so keyboard focus survives re-renders.
          disabled: !sv.enabled, 'aria-disabled': checking || S.checkingAll ? 'true' : null, 'aria-busy': checking ? 'true' : null,
          'aria-label': `Check ${sv.name} now`,
        }, checking ? 'Checking…' : 'Check now')));
  }

  function sparkline(hist) {
    const W = 132, H = 34, P = 3;
    const pts = (hist || []).slice(-40);
    const el = svg('svg', { class: 'spark', viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img' });
    el.append(svg('line', { class: 'base', x1: 0, x2: W, y1: H - 0.5, y2: H - 0.5 }));
    if (!pts.length) {
      el.setAttribute('aria-label', 'No check history yet');
      return el;
    }
    const lats = pts.map((p) => p.latency_ms).filter((v) => v != null);
    const max = Math.max(1, ...lats) * 1.15;
    const step = pts.length > 1 ? (W - 2 * P) / (pts.length - 1) : 0;
    const x = (i) => (pts.length > 1 ? P + i * step : W / 2);
    const y = (v) => H - P - (v / max) * (H - 2 * P - 4);
    let d = '';
    let pen = false;
    pts.forEach((p, i) => {
      if (p.latency_ms == null || p.state === 'down') { pen = false; return; }
      d += `${pen ? 'L' : 'M'}${x(i).toFixed(1)} ${y(p.latency_ms).toFixed(1)}`;
      pen = true;
    });
    if (d) el.append(svg('path', { class: 'line', d }));
    let fails = 0;
    pts.forEach((p, i) => {
      if (p.state === 'down' || p.state === 'degraded') {
        fails++;
        el.append(svg('rect', { class: 'm-' + p.state, x: (x(i) - 1.75).toFixed(1), y: H - 9, width: 3.5, height: 8, rx: 1 }));
      }
    });
    const last = pts[pts.length - 1];
    if (last.latency_ms != null && last.state !== 'down') el.append(svg('circle', { class: 'last', cx: x(pts.length - 1), cy: y(last.latency_ms), r: 2.4 }));
    const label = `Latency over the last ${plural(pts.length, 'check')}` +
      (lats.length ? `: ${fmtMs(Math.min(...lats))} to ${fmtMs(Math.max(...lats))}` : '') +
      (fails ? `; ${fails} failed` : '; none failed');
    el.setAttribute('aria-label', label);
    el.append(svg('title', null, label));
    return el;
  }

  async function checkServer(name) {
    if (S.checking.has(name) || S.checkingAll) return;
    S.checking.add(name);
    renderServers();
    try {
      const hl = await api('POST', `/servers/${encodeURIComponent(name)}/check`);
      const sv = (S.servers || []).find((s) => s.name === name);
      if (sv) sv.health = hl;
      const st = stateCls(hl && hl.state);
      if (st !== 'ok') toast(`${name}: ${STATE_LABEL[st].toLowerCase()}${hl && hl.detail ? ' (' + hl.detail + ')' : ''}`, st === 'down' ? 'bad' : 'warn');
    } catch (e) {
      if (e.status !== 401) toast(`Check ${name} failed: ${e.message}`, 'bad');
    } finally {
      S.checking.delete(name);
      renderServers();
    }
  }

  function renderPools() {
    const pools = S.pools || [];
    const box = $('#pool-list');
    if (!pools.length) {
      swap(box, 'empty', () => h('p', { class: 'empty card' }, 'No pools configured. A [[pool]] groups servers with a failover, round-robin, random, fastest or race strategy.'));
      return;
    }
    if (box._sig === 'empty') { box._sig = null; box.replaceChildren(); }
    reconcile(box, pools, (p) => p.name, (p) => JSON.stringify(p), (p) => {
      const n = p.members.length;
      const ok = p.members.filter((m) => m.state === 'ok').length;
      const anyDown = p.members.some((m) => m.state === 'down' || m.state === 'degraded');
      const state = !n ? 'unknown' : ok === n ? 'ok' : ok > 0 ? 'degraded' : anyDown ? 'down' : 'unknown';
      return h('article', { class: `card pool st-${state}`, 'aria-label': `Pool ${p.name}` },
        h('header', null,
          h('div', null, h('h3', null, p.name), h('span', { class: 'muted' }, 'strategy ', h('b', null, p.strategy))),
          h('span', { class: 'btn-row' }, statusTag(state, `${ok}/${n} OK`),
            h('button', { class: 'btn sm', type: 'button', 'data-fk': 'edit-pool:' + p.name, 'data-edit-pool': p.name, 'aria-label': `Edit pool ${p.name}` }, 'Edit'))),
        h('ol', { class: 'members' }, p.members.map((m, i) => h('li', null,
          h('span', { class: 'order' }, `${i + 1}.`), statusTag(m.state), h('span', { class: 'mname' }, m.name), h('span', { class: 'mono muted' }, m.address)))));
    });
  }

  function initServers() {
    $('#srv-list').addEventListener('click', (e) => {
      const b = e.target.closest('button[data-check]');
      if (b) checkServer(b.dataset.check);
    });
    $('#btn-check-all').addEventListener('click', (e) => checkAll(e.currentTarget));
  }

  // ================================================================ Rules
  function whenParts(r) {
    const w = r.when || {};
    const out = [];
    if (w.interface) out.push(`interface ${w.interface} is up`);
    if (w.dns_suffix) out.push(`DNS suffix ${w.dns_suffix}`);
    if (w.ssid) out.push(`Wi-Fi ${w.ssid}`);
    if ((r.types || []).length) out.push(`types ${r.types.join(', ')}`);
    return out;
  }

  /** Active / Inactive (with the daemon's reason) / Disabled. */
  function ruleStatus(r) {
    if (!r) return null;
    if (!r.enabled) return statusTag('disabled', 'Disabled');
    if (r.active) return statusTag('ok', 'Active');
    const why = r.inactive_reason && r.inactive_reason !== 'disabled' ? r.inactive_reason : null;
    return h('span', { class: 'inactive' }, statusTag('unknown', 'Inactive'),
      h('span', { class: 'inactive-reason' }, why || 'its condition is not met, its interface is down, or its target is disabled'));
  }

  function renderRules() {
    renderRulesEdit();
    const rules = S.rules || [];
    reconcile($('#rules-body'), rules, (r) => (r.index == null ? 'default' : 'r' + r.index + ':' + r.name), (r) => JSON.stringify(r), (r) => {
      const isDefault = r.index == null;
      const status = ruleStatus(r);
      const domains = [...(r.domains || [])];
      const files = r.domain_files || [];
      const when = whenParts(r);
      return h('tr', { class: [isDefault ? 'default-rule' : '', !r.enabled ? 'is-disabled' : ''].join(' ').trim() || null },
        cell('#', isDefault ? '—' : String(r.index + 1), 'num'),
        cell('Rule', [h('div', { class: 'rule-name' }, h('span', { class: 'rule-idx', 'aria-hidden': 'true' }, isDefault ? '' : `${r.index + 1}. `), r.name), status]),
        cell('Domains', [chips(domains, 8), files.length ? chips(files, 4, 'file') : null]),
        cell('Action', actionBadge(r.action)),
        cell('Target', r.target ? h('code', null, r.target) : dash()),
        cell('Interface', r.interface ? h('code', null, r.interface) : dash()),
        cell('When', when.length ? chips(when, 0, 'plain') : h('span', { class: 'na' }, 'always')),
        cell('Effective', r.effective || '', 'effective'));
    });
  }

  function renderTestResult(r, name, type) {
    const out = $('#test-result');
    const e = r && r.entry;
    if (!e) {
      out.replaceChildren(callout('degraded', 'No result', `The daemon did not log a result for ${name} ${type}.`));
      return;
    }
    const failed = !!e.error || e.action === 'error' || (e.rcode && !/^(NOERROR|NXDOMAIN)/.test(e.rcode));
    out.replaceChildren(h('div', { class: 'test-out' },
      h('div', { class: 'test-line' },
        h('span', { class: 'qn' }, e.name), h('span', { class: 'badge' }, e.qtype), '→', actionBadge(e.action),
        h('span', null, 'by rule ', h('b', null, e.rule))),
      h('dl', { class: 'kv' },
        kv('Rule', e.rule),
        kv('Action', actionBadge(e.action)),
        kv('Upstream', e.upstream ? [h('code', null, e.upstream), e.upstream_addr ? h('span', { class: 'muted' }, ` (${e.upstream_addr})`) : null] : dash()),
        e.interface ? kv('Interface', h('code', null, e.interface)) : null,
        kv('Result', h('span', { class: failed ? 'err-text' : null }, e.rcode || '—')),
        kv('Answers', (e.answers || []).length ? h('ul', { class: 'answers' }, e.answers.map((a) => h('li', null, a))) : h('span', { class: 'na' }, 'none')),
        kv('Latency', fmtMs(e.latency_ms)),
        kv('Cached', e.cached ? 'Yes, answered from cache' : 'No'),
        e.error ? kv('Error', h('span', { class: 'err-text' }, e.error)) : null)));
  }

  function initRules() {
    $('#test-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const name = $('#test-name').value.trim();
      const type = $('#test-type').value;
      if (!name) { $('#test-name').focus(); return; }
      const r = await busy($('#test-go'), () => api('POST', '/query', { name, type }));
      if (r) renderTestResult(r, name, type);
    });
  }
  function testName(name, type) {
    showView('rules');
    $('#test-name').value = name;
    if (type && $$('#test-type option').some((o) => o.value === type)) $('#test-type').value = type;
    $('#test-form').requestSubmit();
    $('#test-name').focus();
  }

  // ================================================================ Query log
  const MAX_ROWS = 2000;
  const L = {
    rows: [], // {e, tr}
    lastId: 0,
    gen: 0,
    loaded: false,
    follow: true,
    autoPaused: false,
    unseen: 0,
    filter: '',
    serverQ: '',
    action: '',
    showSelftest: false,
    programmatic: false,
  };

  function logMatches(e) {
    if (L.action && !(e.action === L.action)) return false;
    if (!L.showSelftest && e.action === 'selftest') return false;
    const f = L.filter;
    if (!f) return true;
    const has = (s) => s != null && String(s).toLowerCase().includes(f);
    return has(e.name) || has(e.rule) || has(e.action) || has(e.rcode) || has(e.qtype) || has(e.upstream) ||
      has(e.upstream_addr) || has(e.original_server) || has(e.client) || has(e.error) || (e.answers || []).some(has);
  }

  function resultCell(e) {
    const ans = e.answers || [];
    const rc = e.rcode || '';
    let text;
    let cls = '';
    if (ans.length) {
      text = ans.map((a) => (a.startsWith(e.qtype + ' ') ? a.slice(e.qtype.length + 1) : a)).join(', ');
    } else if (rc === 'NOERROR') {
      text = 'NOERROR (no records)';
    } else {
      text = rc || '—';
      if (rc.startsWith('NXDOMAIN')) cls = 'nx';
      else if (rc && !rc.startsWith('NOERROR')) cls = 'bad';
    }
    if (rc && rc !== 'NOERROR' && ans.length) text = `${rc}: ${text}`;
    return h('td', { class: 'c-result ' + cls, title: (ans.length ? `${rc}\n${ans.join('\n')}` : rc) + (e.truncated ? '\nTruncated (TC)' : '') },
      e.truncated ? tcBadge() : null, text);
  }
  const tcBadge = () => h('span', { class: 'badge tc', title: 'Truncated: the UDP answer was cut down (TC bit); clients retry over TCP' }, 'TC');

  function logRow(e) {
    const tr = h('tr', { tabindex: '-1', class: 'a-' + e.action },
      h('td', { class: 'c-time', title: dateTime(e.ts_ms) }, clock(e.ts_ms)),
      h('td', { class: 'c-name', title: e.name }, e.name),
      h('td', { class: 'c-type' }, e.qtype),
      h('td', { class: 'c-action' }, actionBadge(e.action)),
      h('td', { class: 'c-rule', title: e.rule }, e.rule),
      h('td', { class: 'c-up', title: e.upstream_addr ? `${e.upstream || ''} (${e.upstream_addr})` : e.upstream || '' }, e.upstream || '—'),
      resultCell(e),
      h('td', { class: 'c-lat' }, fmtMs(e.latency_ms)),
      h('td', { class: 'c-cached' }, e.cached ? h('span', { class: 'cached' }, 'cached') : ''),
      h('td', { class: 'c-err', title: e.error || '' }, e.error || ''));
    tr._entry = e;
    tr.hidden = !logMatches(e);
    return tr;
  }

  function atBottom(wrap) {
    return wrap.scrollHeight - wrap.scrollTop - wrap.clientHeight < 32;
  }
  function scrollToEnd() {
    const wrap = $('#log-wrap');
    if (wrap.scrollHeight - wrap.clientHeight - wrap.scrollTop > 1) {
      L.programmatic = true;
      wrap.scrollTop = wrap.scrollHeight;
    }
  }

  function addLogEntries(entries, gap) {
    if (!entries.length) return;
    const body = $('#log-body');
    const wrap = $('#log-wrap');
    const frag = document.createDocumentFragment();
    let newVisible = 0;
    if (gap) $('#log-gap').hidden = false;
    for (const e of entries) {
      const tr = logRow(e);
      if (gap && e === entries[0]) {
        tr.classList.add('gap-before');
        tr.title = 'Some entries before this one were skipped';
      }
      if (!tr.hidden) newVisible++;
      L.rows.push({ e, tr });
      frag.append(tr);
    }
    body.append(frag);
    if (L.rows.length > MAX_ROWS) {
      const drop = L.rows.splice(0, L.rows.length - MAX_ROWS);
      let removedHeight = 0;
      if (!L.follow) for (const r of drop) removedHeight += r.tr.offsetHeight;
      for (const r of drop) r.tr.remove();
      if (removedHeight && wrap.scrollTop > 0) {
        L.programmatic = true;
        wrap.scrollTop = Math.max(0, wrap.scrollTop - removedHeight);
      }
    }
    if (L.follow) scrollToEnd();
    else if (newVisible) { L.unseen += newVisible; updateFollowBtn(); }
    updateLogCount();
  }

  function updateLogCount() {
    const shown = L.rows.reduce((n, r) => n + (r.tr.hidden ? 0 : 1), 0);
    const total = L.rows.length;
    $('#log-count').textContent = !L.loaded ? 'Loading…'
      : total === shown ? `${plural(total, 'query', 'queries')} loaded (newest last, up to ${fmtN(MAX_ROWS)} kept)`
      : `${fmtN(shown)} of ${plural(total, 'loaded query', 'loaded queries')} match the filter`;
    const empty = $('#log-empty');
    if (L.loaded && !shown) {
      empty.hidden = false;
      empty.textContent = total ? 'No loaded queries match the filter. Press Enter in the filter box to search the daemon\'s whole log.' : 'No queries yet. Queries appear here as clients resolve names through ItsAlwaysDNS.';
    } else {
      empty.hidden = true;
    }
  }

  function updateFollowBtn() {
    const b = $('#log-follow');
    b.textContent = L.follow ? 'Pause scroll' : L.unseen ? `Resume scroll (${fmtN(L.unseen)} new)` : 'Resume scroll';
    b.classList.toggle('primary', !L.follow && L.unseen > 0);
  }
  function setFollow(on, auto) {
    L.follow = on;
    L.autoPaused = !on && !!auto;
    if (on) { L.unseen = 0; scrollToEnd(); }
    updateFollowBtn();
  }

  function resetLog() {
    L.gen++;
    L.rows = [];
    L.lastId = 0;
    L.loaded = false;
    L.unseen = 0;
    $('#log-body').replaceChildren();
    $('#log-gap').hidden = true;
    updateLogCount();
  }

  async function pollLog() {
    const gen = L.gen;
    const limit = L.lastId ? 1000 : MAX_ROWS;
    const params = new URLSearchParams({ after: String(L.lastId), limit: String(limit) });
    if (!L.showSelftest) params.set('hide_selftest', 'true');
    if (L.serverQ) params.set('q', L.serverQ);
    if (L.action) params.set('action', L.action);
    const r = await api('GET', '/log?' + params.toString());
    if (gen !== L.gen) return pollLog(); // reset while in flight: load again with the new settings
    if (r.last_id < L.lastId) {
      // The daemon restarted (ids start over): reload from scratch.
      resetLog();
      return pollLog();
    }
    const entries = r.entries || [];
    // `gap` is only computed by the daemon for unfiltered tails; a full page also means we likely missed some.
    const gap = L.lastId > 0 && (r.gap === true || entries.length >= limit);
    L.lastId = Math.max(L.lastId, r.last_id || 0);
    const firstLoad = !L.loaded;
    L.loaded = true;
    addLogEntries(entries, gap);
    if (firstLoad) { updateLogCount(); if (L.follow) scrollToEnd(); }
  }

  function refilterLog() {
    for (const r of L.rows) r.tr.hidden = !logMatches(r.e);
    updateLogCount();
    if (L.follow) scrollToEnd();
  }

  function reloadLog() {
    resetLog();
    const p = pollers.find((x) => x.name === 'log');
    p.last = 0;
    if (!p.busy) tick();
    else setTimeout(tick, 50);
  }

  function updateServerQNote() {
    const n = $('#log-serverq');
    if (L.serverQ) {
      n.hidden = false;
      n.replaceChildren('Showing only the daemon\'s entries matching “', h('b', null, L.serverQ), '”. ',
        h('button', { class: 'btn link', type: 'button', onclick: () => { $('#log-filter').value = ''; L.filter = ''; L.serverQ = ''; updateServerQNote(); reloadLog(); } }, 'Show everything'));
    } else {
      n.hidden = true;
    }
  }

  function sizeLogWrap() {
    const wrap = $('#log-wrap');
    if ($('#view-log').hidden) return;
    const top = wrap.getBoundingClientRect().top + window.scrollY;
    const hgt = Math.max(280, window.innerHeight - top - 20);
    wrap.style.height = hgt + 'px';
  }

  function exportCsv() {
    const rows = L.rows.filter((r) => !r.tr.hidden).map((r) => r.e);
    if (!rows.length) { toast('Nothing to export: no rows are shown.', 'warn'); return; }
    const cols = [
      ['id', (e) => e.id], ['time', (e) => new Date(e.ts_ms).toISOString()], ['name', (e) => e.name], ['type', (e) => e.qtype],
      ['action', (e) => e.action], ['rule', (e) => e.rule], ['upstream', (e) => e.upstream], ['upstream_addr', (e) => e.upstream_addr],
      ['interface', (e) => e.interface], ['rcode', (e) => e.rcode], ['truncated', (e) => (e.truncated ? 'true' : 'false')],
      ['answers', (e) => (e.answers || []).join(' | ')],
      ['latency_ms', (e) => (e.latency_ms == null ? '' : e.latency_ms.toFixed(2))], ['cached', (e) => (e.cached ? 'true' : 'false')],
      ['error', (e) => e.error], ['client', (e) => e.client], ['transport', (e) => e.transport], ['original_server', (e) => e.original_server],
    ];
    const esc = (v) => {
      let s = v == null ? '' : String(v);
      if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // keep spreadsheets from evaluating it
      return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    const lines = [cols.map((c) => c[0]).join(',')].concat(rows.map((e) => cols.map((c) => esc(c[1](e))).join(',')));
    const d = new Date();
    const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
    download(`itsalwaysdns-log-${stamp}.csv`, '﻿' + lines.join('\r\n') + '\r\n', 'text/csv;charset=utf-8');
    toast(`Exported ${plural(rows.length, 'row')}.`);
  }

  function openEntry(e) {
    const dlg = $('#dlg');
    $('#dlg-title').textContent = `${e.name} ${e.qtype}`;
    const failed = !!e.error || e.action === 'error';
    $('#dlg-body').replaceChildren(
      h('div', { class: 'test-line' }, actionBadge(e.action), h('span', null, 'by rule ', h('b', null, e.rule)), e.cached ? h('span', { class: 'badge act-answer' }, 'cached') : null),
      h('dl', { class: 'kv wide' },
        kv('Time', `${dateTime(e.ts_ms)} (${clock(e.ts_ms)})`),
        kv('Name', h('code', null, e.name)),
        kv('Type', e.qtype),
        kv('Rule', e.rule),
        kv('Action', actionBadge(e.action)),
        kv('Upstream', e.upstream ? [h('code', null, e.upstream), e.upstream_addr ? h('span', { class: 'muted' }, ` (${e.upstream_addr})`) : null] : dash()),
        kv('Interface', e.interface ? h('code', null, e.interface) : dash()),
        kv('Result', [h('span', { class: failed ? 'err-text' : null }, e.rcode || '—'), e.truncated ? [' ', tcBadge(), ' truncated'] : null]),
        kv('Answers', (e.answers || []).length ? h('ul', { class: 'answers' }, e.answers.map((a) => h('li', null, a))) : h('span', { class: 'na' }, 'none')),
        kv('Latency', fmtMs(e.latency_ms)),
        kv('Cached', e.cached ? 'Yes' : 'No'),
        e.error ? kv('Error', h('span', { class: 'err-text' }, e.error)) : null,
        kv('Original server', e.original_server ? h('code', null, e.original_server) : h('span', { class: 'na' }, 'unknown (only known in pf mode)')),
        kv('Client', h('code', null, /^0\.0\.0\.0:/.test(e.client || '') ? 'dashboard / CLI test query' : e.client)),
        kv('Transport', e.transport),
        kv('Log id', String(e.id))),
      h('div', { class: 'btn-row' },
        h('button', { class: 'btn', type: 'button', onclick: () => { dlg.close(); testName(e.name, e.qtype); } }, 'Resolve again'),
        h('button', { class: 'btn', type: 'button', onclick: (ev) => copyText(JSON.stringify(e, null, 2), ev.currentTarget) }, 'Copy as JSON')));
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
  }

  function initLog() {
    const wrap = $('#log-wrap');
    const body = $('#log-body');
    let filterTimer = 0;
    $('#log-filter').addEventListener('input', (ev) => {
      clearTimeout(filterTimer);
      filterTimer = setTimeout(() => {
        L.filter = ev.target.value.trim().toLowerCase();
        if (!L.filter && L.serverQ) { L.serverQ = ''; updateServerQNote(); reloadLog(); return; }
        refilterLog();
      }, 120);
    });
    $('#log-filter').addEventListener('keydown', (ev) => {
      if (ev.key !== 'Enter') return;
      ev.preventDefault();
      L.filter = ev.target.value.trim().toLowerCase();
      L.serverQ = ev.target.value.trim();
      updateServerQNote();
      reloadLog();
    });
    $('#log-action').addEventListener('change', (ev) => {
      L.action = ev.target.value;
      if (L.action === 'selftest' && !L.showSelftest) { L.showSelftest = true; $('#log-selftest').checked = true; }
      reloadLog();
    });
    $('#log-selftest').addEventListener('change', (ev) => {
      L.showSelftest = ev.target.checked;
      store.set('log.selftest', L.showSelftest);
      reloadLog();
    });
    $('#log-follow').removeAttribute('aria-pressed');
    $('#log-follow').addEventListener('click', () => setFollow(!L.follow));
    $('#log-refresh').addEventListener('click', () => {
      L.serverQ = $('#log-filter').value.trim();
      L.filter = L.serverQ.toLowerCase();
      updateServerQNote();
      reloadLog();
    });
    $('#log-export').addEventListener('click', exportCsv);
    $('#log-clear').addEventListener('click', async (ev) => {
      if (!window.confirm('Clear the query log in the daemon? This removes it for every viewer.')) return;
      const r = await busy(ev.currentTarget, () => api('DELETE', '/log'));
      if (!r) return;
      const keepLast = L.lastId;
      resetLog();
      L.lastId = keepLast;
      L.loaded = true;
      updateLogCount();
      toast('Query log cleared.');
    });

    wrap.addEventListener('scroll', () => {
      if (L.programmatic) { L.programmatic = false; return; }
      const bottom = atBottom(wrap);
      if (!bottom && L.follow) setFollow(false, true);
      else if (bottom && !L.follow && L.autoPaused) setFollow(true);
    }, { passive: true });

    body.addEventListener('click', (ev) => {
      const tr = ev.target.closest('tr');
      if (tr && tr._entry) { tr.focus({ preventScroll: true }); openEntry(tr._entry); }
    });
    wrap.addEventListener('keydown', (ev) => {
      const cur = ev.target.closest && ev.target.closest('#log-body tr');
      const step = (tr, dir) => {
        let t = tr;
        do { t = dir > 0 ? t.nextElementSibling : t.previousElementSibling; } while (t && t.hidden);
        return t;
      };
      const visible = () => L.rows.map((r) => r.tr).filter((t) => !t.hidden);
      let next = null;
      if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
        if (cur) next = step(cur, ev.key === 'ArrowDown' ? 1 : -1);
        else {
          const rows = visible();
          const top = wrap.getBoundingClientRect().top + 36;
          next = L.follow ? rows[rows.length - 1] : rows.find((t) => t.getBoundingClientRect().top >= top) || rows[0];
        }
      } else if ((ev.key === 'Home' || ev.key === 'End') && cur) {
        const rows = visible();
        next = ev.key === 'Home' ? rows[0] : rows[rows.length - 1];
      } else if ((ev.key === 'Enter' || ev.key === ' ') && cur) {
        ev.preventDefault();
        openEntry(cur._entry);
        return;
      } else if (ev.key === 'Escape' && cur) {
        wrap.focus();
        return;
      }
      if (next) {
        ev.preventDefault();
        next.focus({ preventScroll: true });
        next.scrollIntoView({ block: 'nearest' });
      }
    });

    L.showSelftest = !!store.get('log.selftest', false);
    $('#log-selftest').checked = L.showSelftest;
    window.addEventListener('resize', sizeLogWrap);
    updateFollowBtn();
  }
  onShow.log = () => {
    requestAnimationFrame(() => { sizeLogWrap(); if (L.follow) scrollToEnd(); });
    updateLogCount();
  };

  // ================================================================ Config
  const cfg = { loaded: false, original: '', path: '', dirty: false, escTab: false };

  async function loadConfig(force) {
    if (cfg.dirty && !force) return;
    const r = await api('GET', '/config');
    cfg.loaded = true;
    cfg.path = r.path;
    // A textarea reports line breaks as LF, so compare against LF text.
    const text = (r.text || '').replace(/\r\n?/g, '\n');
    cfg.original = text;
    cfg.version = r.version != null ? r.version : null;
    $('#cfg-path').textContent = r.path;
    const ta = $('#cfg-text');
    if (ta.value !== text) {
      const pos = ta.selectionStart;
      ta.value = text;
      try { ta.setSelectionRange(Math.min(pos, text.length), Math.min(pos, text.length)); } catch (_) { /* not focused */ }
    }
    ta.placeholder = '';
    markDirty();
  }

  function markDirty() {
    const ta = $('#cfg-text');
    cfg.dirty = cfg.loaded && ta.value !== cfg.original;
    $('#cfg-dirty').hidden = !cfg.dirty;
    const b = $('#badge-config');
    b.hidden = !cfg.dirty;
    b.title = cfg.dirty ? 'Unsaved config changes' : '';
    b.setAttribute('aria-label', cfg.dirty ? 'unsaved changes' : '');
    $('#cfg-revert').disabled = !cfg.dirty;
  }

  function updateCursorPos() {
    const ta = $('#cfg-text');
    const before = ta.value.slice(0, ta.selectionStart);
    const line = before.split('\n').length;
    const col = before.length - before.lastIndexOf('\n');
    $('#cfg-pos').textContent = `Ln ${line}, Col ${col}`;
  }

  function goToLine(n, col) {
    const ta = $('#cfg-text');
    const lines = ta.value.split('\n');
    n = Math.max(1, Math.min(n, lines.length));
    let pos = 0;
    for (let i = 0; i < n - 1; i++) pos += lines[i].length + 1;
    const c = Math.max(0, Math.min((col || 1) - 1, lines[n - 1].length));
    ta.focus({ preventScroll: true });
    ta.setSelectionRange(pos + c, pos + lines[n - 1].length);
    const lh = parseFloat(getComputedStyle(ta).lineHeight) || 20;
    ta.scrollTop = Math.max(0, (n - 4) * lh);
    ta.scrollIntoView({ block: 'nearest' });
    updateCursorPos();
  }

  function insertAtCursor(text) {
    const ta = $('#cfg-text');
    // execCommand keeps the browser's undo stack intact; fall back to setRangeText.
    let ok = false;
    try { ok = document.execCommand('insertText', false, text); } catch (_) { ok = false; }
    if (!ok) {
      ta.setRangeText(text, ta.selectionStart, ta.selectionEnd, 'end');
      ta.dispatchEvent(new Event('input'));
    }
  }

  function configMessage(kind, title, text, warnings, actions) {
    const box = $('#cfg-result');
    const lineMatch = text && /line (\d+)(?:, column (\d+))?/i.exec(text);
    const body = [];
    if (actions) body.push(h('p', null, actions.text), h('div', { class: 'btn-row' }, actions.buttons));
    else if (text) body.push(h('pre', null, text));
    if (lineMatch) body.push(h('p', null, h('button', { class: 'btn sm', type: 'button', onclick: () => goToLine(Number(lineMatch[1]), Number(lineMatch[2] || 1)) }, `Go to line ${lineMatch[1]}`)));
    if (warnings && warnings.length) {
      body.push(h('p', { class: 'title' }, `${plural(warnings.length, 'warning')}:`));
      body.push(h('ul', null, warnings.map((w) => h('li', null, w))));
    }
    box.replaceChildren(callout(kind, title, body.length ? body : null));
  }

  async function validateConfig(btn) {
    const text = $('#cfg-text').value;
    const r = await busy(btn, () => api('POST', '/config/validate', text));
    if (!r) return null;
    if (r.ok) {
      const w = r.warnings || [];
      configMessage(w.length ? 'degraded' : 'ok', w.length ? 'Valid, with warnings' : 'Valid configuration', null, w);
    } else {
      configMessage('down', 'Invalid configuration', r.error || 'Unknown error');
    }
    return r;
  }

  async function saveConfig(btn) {
    const text = $('#cfg-text').value;
    if (btn && !setBusy(btn, true)) return;
    try {
      const r = await api('PUT', '/config' + (cfg.version != null ? `?version=${encodeURIComponent(cfg.version)}` : ''), text);
      cfg.original = text;
      if (r && r.version != null) cfg.version = r.version;
      $('#cfg-notes').replaceChildren();
      markDirty();
      const w = (r && r.warnings) || [];
      configMessage(w.length ? 'degraded' : 'ok', w.length ? 'Saved and applied, with warnings' : 'Saved and applied', null, w);
      toast('Config saved and applied.', w.length ? 'warn' : 'ok');
      afterConfigChange();
    } catch (e) {
      if (e.status === 401) return;
      if (e.status === 409) {
        // Someone (a form save, an editor, `itsalwaysdns` itself) changed the file after we loaded it.
        configMessage('degraded', 'Not saved: the file changed on disk', null, null, {
          text: 'The config file was changed after you opened it here. Your text is still in the editor: copy it if you want to keep it, then reload the current file and re-apply your edits.',
          buttons: [
            h('button', { class: 'btn sm', type: 'button', onclick: (ev) => copyText($('#cfg-text').value, ev.currentTarget) }, 'Copy my text'),
            h('button', { class: 'btn sm primary', type: 'button', onclick: async (ev) => {
              if (!window.confirm('Replace the editor contents with the current file? Your edits will be lost unless you copied them.')) return;
              cfg.dirty = false;
              await busy(ev.currentTarget, () => loadConfig(true));
              $('#cfg-result').replaceChildren();
            } }, 'Reload the file'),
          ],
        });
      } else if (e.status !== 403 && (e.status === 422 || (e.data && e.data.ok === false))) configMessage('down', 'Not saved: invalid configuration', e.message);
      else configMessage('down', 'Not saved', e.message);
    } finally {
      if (btn) setBusy(btn, false);
    }
  }

  function initConfig() {
    const ta = $('#cfg-text');
    ta.addEventListener('input', () => { markDirty(); updateCursorPos(); });
    for (const ev of ['keyup', 'click', 'select', 'focus']) ta.addEventListener(ev, updateCursorPos);
    ta.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { cfg.escTab = true; return; }
      if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 's') {
        e.preventDefault();
        saveConfig($('#cfg-save'));
        return;
      }
      if (e.key === 'Tab' && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey) {
        if (cfg.escTab) { cfg.escTab = false; return; } // let focus move on
        e.preventDefault();
        insertAtCursor('  ');
        return;
      }
      if (e.key !== 'Shift') cfg.escTab = false;
    });
    ta.addEventListener('blur', () => { cfg.escTab = false; });

    $('#cfg-validate').addEventListener('click', (e) => validateConfig(e.currentTarget));
    $('#cfg-save').addEventListener('click', (e) => saveConfig(e.currentTarget));
    $('#cfg-revert').addEventListener('click', async (e) => {
      if (cfg.dirty && !window.confirm('Discard your unsaved changes and reload the config from disk?')) return;
      cfg.dirty = false;
      await busy(e.currentTarget, () => loadConfig(true));
      $('#cfg-result').replaceChildren();
      $('#cfg-notes').replaceChildren();
      toast('Reverted to the saved config.');
    });
    $('#cfg-download').addEventListener('click', () => {
      download('itsalwaysdns-config.toml', $('#cfg-text').value, 'application/toml;charset=utf-8');
    });
    $('#cfg-import').addEventListener('click', () => $('#cfg-file').click());
    $('#cfg-import-yoga').addEventListener('click', () => $('#cfg-yoga-file').click());
    $('#cfg-yoga-file').addEventListener('change', async (e) => {
      const f = e.target.files && e.target.files[0];
      e.target.value = '';
      if (!f) return;
      if (f.size > 16 * 1024 * 1024) { toast(`${f.name} is too large for a YogaDNS profile.`, 'bad'); return; }
      if (cfg.dirty && !window.confirm('Replace your unsaved edits with the converted YogaDNS profile?')) return;
      const xml = await f.text();
      const r = await busy($('#cfg-import-yoga'), () => api('POST', '/import/yogadns', xml));
      if (!r) return;
      const text = String(r.toml || '').replace(/\r\n?/g, '\n');
      const ta2 = $('#cfg-text');
      ta2.focus();
      ta2.select();
      insertAtCursor(text); // keeps Ctrl+Z able to undo the import
      if (ta2.value !== text) ta2.value = text;
      ta2.setSelectionRange(0, 0);
      ta2.scrollTop = 0;
      markDirty();
      const notes = r.notes || [];
      $('#cfg-notes').replaceChildren(h('div', { class: 'callout st-info notes' }, shape('info'), h('div', { class: 'body' },
        h('div', { class: 'title' }, `Converted ${f.name}: review before saving`),
        h('p', null, 'The editor now holds the converted configuration. Nothing is saved yet: check it, Validate, then Save & apply. Revert discards it.'),
        h('p', null, 'Settings YogaDNS has no equivalent for (listen addresses, the control API address, logging, browser policy) are the defaults, not the values in your current file: check [listen] and [api] before saving.'),
        notes.length ? [h('p', { class: 'title' }, `${plural(notes.length, 'note')} from the conversion:`), h('ul', null, notes.map((n) => h('li', null, n)))] : h('p', null, 'The converter reported nothing that needs attention.'),
        h('button', { class: 'btn sm', type: 'button', onclick: () => $('#cfg-notes').replaceChildren() }, 'Dismiss notes'))));
      validateConfig($('#cfg-validate'));
    });
    $('#cfg-file').addEventListener('change', async (e) => {
      const f = e.target.files && e.target.files[0];
      e.target.value = '';
      if (!f) return;
      if (f.size > 4 * 1024 * 1024) { toast(`${f.name} is too large for a config file.`, 'bad'); return; }
      if (cfg.dirty && !window.confirm('Replace your unsaved edits with the imported file?')) return;
      const text = (await f.text()).replace(/^﻿/, '').replace(/\r\n?/g, '\n');
      const ta2 = $('#cfg-text');
      ta2.focus();
      ta2.select();
      insertAtCursor(text); // keeps Ctrl+Z able to undo the import
      if (ta2.value !== text) ta2.value = text;
      ta2.setSelectionRange(0, 0);
      ta2.scrollTop = 0;
      markDirty();
      toast(`Imported ${f.name} into the editor. Nothing is applied until you Save & apply; Revert discards it.`, 'info', { ttl: 8000 });
      validateConfig($('#cfg-validate'));
    });
    window.addEventListener('beforeunload', (e) => {
      if (!cfg.dirty) return;
      e.preventDefault();
      e.returnValue = '';
    });
    markDirty();
  }
  onShow.config = () => {
    if (!cfg.loaded || !cfg.dirty) loadConfig().catch((e) => { if (e.status !== 401) configMessage('down', 'Could not load the config', e.message); });
    loadForm(true).then(() => renderSettings()).catch((e) => {
      if (e.status !== 401) $('#set-fields').replaceChildren(callout('down', 'Could not read the config for the form', e.message));
    });
  };

  // ================================================================ Network
  function renderNetwork() {
    const n = S.net;
    if (!n) return;
    $('#net-collected').replaceChildren('Snapshot taken ', agoEl(n.collected_ms), '. Rules with a "when" condition or an interface follow this state.');
    const ifs = [...(n.interfaces || [])].sort((a, b) => (b.is_default - a.is_default) || (b.up - a.up) || String(a.label || a.name).localeCompare(String(b.label || b.name)));
    const body = $('#net-body');
    if (!ifs.length) {
      swap(body, 'empty', () => h('tr', null, h('td', { colspan: 7, class: 'empty' }, 'No interfaces reported.')));
    } else {
      if (body._sig === 'empty') { body._sig = null; body.replaceChildren(); }
      reconcile(body, ifs, (i) => i.name, (i) => JSON.stringify(i), (i) => h('tr', { class: i.up ? null : 'down' },
        cell('Interface', [h('div', { class: 'ifname' }, i.label || i.name), i.label && i.label !== i.name ? h('div', { class: 'ifsub' }, i.name) : null]),
        cell('State', statusTag(i.up ? 'ok' : 'unknown', i.up ? 'Up' : 'Down')),
        cell('Addresses', listOrDash(i.addresses)),
        cell('DNS servers', listOrDash(i.dns_servers)),
        cell('DNS suffixes', (i.dns_suffixes || []).length ? chips(i.dns_suffixes, 6) : dash()),
        cell('Wi-Fi', i.ssid || dash()),
        cell('Default', i.is_default ? h('span', { title: 'Default route' }, h('span', { class: 'star', 'aria-hidden': 'true' }, '★'), ' default') : dash())));
    }
    swap($('#net-dns'), JSON.stringify(n.system_dns), () => listOrDash(n.system_dns, 'None reported'));
    swap($('#net-search'), JSON.stringify(n.search_domains), () => ((n.search_domains || []).length ? chips(n.search_domains) : h('span', { class: 'na' }, 'None')));
  }
  function listOrDash(list, emptyText) {
    if (!list || !list.length) return emptyText ? h('span', { class: 'na' }, emptyText) : dash();
    return h('ul', { class: 'list-plain' }, list.map((a) => h('li', null, String(a))));
  }

  // ================================================================ Browsers
  const BROWSER_NAMES = { chrome: 'Google Chrome', edge: 'Microsoft Edge', brave: 'Brave', chromium: 'Chromium', firefox: 'Firefox' };

  async function loadBrowsers() {
    try {
      S.browsers = await api('GET', '/browsers');
      S.browsersErr = null;
    } catch (e) {
      if (e.status === 401) return;
      S.browsersErr = e.message;
    }
    renderBrowsers();
  }

  function renderBrowsers() {
    const body = $('#br-body');
    if (S.browsersErr) {
      $('#br-policy').textContent = '';
      body.replaceChildren(h('tr', null, h('td', { colspan: 7 }, callout('down', 'Could not read browser state', S.browsersErr))));
      body._sig = null;
      return;
    }
    const b = S.browsers;
    if (!b) return;
    $('#br-policy').replaceChildren('Config policy: ', h('code', null, b.policy || '?'),
      b.policy === 'disable' ? ' (the daemon keeps Secure DNS off in the configured browsers)' : ' (browsers are left alone unless you use the buttons below)');
    const list = b.browsers || [];
    if (!S.browserSel) S.browserSel = new Set(list.filter((x) => x.installed).map((x) => x.browser));
    if (!list.length) {
      swap(body, 'empty', () => h('tr', null, h('td', { colspan: 7, class: 'empty' }, 'No browsers configured.')));
      return;
    }
    if (body._sig === 'empty') { body._sig = null; body.replaceChildren(); }
    reconcile(body, list, (x) => x.browser, (x) => JSON.stringify(x), (x) => {
      const name = BROWSER_NAMES[x.browser] || x.browser;
      const box = h('input', { type: 'checkbox', 'data-browser': x.browser, 'data-fk': 'br:' + x.browser, 'aria-label': `Select ${name}` });
      box.checked = S.browserSel.has(x.browser);
      return h('tr', { class: x.installed ? null : 'is-disabled' },
        cell('Select', box),
        cell('Browser', h('span', { class: 'br-name' }, name)),
        cell('Installed', yesNo(x.installed)),
        cell('Secure DNS', x.secure_dns || dash()),
        cell('Managed by us', yesNo(x.managed_by_itsalwaysdns)),
        cell('Restart', x.needs_restart ? statusTag('degraded', 'Restart needed') : dash()),
        cell('Detail', x.detail ? h('span', { class: 'muted' }, x.detail) : dash()));
    });
  }

  function renderBrowserActions(actions, disable) {
    const box = $('#br-actions');
    const list = actions || [];
    // The daemon prefixes steps the user must do themselves (e.g. approving the macOS configuration profile).
    const needsUser = (a) => /^ACTION NEEDED:/i.test(a);
    const prominent = list.filter(needsUser);
    const rest = list.filter((a) => !needsUser(a));
    const parts = [];
    for (const a of prominent) {
      const text = a.replace(/^ACTION NEEDED:\s*/i, '');
      const cmd = /run:\s*(.+?)\s*;/.exec(text);
      const isProfile = /profile|Device Management/i.test(text);
      parts.push(h('div', { class: 'callout big st-degraded', role: 'alert' }, shape('degraded'),
        h('div', { class: 'body' },
          h('div', { class: 'title' }, isProfile ? 'Action needed: approve the configuration profile' : 'Action needed'),
          h('p', null, text),
          cmd ? h('div', { class: 'cmd-row' }, h('pre', null, cmd[1]),
            h('button', { class: 'btn sm', type: 'button', onclick: (ev) => copyText(cmd[1], ev.currentTarget) }, 'Copy command')) : null,
          isProfile ? h('p', { class: 'muted' }, 'Until you approve it, macOS does not enforce the Chrome/Edge/Brave policy. Restart the browser afterwards.') : null)));
    }
    parts.push(callout('ok', disable ? 'Secure DNS policies written' : 'Secure DNS policies removed',
      rest.length ? h('ul', { class: 'action-list' }, rest.map((a) => h('li', null, a))) : h('p', null, 'No further steps reported.')));
    box.replaceChildren(...parts);
    box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }

  function initBrowsers() {
    $('#br-body').addEventListener('change', (e) => {
      const c = e.target.closest('input[data-browser]');
      if (!c) return;
      if (c.checked) S.browserSel.add(c.dataset.browser); else S.browserSel.delete(c.dataset.browser);
    });
    const run = async (btn, disable) => {
      const sel = Array.from(S.browserSel || []);
      if (!sel.length) { toast('Select at least one browser first.', 'warn'); return; }
      const r = await busy(btn, () => api('POST', '/browsers/secure-dns', { disable, browsers: sel }));
      if (!r) return;
      renderBrowserActions(r.actions, disable);
      loadBrowsers();
    };
    $('#br-off').addEventListener('click', (e) => run(e.currentTarget, true));
    $('#br-restore').addEventListener('click', (e) => run(e.currentTarget, false));
    $('#br-refresh').addEventListener('click', (e) => busy(e.currentTarget, loadBrowsers));
  }
  onShow.browsers = () => { loadBrowsers(); };

  // ================================================================ Doctor
  const LEVEL = {
    ok: { icon: '✓', label: 'OK', st: 'ok' },
    info: { icon: 'i', label: 'Info', st: 'unknown' },
    warn: { icon: '!', label: 'Warning', st: 'degraded' },
    fail: { icon: '✕', label: 'Failed', st: 'down' },
  };

  async function runDoctor() {
    if (S.doctorBusy) return;
    S.doctorBusy = true;
    const btn = $('#doc-run');
    setBusy(btn, true);
    const started = Date.now();
    const elapsed = h('span', { class: 'num' }, '0 s');
    $('#doc-status').replaceChildren(h('span', { class: 'spinner lg', 'aria-hidden': 'true' }),
      h('span', null, 'Running diagnostics… ', elapsed, h('span', { class: 'muted' }, ' (usually 5 to 10 seconds; can be longer)')));
    const timer = setInterval(() => { elapsed.textContent = Math.round((Date.now() - started) / 1000) + ' s'; }, 1000);
    try {
      S.doctor = await api('GET', '/doctor');
      S.doctorAt = Date.now();
      renderDoctor();
    } catch (e) {
      if (e.status !== 401) $('#doc-status').replaceChildren(callout('down', 'Doctor failed', e.message));
    } finally {
      clearInterval(timer);
      S.doctorBusy = false;
      setBusy(btn, false);
    }
  }

  function renderDoctor() {
    const secs = S.doctor || [];
    const all = secs.flatMap((s) => s.findings || []);
    const n = (l) => all.filter((f) => f.level === l).length;
    const summary = [];
    if (n('fail')) summary.push(statusTag('down', plural(n('fail'), 'failure')));
    if (n('warn')) summary.push(statusTag('degraded', plural(n('warn'), 'warning')));
    if (!n('fail') && !n('warn')) summary.push(statusTag('ok', 'No problems found'));
    $('#doc-status').replaceChildren(h('span', { class: 'lvl-sum' }, summary), h('span', null, 'Ran ', agoEl(S.doctorAt), '.'));
    $('#doc-copy').disabled = !secs.length;
    $('#doc-out').replaceChildren(...secs.map((sec) => {
      const f = sec.findings || [];
      const worst = f.some((x) => x.level === 'fail') ? 'down' : f.some((x) => x.level === 'warn') ? 'degraded' : null;
      return h('section', { class: 'card doc-section' },
        h('h2', null, sec.title, worst ? statusTag(worst, worst === 'down' ? 'Needs attention' : 'Check warnings') : null),
        f.length ? h('ul', { class: 'findings' }, f.map((x) => {
          const lv = LEVEL[x.level] || LEVEL.info;
          return h('li', { class: `finding l-${LEVEL[x.level] ? x.level : 'info'}` },
            h('span', { class: 'ficon', 'aria-hidden': 'true' }, lv.icon),
            h('div', { class: 'ftitle' }, h('span', { class: 'sr-only' }, lv.label + ': '), x.title),
            x.detail ? h('div', { class: 'fdetail' }, x.detail) : null,
            x.fix ? h('div', { class: 'ffix' }, h('b', null, 'Fix: '), x.fix) : null);
        })) : h('p', { class: 'empty' }, 'No findings.'),
        (sec.raw || []).length ? h('details', { class: 'raw' },
          h('summary', null, `Raw output (${plural(sec.raw.length, 'command')})`),
          sec.raw.map(([cmd, out]) => h('details', { class: 'cmd' }, h('summary', null, cmd), h('pre', null, out || '(no output)')))) : null);
    }));
  }

  function doctorText() {
    const st = S.status || {};
    const lines = [`ItsAlwaysDNS doctor report, ${new Date(S.doctorAt).toString()}`];
    if (st.version) lines.push(`Version ${st.version} on ${st.platform}, interception mode ${st.interception && st.interception.mode}`);
    for (const sec of S.doctor || []) {
      lines.push('', `== ${sec.title} ==`);
      for (const f of sec.findings || []) {
        lines.push(`[${(f.level || 'info').toUpperCase()}] ${f.title}`);
        if (f.detail) lines.push(...f.detail.split('\n').map((l) => '    ' + l));
        if (f.fix) lines.push('    Fix: ' + f.fix);
      }
      for (const [cmd, out] of sec.raw || []) {
        lines.push('', `--- $ ${cmd}`, (out || '(no output)').replace(/\r\n?/g, '\n').replace(/\s+$/, ''));
      }
    }
    return lines.join('\n') + '\n';
  }

  function initDialog() {
    const dlg = $('#dlg');
    // A click on the backdrop (outside the dialog box) closes it.
    dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); });
  }

  function initDoctor() {
    $('#doc-run').addEventListener('click', runDoctor);
    $('#doc-copy').addEventListener('click', (e) => copyText(doctorText(), e.currentTarget));
  }

  // ================================================================ Form-based editing (servers, pools, rules, settings)
  // Every form action is applied on its own (like YogaDNS's dialogs): re-read the saved config as JSON,
  // check that the item being edited is unchanged, apply the edit, and PUT it back.
  const F = { config: null, loading: null, busy: false, editRules: false };
  const RESERVED = ['system', 'block', 'default'];
  const clone = (o) => JSON.parse(JSON.stringify(o));
  /** Deep equality that ignores key order (objects we rebuilt vs. the daemon's serialization). */
  const canon = (v) => (Array.isArray(v) ? v.map(canon) : v && typeof v === 'object'
    ? Object.keys(v).sort().reduce((o, k) => { if (v[k] !== undefined) o[k] = canon(v[k]); return o; }, {}) : v);
  const same = (a, b) => JSON.stringify(canon(a)) === JSON.stringify(canon(b));
  const arr = (cfg, key) => (Array.isArray(cfg[key]) ? cfg[key] : (cfg[key] = []));
  const sect = (cfg, key) => (cfg[key] && typeof cfg[key] === 'object' ? cfg[key] : (cfg[key] = {}));
  const eqi = (a, b) => String(a || '').toLowerCase() === String(b || '').toLowerCase();

  class Conflict extends Error {}

  function loadForm(force) {
    if (F.config && !force) return Promise.resolve(F.config);
    if (!F.loading) {
      F.loading = api('GET', '/config/json')
        .then((r) => { F.config = r.config || {}; return F.config; })
        .finally(() => { F.loading = null; });
    }
    return F.loading;
  }
  async function ensureForm() {
    await loadForm();
    if (!S.net) loadNetwork().then(fillIfaceList).catch(() => {});
    fillIfaceList();
    return F.config;
  }
  function fillIfaceList() {
    const names = new Set();
    for (const i of (S.net && S.net.interfaces) || []) { names.add(i.name); if (i.label) names.add(i.label); }
    $('#dl-ifaces').replaceChildren(...Array.from(names).sort().map((n) => h('option', { value: n })));
  }

  async function applyChange(what, mutate) {
    if (F.busy) throw new Error('Another change is still being saved; try again in a moment.');
    F.busy = true;
    document.body.classList.add('form-busy');
    try {
      const cfgNow = (await api('GET', '/config/json')).config || {};
      const extra = mutate(cfgNow);
      const r = await api('PUT', '/config/json', cfgNow);
      F.config = cfgNow;
      await loadForm(true).catch(() => {}); // the daemon's normalized view of what was saved
      const w = (r && r.warnings) || [];
      toast(`${what}.${extra ? ' ' + extra : ''}`, w.length ? 'warn' : 'ok', { detail: listDetail(w) });
      afterConfigChange(true);
    } catch (e) {
      if (e instanceof Conflict) loadForm(true).then(renderEditors).catch(() => {});
      throw e;
    } finally {
      F.busy = false;
      document.body.classList.remove('form-busy');
      renderEditors();
    }
  }
  /** For list buttons (enable, move, delete): errors become toasts. */
  async function quickApply(what, mutate) {
    if (F.busy) { toast('Still saving the previous change…', 'info', { ttl: 2500 }); forceRerender(); return; }
    try {
      await applyChange(what, mutate);
    } catch (e) {
      if (e.status !== 401) errorToast(e.message);
      forceRerender(); // undo optimistic control states (checkbox, select) that did not get saved
    }
  }
  function errorToast(msg) {
    const [first, ...rest] = String(msg).split('\n');
    toast(first, 'bad', { detail: rest.length ? h('pre', null, rest.join('\n')) : null });
  }
  function forceRerender() {
    $('#rules-edit-body')._sig = null;
    renderEditors();
  }

  /** Re-points rules, pool members and the Default rule from `from` to `to` (or counts them when `to` is null). */
  function references(cfg, name) {
    const refs = [];
    arr(cfg, 'rule').forEach((r, i) => { if (eqi(r.target, name)) refs.push(`rule "${r.name || '#' + (i + 1)}"`); });
    arr(cfg, 'pool').forEach((p) => { if ((p.servers || []).some((m) => eqi(m, name))) refs.push(`pool "${p.name}"`); });
    if (eqi(sect(cfg, 'defaults').fallback, name)) refs.push('the Default rule');
    return refs;
  }
  function renameRefs(cfg, from, to) {
    let n = 0;
    for (const r of arr(cfg, 'rule')) if (eqi(r.target, from)) { r.target = to; n++; }
    for (const p of arr(cfg, 'pool')) p.servers = (p.servers || []).map((m) => (eqi(m, from) ? (n++, to) : m));
    const d = sect(cfg, 'defaults');
    if (eqi(d.fallback, from)) { d.fallback = to; n++; }
    return n ? `Updated ${plural(n, 'reference')} to the new name.` : '';
  }
  function nameTaken(cfg, name, except) {
    return arr(cfg, 'server').concat(arr(cfg, 'pool')).some((x) => eqi(x.name, name) && !eqi(x.name, except));
  }

  // ---------------------------------------------------------------- small form toolkit
  let fieldSeq = 0;
  function fld(label, control, hint, wide) {
    if (!control.id) control.id = 'ff' + (++fieldSeq);
    const hintEl = hint ? h('small', { class: 'fhint', id: control.id + '-h' }, hint) : null;
    if (hintEl) control.setAttribute('aria-describedby', hintEl.id);
    return h('div', { class: 'field' + (wide ? ' wide' : '') }, h('label', { for: control.id }, label), control, hintEl);
  }
  const inp = (value, attrs) => h('input', Object.assign({ type: 'text', autocomplete: 'off', spellcheck: 'false', props: { value: value == null ? '' : String(value) } }, attrs));
  const area = (value, attrs) => h('textarea', Object.assign({ rows: 3, spellcheck: 'false', props: { value: value || '' } }, attrs));
  function sel(options, value) {
    const s = h('select', null, options.map((o) => (o.group
      ? h('optgroup', { label: o.group }, o.items.map(([v, l]) => h('option', { value: v }, l)))
      : h('option', { value: o[0] }, o[1]))));
    s.value = value == null ? '' : value;
    return s;
  }
  function box(checked) { const c = h('input', { type: 'checkbox' }); c.checked = !!checked; return c; }
  const checkFld = (control, label, hint) => h('div', { class: 'field wide' }, h('label', { class: 'check' }, control, label), hint ? h('small', { class: 'fhint' }, hint) : null);
  const words = (s) => String(s || '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
  const lines = (s) => String(s || '').split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  const domainList = (s) => String(s || '').split(/\r?\n|;/).map((x) => x.trim()).filter(Boolean);
  const optStr = (o, key, v) => { v = String(v || '').trim(); if (v) o[key] = v; else delete o[key]; };
  const optList = (o, key, list) => { if (list.length) o[key] = list; else delete o[key]; };
  const optFlag = (o, key, on, dflt) => { if (!!on === !!dflt) delete o[key]; else o[key] = !!on; };
  const fieldset = (title, ...kids) => h('fieldset', { class: 'fs' }, h('legend', null, title), h('div', { class: 'form-grid' }, kids));

  // ---------------------------------------------------------------- the edit dialog
  function openFormDialog(opts) {
    const dlg = $('#fdlg');
    $('#fdlg-title').textContent = opts.title;
    const err = h('div', { class: 'form-error', role: 'alert', hidden: true });
    $('#fdlg-body').replaceChildren(err, ...opts.body);
    $('#fdlg-remove').hidden = !opts.onRemove;
    $('#fdlg-remove').textContent = opts.removeLabel || 'Remove';
    $('#fdlg-save').textContent = opts.saveLabel || 'Save & apply';
    dlg._opts = opts;
    dlg._err = err;
    if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
    const first = $('#fdlg-body').querySelector('input:not([type="checkbox"]), select, textarea');
    if (first) first.focus();
  }
  function formError(msgs) {
    const err = $('#fdlg')._err;
    if (!err) return;
    msgs = [].concat(msgs).filter(Boolean);
    err.hidden = !msgs.length;
    err.replaceChildren(...(msgs.length === 1 ? [h('pre', null, msgs[0])] : [h('ul', null, msgs.map((m) => h('li', null, m)))]));
    if (msgs.length) err.scrollIntoView({ block: 'nearest' });
  }
  /** Collects [control, message] problems, marks the controls invalid, and returns the messages. */
  function check(problems) {
    for (const el of $$('[aria-invalid]', $('#fdlg-body'))) el.removeAttribute('aria-invalid');
    for (const [el, msg] of problems) if (el && msg) el.setAttribute('aria-invalid', 'true');
    const msgs = problems.filter(([, m]) => m).map(([, m]) => m);
    const firstBad = problems.find(([el, m]) => el && m);
    if (firstBad) firstBad[0].focus();
    return msgs;
  }

  function initFormDialog() {
    const dlg = $('#fdlg');
    dlg.addEventListener('click', (e) => { if (e.target === dlg || e.target.closest('[data-close]')) dlg.close(); });
    $('#fdlg-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const o = dlg._opts;
      if (!o) return;
      const problems = o.validate ? o.validate() : [];
      formError(problems);
      if (problems.length) return;
      const btn = $('#fdlg-save');
      if (!setBusy(btn, true)) return;
      try {
        await o.onSave();
        dlg.close();
      } catch (er) {
        if (er.status !== 401) formError(er.message);
      } finally {
        setBusy(btn, false);
      }
    });
    $('#fdlg-remove').addEventListener('click', async (e) => {
      const o = dlg._opts;
      if (!o || !o.onRemove) return;
      const btn = e.currentTarget;
      if (!setBusy(btn, true)) return;
      try {
        if (await o.onRemove() !== false) dlg.close();
      } catch (er) {
        if (er.status !== 401) formError(er.message);
      } finally {
        setBusy(btn, false);
      }
    });
  }

  // ---------------------------------------------------------------- servers
  const PROTO = {
    udp: 'Plain DNS over UDP (falls back to TCP for long answers)',
    tcp: 'Plain DNS over TCP',
    dot: 'DNS-over-TLS (port 853 unless given)',
    doh: 'DNS-over-HTTPS',
    doq: 'DNS-over-QUIC (port 853 unless given)',
    dnscrypt: 'DNSCrypt (from the stamp)',
    'stamp-doh': 'DNS-over-HTTPS (from the stamp)',
    'stamp-dot': 'DNS-over-TLS (from the stamp)',
    'stamp-doq': 'DNS-over-QUIC (from the stamp)',
    'stamp-plain': 'Plain DNS (from the stamp)',
    relay: 'This is a relay stamp: put it under Relays of a DNSCrypt server instead',
    stamp: 'DNS stamp',
    unknown: 'Not an IP address or a supported URL',
    '': 'Examples: 10.0.10.53 · 10.0.10.53:5353 · tcp://10.0.10.53 · tls://dns.example · https://dns.example/dns-query · quic://dns.example · sdns://…',
  };
  const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  const isIPv6 = (s) => /^[0-9a-f:.]+$/i.test(s) && s.includes(':') && s.split('::').length <= 2;
  const isPort = (p) => /^\d{1,5}$/.test(p) && +p > 0 && +p < 65536;
  function isIpPort(s) {
    let m = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
    if (m) return isIPv6(m[1]) && (m[2] == null || isPort(m[2]));
    if (isIPv6(s)) return true;
    m = /^([^:]+)(?::(\d+))?$/.exec(s);
    return !!m && IPV4.test(m[1]) && (m[2] == null || isPort(m[2]));
  }
  function stampKind(s) {
    try {
      let b = s.slice(7).replace(/-/g, '+').replace(/_/g, '/');
      while (b.length % 4) b += '=';
      const t = atob(b).charCodeAt(0);
      return { 0: 'stamp-plain', 1: 'dnscrypt', 2: 'stamp-doh', 3: 'stamp-dot', 4: 'stamp-doq', 0x81: 'relay' }[t] || 'stamp';
    } catch (_) { return 'unknown'; }
  }
  function protoOf(addr) {
    const a = String(addr || '').trim();
    const l = a.toLowerCase();
    if (!a) return '';
    if (l.startsWith('sdns://')) return stampKind(a);
    const scheme = /^([a-z]+):\/\/(.*)$/.exec(l);
    if (scheme) {
      const rest = scheme[2];
      if (!rest || /\s/.test(rest)) return 'unknown';
      return { https: 'doh', tls: 'dot', quic: 'doq', tcp: 'tcp', udp: 'udp' }[scheme[1]] || 'unknown';
    }
    return isIpPort(a) ? 'udp' : 'unknown';
  }
  const usesTls = (p) => ['dot', 'doh', 'doq', 'stamp-doh', 'stamp-dot', 'stamp-doq'].includes(p);
  const plainOrCrypt = (p) => ['udp', 'tcp', 'dnscrypt', 'stamp-plain'].includes(p);

  async function openServerDialog(name) {
    const cfg0 = await ensureForm();
    const orig = name != null ? arr(cfg0, 'server').find((s) => s.name === name) : null;
    if (name != null && !orig) { toast(`Server "${name}" is not in the config file.`, 'bad'); return; }
    const s = orig ? clone(orig) : {};
    const dflt = sect(cfg0, 'defaults').timeout_ms || 2500;
    const c = {
      name: inp(s.name, { required: true, placeholder: 'lab' }),
      enabled: box(s.enabled !== false),
      address: inp(s.address, { required: true, placeholder: '10.0.10.53' }),
      description: inp(s.description, { placeholder: 'Lab network DNS' }),
      bootstrap: inp((s.bootstrap || []).join(', '), { placeholder: '1.1.1.1, 1.0.0.1' }),
      tls_name: inp(s.tls_name, { placeholder: 'from the address' }),
      tls_insecure: box(s.tls_insecure),
      pins: area((s.pins || []).join('\n'), { rows: 2, placeholder: 'hex SHA-256, one per line' }),
      force_tcp: box(s.force_tcp),
      relays: area((s.relays || []).join('\n'), { rows: 2, placeholder: 'ip:port or sdns:// relay stamp, one per line' }),
      interface: inp(s.interface, { list: 'dl-ifaces', placeholder: 'any (routing table decides)' }),
      timeout_ms: inp(s.timeout_ms, { type: 'number', min: 1, step: 1, placeholder: `${dflt} (default)` }),
      probe: inp(s.probe, { placeholder: 'lab.example SOA (default: SOA of its first routed domain)' }),
    };
    const hint = h('small', { class: 'fhint', id: 'ff-addr-h' });
    c.address.setAttribute('aria-describedby', hint.id);
    const tlsBox = fieldset('TLS / HTTPS / QUIC',
      fld('Bootstrap IPs', c.bootstrap, 'Used to look up the server\'s own host name without asking DNS.'),
      fld('TLS name', c.tls_name, 'Overrides the name checked on the certificate (SNI).'),
      fld('Certificate pins', c.pins, 'Optional. One of these SHA-256 hashes must match a certificate in the chain.', true),
      checkFld(c.tls_insecure, 'Skip certificate verification (self-signed lab servers only)'));
    const tcpBox = fieldset('Transport', checkFld(c.force_tcp, 'Always use TCP'));
    const relayBox = fieldset('DNSCrypt anonymization', fld('Relays', c.relays, 'One is picked at random per query.', true));
    const update = () => {
      const p = protoOf(c.address.value);
      hint.textContent = PROTO[p] || PROTO.stamp;
      hint.classList.toggle('err-text', p === 'unknown' || p === 'relay');
      tlsBox.hidden = !usesTls(p);
      tcpBox.hidden = !plainOrCrypt(p);
      relayBox.hidden = p !== 'dnscrypt';
    };
    c.address.addEventListener('input', update);
    update();

    const validate = () => {
      const nm = c.name.value.trim();
      const p = protoOf(c.address.value);
      const t = c.timeout_ms.value.trim();
      const badPin = lines(c.pins.value).find((x) => !/^[0-9a-f]{64}$/i.test(x.replace(/:/g, '')));
      const badBoot = words(c.bootstrap.value).find((x) => !isIpPort(x));
      const badRelay = lines(c.relays.value).find((x) => !(x.startsWith('sdns://') || isIpPort(x)));
      return check([
        [c.name, !nm ? 'Name is required.' : RESERVED.includes(nm.toLowerCase()) ? `"${nm}" is reserved; pick another name.`
          : nameTaken(F.config, nm, orig && orig.name) ? `A server or pool named "${nm}" already exists.` : /\s/.test(nm) ? 'Names cannot contain spaces.' : null],
        [c.address, !c.address.value.trim() ? 'Address is required.' : p === 'unknown' ? 'Address: use an IP address (optionally :port) or a tcp://, tls://, https://, quic:// or sdns:// address.'
          : p === 'relay' ? 'Address: that is a relay stamp, not a server.' : null],
        [c.timeout_ms, t && !(Number.isInteger(+t) && +t > 0) ? 'Timeout must be a whole number of milliseconds.' : null],
        [c.probe, c.probe.value.trim() && !/^\S+(\s+[A-Za-z0-9]+)?$/.test(c.probe.value.trim()) ? 'Probe must be "name" or "name TYPE", e.g. lab.example SOA.' : null],
        [c.pins, usesTls(p) && badPin ? `Pin "${badPin}" is not a 64-character hex SHA-256.` : null],
        [c.bootstrap, usesTls(p) && badBoot ? `Bootstrap "${badBoot}" is not an IP address.` : null],
        [c.relays, p === 'dnscrypt' && badRelay ? `Relay "${badRelay}" is not ip:port or an sdns:// stamp.` : null],
      ]);
    };
    const build = () => {
      const p = protoOf(c.address.value);
      const o = orig ? clone(orig) : {};
      o.name = c.name.value.trim();
      o.address = c.address.value.trim();
      optStr(o, 'description', c.description.value);
      optStr(o, 'interface', c.interface.value);
      optStr(o, 'probe', c.probe.value.replace(/\s+/g, ' '));
      if (c.timeout_ms.value.trim()) o.timeout_ms = Number(c.timeout_ms.value); else delete o.timeout_ms;
      // Options that do not apply to this protocol are dropped rather than saved.
      optList(o, 'bootstrap', usesTls(p) ? words(c.bootstrap.value) : []);
      optStr(o, 'tls_name', usesTls(p) ? c.tls_name.value : '');
      optList(o, 'pins', usesTls(p) ? lines(c.pins.value).map((x) => x.replace(/:/g, '').toLowerCase()) : []);
      optFlag(o, 'tls_insecure', usesTls(p) && c.tls_insecure.checked, false);
      optFlag(o, 'force_tcp', plainOrCrypt(p) && c.force_tcp.checked, false);
      optList(o, 'relays', p === 'dnscrypt' ? lines(c.relays.value) : []);
      optFlag(o, 'enabled', c.enabled.checked, true);
      return o;
    };
    openFormDialog({
      title: orig ? `Edit server ${orig.name}` : 'Add server',
      body: [
        h('div', { class: 'form-grid' },
          fld('Name', c.name, 'Rules, pools and the log refer to it by this name.'),
          checkFld(c.enabled, 'Enabled', 'Disabled servers are kept in the file but not used or checked.'),
          h('div', { class: 'field wide' }, h('label', { for: c.address.id || (c.address.id = 'ff-addr') }, 'Address'), c.address, hint),
          fld('Description', c.description, null, true)),
        tlsBox, tcpBox, relayBox,
        fieldset('Connection and health',
          fld('Interface', c.interface, 'Send queries out this interface (name or local IP).'),
          fld('Timeout (ms)', c.timeout_ms),
          fld('Health probe', c.probe, 'What "Check" resolves: name and optional type.', true)),
      ],
      validate,
      onSave: async () => {
        const next = build();
        await applyChange(orig ? `Saved server ${next.name}` : `Added server ${next.name}`, (cfg) => {
          const list = arr(cfg, 'server');
          if (orig) {
            const i = list.findIndex((x) => x.name === orig.name);
            if (i < 0 || !same(list[i], orig)) throw new Conflict(`Server "${orig.name}" was changed in the config file since you opened it. Close this dialog and try again.`);
            list[i] = next;
            return next.name !== orig.name ? renameRefs(cfg, orig.name, next.name) : '';
          }
          if (nameTaken(cfg, next.name)) throw new Conflict(`A server or pool named "${next.name}" already exists.`);
          list.push(next);
          return '';
        });
      },
      onRemove: orig ? () => removeServer(orig) : null,
      removeLabel: 'Remove server',
    });
  }

  async function removeServer(orig) {
    const refs = references(F.config, orig.name);
    if (refs.length) {
      formError(`"${orig.name}" is still used by ${refs.join(', ')}. Point those at another server first, or disable this server instead.`);
      return false;
    }
    if (!window.confirm(`Remove server "${orig.name}" from the config?`)) return false;
    await applyChange(`Removed server ${orig.name}`, (cfg) => {
      const list = arr(cfg, 'server');
      const i = list.findIndex((x) => x.name === orig.name);
      if (i < 0 || !same(list[i], orig)) throw new Conflict(`Server "${orig.name}" was changed in the config file meanwhile; nothing was removed.`);
      list.splice(i, 1);
    });
    return true;
  }

  function setServerEnabled(name, on) {
    return quickApply(`${on ? 'Enabled' : 'Disabled'} server ${name}`, (cfg) => {
      const s = arr(cfg, 'server').find((x) => x.name === name);
      if (!s) throw new Conflict(`Server "${name}" is no longer in the config file.`);
      optFlag(s, 'enabled', on, true);
    });
  }

  // ---------------------------------------------------------------- pools
  const STRATEGIES = [
    ['failover', 'Failover: first healthy member, in order'],
    ['round-robin', 'Round-robin: rotate through healthy members'],
    ['random', 'Random healthy member (YogaDNS "balancing")'],
    ['fastest', 'Fastest: lowest recent latency (YogaDNS "redundancy")'],
    ['race', 'Race: ask all, take the first answer'],
  ];

  async function openPoolDialog(name) {
    const cfg0 = await ensureForm();
    const orig = name != null ? arr(cfg0, 'pool').find((p) => p.name === name) : null;
    if (name != null && !orig) { toast(`Pool "${name}" is not in the config file.`, 'bad'); return; }
    const p = orig ? clone(orig) : { servers: [], strategy: 'failover' };
    const members = [...(p.servers || [])];
    const c = {
      name: inp(p.name, { required: true, placeholder: 'staging-pool' }),
      strategy: sel(STRATEGIES, p.strategy || 'failover'),
      description: inp(p.description),
      add: h('select', { 'aria-label': 'Server to add' }),
    };
    const list = h('ol', { class: 'member-edit', 'aria-label': 'Members in order' });
    const health = (n) => { const sv = (S.servers || []).find((x) => eqi(x.name, n)); return sv && sv.health ? sv.health.state : 'unknown'; };
    const draw = (focusKey) => {
      list.replaceChildren(...members.map((m, i) => h('li', null,
        h('span', { class: 'order' }, `${i + 1}.`), statusTag(health(m)), h('span', { class: 'mname' }, m),
        h('span', { class: 'btn-row' },
          h('button', { class: 'btn xs', type: 'button', 'data-fk': 'up' + i, 'aria-label': `Move ${m} up`, disabled: i === 0, onclick: () => { [members[i - 1], members[i]] = [members[i], members[i - 1]]; draw('up' + (i - 1)); } }, '↑'),
          h('button', { class: 'btn xs', type: 'button', 'data-fk': 'dn' + i, 'aria-label': `Move ${m} down`, disabled: i === members.length - 1, onclick: () => { [members[i + 1], members[i]] = [members[i], members[i + 1]]; draw('dn' + (i + 1)); } }, '↓'),
          h('button', { class: 'btn xs', type: 'button', 'aria-label': `Remove ${m} from the pool`, onclick: () => { members.splice(i, 1); draw(); c.add.focus(); } }, '✕')))));
      if (!members.length) list.append(h('li', { class: 'muted' }, 'No members yet.'));
      const avail = arr(F.config, 'server').map((s) => s.name).filter((n) => !members.some((m) => eqi(m, n)));
      c.add.replaceChildren(...avail.map((n) => h('option', { value: n }, n)));
      addBtn.disabled = !avail.length;
      c.add.disabled = !avail.length;
      if (focusKey) {
        // Keep focus on the moved member: its other arrow when this one is now disabled (top/bottom).
        const i = focusKey.slice(2);
        const keys = [focusKey, (focusKey.startsWith('up') ? 'dn' : 'up') + i];
        const t = keys.map((k) => $$('[data-fk]', list).find((b) => b.dataset.fk === k)).find((b) => b && !b.disabled);
        if (t) t.focus();
      }
    };
    const addBtn = h('button', { class: 'btn sm', type: 'button', onclick: () => { if (c.add.value) { members.push(c.add.value); draw(); c.add.focus(); } } }, 'Add member');
    draw();
    openFormDialog({
      title: orig ? `Edit pool ${orig.name}` : 'Add pool',
      body: [
        h('div', { class: 'form-grid' },
          fld('Name', c.name, 'Rules use it as a target like a server.'),
          fld('Strategy', c.strategy),
          fld('Description', c.description, null, true)),
        h('fieldset', { class: 'fs' }, h('legend', null, 'Members'), list, h('div', { class: 'btn-row add-row' }, c.add, addBtn)),
      ],
      validate: () => {
        const nm = c.name.value.trim();
        return check([
          [c.name, !nm ? 'Name is required.' : RESERVED.includes(nm.toLowerCase()) ? `"${nm}" is reserved; pick another name.`
            : nameTaken(F.config, nm, orig && orig.name) ? `A server or pool named "${nm}" already exists.` : /\s/.test(nm) ? 'Names cannot contain spaces.' : null],
          [c.add, !members.length ? 'Add at least one member.' : null],
        ]);
      },
      onSave: async () => {
        const next = orig ? clone(orig) : {};
        next.name = c.name.value.trim();
        next.servers = [...members];
        next.strategy = c.strategy.value;
        optStr(next, 'description', c.description.value);
        await applyChange(orig ? `Saved pool ${next.name}` : `Added pool ${next.name}`, (cfg) => {
          const pools = arr(cfg, 'pool');
          if (orig) {
            const i = pools.findIndex((x) => x.name === orig.name);
            if (i < 0 || !same(pools[i], orig)) throw new Conflict(`Pool "${orig.name}" was changed in the config file since you opened it. Close this dialog and try again.`);
            pools[i] = next;
            return next.name !== orig.name ? renameRefs(cfg, orig.name, next.name) : '';
          }
          if (nameTaken(cfg, next.name)) throw new Conflict(`A server or pool named "${next.name}" already exists.`);
          pools.push(next);
          return '';
        });
      },
      onRemove: orig ? async () => {
        const refs = references(F.config, orig.name);
        if (refs.length) { formError(`"${orig.name}" is still used by ${refs.join(', ')}. Point those elsewhere first.`); return false; }
        if (!window.confirm(`Remove pool "${orig.name}"? Its servers stay.`)) return false;
        await applyChange(`Removed pool ${orig.name}`, (cfg) => {
          const pools = arr(cfg, 'pool');
          const i = pools.findIndex((x) => x.name === orig.name);
          if (i < 0 || !same(pools[i], orig)) throw new Conflict(`Pool "${orig.name}" was changed in the config file meanwhile; nothing was removed.`);
          pools.splice(i, 1);
        });
        return true;
      } : null,
      removeLabel: 'Remove pool',
    });
  }

  // ---------------------------------------------------------------- rules
  const ACTIONS = [
    ['forward', 'Forward (process): resolve with a server or pool'],
    ['system', 'Bypass (system): leave it to the DNS the OS chose'],
    ['block', 'Block'],
    ['answer', 'Answer locally with fixed records'],
  ];
  const BLOCK_MODES = [['zero', '0.0.0.0 / :: for addresses'], ['nxdomain', 'NXDOMAIN (no such domain)'], ['refused', 'REFUSED'], ['nodata', 'NODATA (empty answer)'], ['drop', 'Drop (client times out)']];
  function targetOptions(cfg, current, forFallback) {
    const servers = arr(cfg, 'server').map((s) => [s.name, `${s.name} (${s.address})${s.enabled === false ? ', disabled' : ''}`]);
    const pools = arr(cfg, 'pool').map((p) => [p.name, `${p.name} (pool, ${p.strategy || 'failover'})`]);
    const special = [['default', 'default: the interface\'s own DNS servers'], ['system', 'system: the DNS the OS chose (bypass)']];
    if (forFallback) special.push(['block', 'block: block everything else']);
    const opts = [];
    if (servers.length) opts.push({ group: 'Servers', items: servers });
    if (pools.length) opts.push({ group: 'Pools', items: pools });
    opts.push({ group: 'Special', items: special });
    const known = servers.concat(pools, special).some(([v]) => eqi(v, current));
    if (current && !known) opts.unshift([current, `${current} (not defined!)`]);
    if (!current && !forFallback) opts.unshift(['', 'Choose a server or pool…']);
    return opts;
  }
  function describeTarget(cfg, t, iface) {
    if (!t) return 'no target yet';
    if (eqi(t, 'system')) return 'the DNS server the OS chose (same as bypass)';
    if (eqi(t, 'default')) return `the DNS servers configured on ${iface || 'the default interface'}`;
    const s = arr(cfg, 'server').find((x) => eqi(x.name, t));
    if (s) return `server ${s.name} (${s.address})${s.enabled === false ? ' (disabled! the rule will be inactive)' : ''}`;
    const p = arr(cfg, 'pool').find((x) => eqi(x.name, t));
    if (p) return `pool ${p.name} (${p.strategy || 'failover'}: ${(p.servers || []).join(', ')})`;
    return `"${t}", which is not defined`;
  }
  function describeRule(cfg, r) {
    const d = sect(cfg, 'defaults');
    let s;
    if (r.action === 'system') s = 'Bypass: the query continues to the DNS server the OS chose.';
    else if (r.action === 'block') s = `Block: answer ${(BLOCK_MODES.find(([v]) => v === (r.block_mode || d.block_mode || 'zero')) || [0, '0.0.0.0'])[1]}.`;
    else if (r.action === 'answer') s = `Answer locally: ${(r.answers || []).join(', ') || 'no records yet'}.`;
    else s = `Resolve with ${describeTarget(cfg, r.target, r.interface)}${r.interface ? `, sending queries out ${r.interface}` : ''}.`;
    const w = r.when || {};
    const cond = [w.interface && `interface ${w.interface} is up`, w.dns_suffix && `a network has DNS suffix ${w.dns_suffix}`, w.ssid && `Wi-Fi is ${w.ssid}`].filter(Boolean);
    if (cond.length) s += ` Only while ${cond.join(' and ')}.`;
    if ((r.types || []).length) s += ` Only for ${r.types.join(', ')} queries.`;
    if (r.enabled === false) s += ' (Disabled.)';
    return s;
  }

  /** mode: 'edit' | 'add' | 'clone'. `index` is the rule being edited (or cloned). */
  async function openRuleDialog(mode, index) {
    const cfg0 = await ensureForm();
    const rules = arr(cfg0, 'rule');
    const src = index != null ? rules[index] : null;
    if (index != null && !src) { toast('That rule is no longer in the config file.', 'bad'); return; }
    const r = src ? clone(src) : { action: 'forward', domains: [] };
    if (mode === 'clone') r.name = `${r.name || (r.domains || [])[0] || 'rule'} (copy)`;
    const w = r.when || {};
    const d = sect(cfg0, 'defaults');
    const c = {
      name: inp(r.name, { placeholder: 'Lab' }),
      enabled: box(r.enabled !== false),
      domains: area((r.domains || []).join('\n'), { rows: 4, placeholder: 'lab.example\n*.corp.example\n=host.example.com\n/^db\\d+\\.lab\\./' }),
      files: area((r.domain_files || []).join('\n'), { rows: 1, placeholder: 'optional: /path/to/hosts.txt' }),
      action: sel(ACTIONS, r.action || 'forward'),
      target: sel(targetOptions(cfg0, r.target), r.target || ''),
      interface: inp(r.interface, { list: 'dl-ifaces', placeholder: 'any' }),
      when_if: inp(w.interface, { list: 'dl-ifaces', placeholder: 'e.g. PANGP* or utun*' }),
      when_suffix: inp(w.dns_suffix, { placeholder: 'e.g. corp.example' }),
      when_ssid: inp(w.ssid, { placeholder: 'Wi-Fi name' }),
      types: inp((r.types || []).join(', '), { placeholder: 'all types (or e.g. A, AAAA)' }),
      answers: area((r.answers || []).join('\n'), { rows: 3, placeholder: 'A 10.0.0.5\nAAAA ::1\nCNAME host.example\nTXT some text' }),
      block_mode: sel([['', `Default (${d.block_mode || 'zero'})`]].concat(BLOCK_MODES), r.block_mode || ''),
      ttl: inp(r.ttl, { type: 'number', min: 0, step: 1, placeholder: `${d.answer_ttl != null ? d.answer_ttl : 60} (default)` }),
      cache: box(r.cache !== false),
      reject_unsigned: box(r.reject_unsigned),
    };
    const fwd = fieldset('Forward to',
      fld('Target', c.target, 'A server or pool, or a special target.'),
      fld('Interface', c.interface, 'Send this rule\'s queries out this interface; the rule is skipped while it is down.'),
      checkFld(c.cache, 'Cache answers'),
      checkFld(c.reject_unsigned, 'Reject answers that are not DNSSEC-validated (AD bit)'));
    const blk = fieldset('Block', fld('Response', c.block_mode));
    const ans = fieldset('Answer', fld('Records', c.answers, 'One per line: TYPE value.', true));
    const ttlBox = fieldset('Synthesized answers', fld('TTL (seconds)', c.ttl));
    const effective = h('p', { class: 'effective-hint', 'aria-live': 'polite' });
    const read = () => {
      const o = src ? clone(src) : {}; // keeps fields this form does not know about
      optStr(o, 'name', c.name.value);
      o.domains = domainList(c.domains.value);
      optList(o, 'domain_files', lines(c.files.value));
      o.action = c.action.value;
      const a = o.action;
      if (a === 'forward') o.target = c.target.value; else delete o.target;
      optStr(o, 'interface', a === 'forward' ? c.interface.value : '');
      optFlag(o, 'cache', a !== 'forward' || c.cache.checked, true);
      optFlag(o, 'reject_unsigned', a === 'forward' && c.reject_unsigned.checked, false);
      optStr(o, 'block_mode', a === 'block' ? c.block_mode.value : '');
      optList(o, 'answers', a === 'answer' ? lines(c.answers.value) : []);
      if ((a === 'block' || a === 'answer') && c.ttl.value.trim() !== '') o.ttl = Number(c.ttl.value); else delete o.ttl;
      const wn = {};
      optStr(wn, 'interface', c.when_if.value);
      optStr(wn, 'dns_suffix', c.when_suffix.value);
      optStr(wn, 'ssid', c.when_ssid.value);
      if (Object.keys(wn).length) o.when = wn; else delete o.when;
      optList(o, 'types', words(c.types.value).map((t) => t.toUpperCase()));
      optFlag(o, 'enabled', c.enabled.checked, true);
      return o;
    };
    const update = () => {
      const a = c.action.value;
      fwd.hidden = a !== 'forward';
      blk.hidden = a !== 'block';
      ans.hidden = a !== 'answer';
      ttlBox.hidden = !(a === 'block' || a === 'answer');
      effective.textContent = describeRule(F.config, read());
    };
    for (const el of Object.values(c)) el.addEventListener(el.type === 'checkbox' || el.tagName === 'SELECT' ? 'change' : 'input', update);
    update();

    const validate = () => {
      const o = read();
      const t = c.ttl.value.trim();
      const badType = (o.types || []).find((x) => !/^[A-Z0-9]+$/.test(x));
      const badAns = (o.answers || []).find((x) => !/^[A-Za-z0-9]+\s+\S/.test(x));
      return check([
        [c.domains, !o.domains.length && !(o.domain_files || []).length ? 'Add at least one domain pattern (or a domain file).' : null],
        [c.target, o.action === 'forward' && !o.target ? 'Choose a target server or pool.' : null],
        [c.answers, o.action === 'answer' && !(o.answers || []).length ? 'Add at least one record to answer with.' : badAns && o.action === 'answer' ? `"${badAns}" should look like "A 10.0.0.5".` : null],
        [c.types, badType ? `"${badType}" is not a query type.` : null],
        [c.ttl, t && !(Number.isInteger(+t) && +t >= 0) ? 'TTL must be a whole number of seconds.' : null],
      ]);
    };
    const title = mode === 'edit' ? `Edit rule ${src.name || '#' + (index + 1)}` : mode === 'clone' ? `Clone rule ${src.name || '#' + (index + 1)}` : 'Add rule';
    openFormDialog({
      title,
      saveLabel: mode === 'edit' ? 'Save & apply' : 'Add & apply',
      body: [
        h('div', { class: 'form-grid' },
          fld('Name', c.name, 'Shown in the log and the rule list.'),
          checkFld(c.enabled, 'Enabled'),
          fld('Domains', c.domains, 'One pattern per line (or ;-separated): example.com covers subdomains too; *.x subdomains only; =host exact; /regex/; * everything.', true),
          fld('Domain files', c.files, 'Optional pattern files, one path per line.', true),
          fld('Action', c.action, null, true)),
        fwd, blk, ans, ttlBox,
        fieldset('Only when (optional)',
          fld('Interface is up', c.when_if),
          fld('DNS suffix present', c.when_suffix),
          fld('Wi-Fi network', c.when_ssid),
          fld('Query types', c.types, 'Comma-separated; empty means all.')),
        h('div', { class: 'callout st-info effective-box' }, shape('info'), h('div', { class: 'body' }, h('div', { class: 'title' }, 'Effective behavior'), effective)),
      ],
      validate,
      onSave: async () => {
        const next = read();
        const label = next.name || next.domains[0] || 'rule';
        await applyChange(mode === 'edit' ? `Saved rule ${label}` : `Added rule ${label}`, (cfg) => {
          const list = arr(cfg, 'rule');
          if (mode === 'add') { list.push(next); return ''; }
          if (!same(list[index], src)) throw new Conflict('The rules in the config file changed since you opened this dialog. Close it and try again.');
          if (mode === 'edit') list[index] = next; else list.splice(index + 1, 0, next);
          return '';
        });
      },
      onRemove: mode === 'edit' ? () => deleteRule(index, true) : null,
      removeLabel: 'Delete rule',
    });
  }

  /** Applies a change to rule `i`, checking it is still the rule the user sees. */
  function ruleChange(i, what, fn) {
    const seen = clone(arr(F.config, 'rule')[i]);
    return quickApply(what, (cfg) => {
      const list = arr(cfg, 'rule');
      if (!same(list[i], seen)) throw new Conflict('The rules in the config file changed meanwhile; the list has been reloaded. Try again.');
      fn(list);
    });
  }
  async function deleteRule(i, fromDialog) {
    const r = arr(F.config, 'rule')[i];
    if (!r) return false;
    if (!window.confirm(`Delete rule "${r.name || (r.domains || [])[0] || '#' + (i + 1)}"?`)) return false;
    if (fromDialog) {
      const seen = clone(r);
      await applyChange(`Deleted rule ${r.name || '#' + (i + 1)}`, (cfg) => {
        const list = arr(cfg, 'rule');
        if (!same(list[i], seen)) throw new Conflict('The rules in the config file changed meanwhile; nothing was deleted.');
        list.splice(i, 1);
      });
    } else {
      await ruleChange(i, `Deleted rule ${r.name || '#' + (i + 1)}`, (list) => list.splice(i, 1));
    }
    return true;
  }

  function renderRulesEdit() {
    const on = F.editRules;
    $('#rules-edit-wrap').hidden = !on;
    $('#rules-view-wrap').hidden = on;
    $('#btn-add-rule').hidden = !on;
    $('#rules-edit-note').hidden = !on;
    const b = $('#btn-edit-rules');
    b.setAttribute('aria-pressed', on ? 'true' : 'false');
    b.textContent = on ? 'Done editing' : 'Edit rules';
    if (!on || !F.config) return;
    const cfg = F.config;
    const rules = arr(cfg, 'rule');
    const live = S.rules || [];
    const fb = sect(cfg, 'defaults').fallback || 'system';
    swap($('#rules-edit-body'), JSON.stringify([rules, live, fb, arr(cfg, 'server').map((s) => [s.name, s.address, s.enabled]), arr(cfg, 'pool')]), () => {
      const rows = rules.map((r, i) => {
        const name = r.name || `#${i + 1} ${(r.domains || [])[0] || ''}`;
        const st = live.find((x) => x.index === i);
        const en = box(r.enabled !== false);
        en.setAttribute('aria-label', `Enable rule ${name}`);
        en.dataset.fk = 'en' + i;
        en.dataset.edit = '';
        en.addEventListener('change', () => ruleChange(i, `${en.checked ? 'Enabled' : 'Disabled'} rule ${name}`, (list) => optFlag(list[i], 'enabled', en.checked, true)));
        const btn = (label, key, aria, fn, disabled) => h('button', { class: 'btn xs', type: 'button', 'data-fk': key + i, 'data-edit': '', 'aria-label': aria, disabled, onclick: fn }, label);
        return h('tr', { class: r.enabled === false ? 'is-disabled' : null },
          cell('#', String(i + 1), 'num'),
          cell('On', en),
          cell('Rule', [h('div', { class: 'rule-name' }, h('span', { class: 'rule-idx', 'aria-hidden': 'true' }, `${i + 1}. `), name), st ? ruleStatus(st) : null,
            h('div', { class: 'edit-actions row-actions' },
              btn('Edit', 'ed', `Edit ${name}`, () => openRuleDialog('edit', i)),
              btn('Clone', 'cl', `Clone ${name}`, () => openRuleDialog('clone', i)),
              btn('Delete', 'de', `Delete ${name}`, () => { if (!F.busy) deleteRule(i).catch((e) => errorToast(e.message)); }))]),
          cell('Domains', [chips(r.domains || [], 6), (r.domain_files || []).length ? chips(r.domain_files, 3, 'file') : null]),
          cell('Action', actionBadge(r.action || 'forward')),
          cell('Target', r.action === 'answer' ? chips(r.answers || [], 3) : r.target ? h('code', null, r.target) : dash()),
          cell('When', whenParts(r).length ? chips(whenParts(r), 0, 'plain') : h('span', { class: 'na' }, 'always')),
          cell('Order', h('div', { class: 'edit-actions' },
            btn('↑', 'up', `Move ${name} up`, () => { F.focusKey = 'up' + (i - 1); ruleChange(i, `Moved ${name} up`, (list) => list.splice(i - 1, 0, list.splice(i, 1)[0])); }, i === 0),
            btn('↓', 'dn', `Move ${name} down`, () => { F.focusKey = 'dn' + (i + 1); ruleChange(i, `Moved ${name} down`, (list) => list.splice(i + 1, 0, list.splice(i, 1)[0])); }, i === rules.length - 1))));
      });
      const fsel = sel(targetOptions(cfg, fb, true), fb);
      fsel.setAttribute('aria-label', 'Default rule target');
      fsel.dataset.fk = 'fallback';
      fsel.dataset.edit = '';
      fsel.addEventListener('change', () => {
        const v = fsel.value;
        quickApply(`Default rule now goes to ${v}`, (c2) => { sect(c2, 'defaults').fallback = v; });
      });
      rows.push(h('tr', { class: 'default-rule' },
        cell('#', '—', 'num'),
        cell('On', h('span', { class: 'na' }, 'always')),
        cell('Rule', h('div', { class: 'rule-name' }, 'Default')),
        cell('Domains', chips(['*'])),
        cell('Action', actionBadge(fb === 'system' ? 'system' : fb === 'block' ? 'block' : 'forward')),
        cell('Target', fsel),
        cell('When', h('span', { class: 'na' }, 'no other rule matched')),
        cell('Order', h('span', { class: 'muted' }, 'last'))));
      return rows;
    });
    if (F.focusKey) {
      const t = $$('[data-fk]', $('#rules-edit-body')).find((e) => e.dataset.fk === F.focusKey);
      if (t && !F.busy) { (t.disabled ? t.closest('td').querySelector('button:not([disabled])') || t : t).focus({ preventScroll: true }); F.focusKey = null; }
    }
  }

  // ---------------------------------------------------------------- basic settings (Config view)
  const MODES = [
    ['auto', 'auto: best mechanism for this OS'], ['pf', 'pf: capture all port-53 traffic (macOS)'], ['supplemental', 'supplemental: per-domain resolvers (macOS)'],
    ['resolver-files', 'resolver-files: /etc/resolver files (macOS)'], ['override', 'override: replace the primary resolver (macOS, experimental)'],
    ['nrpt', 'nrpt: per-domain policy rules (Windows)'], ['adapter', 'adapter: point adapters at ItsAlwaysDNS (Windows)'],
    ['resolved', 'resolved: systemd-resolved routing domains (Linux)'], ['none', 'none: do not touch system DNS'],
  ];
  const setCtl = {};
  let setDirty = false;
  function renderSettings(force) {
    if (!F.config || (setDirty && !force)) return;
    const cfg = F.config;
    const ic = sect(clone(cfg), 'interception');
    const d = cfg.defaults || {};
    Object.assign(setCtl, {
      mode: sel(MODES, ic.mode || 'auto'),
      skip: inp((ic.skip_interfaces || ic.pf_skip_interfaces || []).join(', '), { placeholder: 'e.g. bridge100, vmnet*' }),
      block: sel(BLOCK_MODES, d.block_mode || 'zero'),
      ttl_min: inp(d.ttl_min != null ? d.ttl_min : 0, { type: 'number', min: 0, step: 1, 'aria-label': 'Minimum answer TTL in seconds (0 = off)' }),
      ttl_max: inp(d.ttl_max != null ? d.ttl_max : 0, { type: 'number', min: 0, step: 1, 'aria-label': 'Maximum answer TTL in seconds (0 = off)' }),
      skip_down: box(d.skip_rules_when_interface_down !== false),
      cache: box(!cfg.cache || cfg.cache.enabled !== false),
      secure: sel([['unmanaged', 'unmanaged: leave browsers alone'], ['disable', 'disable: keep Secure DNS (DoH) off']], (cfg.browsers && cfg.browsers.secure_dns) || 'unmanaged'),
    });
    $('#set-fields').replaceChildren(
      fld('Interception mode', setCtl.mode, 'How the OS resolver is steered to ItsAlwaysDNS.'),
      fld('Interfaces never intercepted', setCtl.skip, 'Comma-separated names or globs (skip_interfaces).'),
      fld('Block response', setCtl.block, 'Used by block rules that do not choose their own. Built-in default: 0.0.0.0 (like YogaDNS).'),
      h('div', { class: 'field two' }, h('span', { class: 'flabel' }, 'Clamp answer TTLs (seconds, 0 = off)'),
        h('div', { class: 'pair' }, h('label', null, 'min ', setCtl.ttl_min), h('label', null, 'max ', setCtl.ttl_max))),
      fld('Browser Secure DNS policy', setCtl.secure, 'See the Browsers view.'),
      checkFld(setCtl.cache, 'Cache answers'),
      checkFld(setCtl.skip_down, 'Skip rules whose interface is down',
        'Off = fail closed: those names get SERVFAIL instead of leaking to another network.'));
    $('#set-error').hidden = true;
    setDirty = false;
  }
  function initSettings() {
    const form = $('#set-form');
    form.addEventListener('input', () => { setDirty = true; });
    form.addEventListener('change', () => { setDirty = true; });
    $('#set-reset').addEventListener('click', () => { setDirty = false; renderSettings(true); });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!F.config) return;
      const err = $('#set-error');
      const mn = setCtl.ttl_min.value.trim() || '0';
      const mx = setCtl.ttl_max.value.trim() || '0';
      const bad = [mn, mx].some((v) => !(Number.isInteger(+v) && +v >= 0)) ? 'TTL limits must be whole numbers of seconds.'
        : +mx && +mn > +mx ? 'The minimum TTL is larger than the maximum.' : null;
      err.hidden = !bad;
      err.replaceChildren(bad || '');
      if (bad) return;
      const btn = $('#set-save');
      if (!setBusy(btn, true)) return;
      try {
        await applyChange('Saved settings', (cfg) => {
          const ic = sect(cfg, 'interception');
          ic.mode = setCtl.mode.value;
          delete ic.pf_skip_interfaces;
          ic.skip_interfaces = words(setCtl.skip.value);
          const d = sect(cfg, 'defaults');
          d.block_mode = setCtl.block.value;
          d.ttl_min = +mn;
          d.ttl_max = +mx;
          d.skip_rules_when_interface_down = setCtl.skip_down.checked;
          sect(cfg, 'cache').enabled = setCtl.cache.checked;
          sect(cfg, 'browsers').secure_dns = setCtl.secure.value;
        });
        setDirty = false;
        renderSettings(true);
      } catch (er) {
        if (er.status !== 401) { err.hidden = false; err.replaceChildren(h('pre', null, er.message)); }
      } finally {
        setBusy(btn, false);
      }
    });
  }

  function renderEditors() {
    if (F.editRules) renderRulesEdit();
    renderSettings();
  }

  function initEditors() {
    initFormDialog();
    initSettings();
    const run = (fn) => {
      if (F.busy) { toast('Still saving the previous change…', 'info', { ttl: 2500 }); return; }
      Promise.resolve().then(fn).catch((er) => { if (er && er.status !== 401) errorToast(er.message || String(er)); });
    };
    const guard = (fn) => () => run(fn);
    $('#btn-add-server').addEventListener('click', guard(() => openServerDialog(null)));
    $('#btn-add-pool').addEventListener('click', guard(() => openPoolDialog(null)));
    $('#btn-add-rule').addEventListener('click', guard(() => openRuleDialog('add', null)));
    $('#srv-list').addEventListener('click', (e) => {
      const ed = e.target.closest('button[data-edit-server]');
      const en = e.target.closest('button[data-enable-server]');
      if (ed) run(() => openServerDialog(ed.dataset.editServer));
      else if (en) run(() => setServerEnabled(en.dataset.enableServer, true));
    });
    $('#pool-list').addEventListener('click', (e) => {
      const ed = e.target.closest('button[data-edit-pool]');
      if (ed) run(() => openPoolDialog(ed.dataset.editPool));
    });
    $('#btn-edit-rules').addEventListener('click', guard(async () => {
      F.editRules = !F.editRules;
      store.set('rules.edit', F.editRules);
      if (F.editRules) await loadForm(true);
      renderRulesEdit();
    }));
    F.editRules = !!store.get('rules.edit', false);
  }
  onShow.rules = () => { if (F.editRules) loadForm(true).then(renderRulesEdit).catch(() => {}); else renderRulesEdit(); };

  // ================================================================ misc helpers
  function download(name, text, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = h('a', { href: url, download: name, hidden: true });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  async function copyText(text, btn) {
    let ok = false;
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch (_) {
      const ta = h('textarea', { readonly: true, class: 'sr-only' });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      try { ok = document.execCommand('copy'); } catch (__) { ok = false; }
      ta.remove();
      if (btn) btn.focus();
    }
    toast(ok ? 'Copied to the clipboard.' : 'Copy failed: your browser blocked clipboard access.', ok ? 'ok' : 'bad', { ttl: 3000 });
  }

  // ================================================================ start
  function start() {
    initTabs();
    initOverview();
    initServers();
    initRules();
    initLog();
    initConfig();
    initBrowsers();
    initDoctor();
    initDialog();
    initEditors();

    if (!TOKEN || TOKEN.includes('{{')) {
      banner('token', 'bad', 'This page has no API token. Open the dashboard from the running daemon (http://127.0.0.1:5380/) rather than from a file.');
    }

    if (!routeFromHash(false)) showView(store.get('view', 'overview'), { force: true });
    renderHeader();
    renderHero();

    document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
    setInterval(tick, 250);
    setInterval(() => {
      for (const el of $$('[data-ago]')) {
        const t = ago(Number(el.dataset.ago));
        if (el.textContent !== t) el.textContent = t;
      }
      updateCountdowns();
      updateUptime();
    }, 1000);
    tick(true);
  }

  start();
})();

// The stored logs (kartal-logs): a search of the lines, with a histogram
// and counts by label to narrow it; the patterns of the lines; the lines by
// pod; and the sources that send them. The search the pages share is in the
// address (x), so that it reloads and can be sent to someone. app.js hands
// in its helpers (ui), and puts the counts by label (logFacets) in the
// sidebar, under the pages: one column of choices, not two.

export const LOG_VIEWS = ['logsearch', 'logpatterns', 'logpods', 'logsources'];

const LEVELS = ['error', 'warn', 'info', 'debug', ''];
const FACETS = ['level', 'source', 'namespace', 'workload', 'pod', 'container', 'node', 'host', 'file'];
const RANGES = ['5m', '15m', '1h', '6h', '24h', '7d'];
const PAGE = 300;

// What the pages keep across redraws: the last search (for a page opened
// without one), the lines shown and asked for, and the live tail.
const lg = { lastX: '', key: '', extra: [], open: new Set(), context: {}, live: false, timer: 0, fresh: new Set(), facetAll: new Set() };

function defaults() {
  return { text: '', range: '1h', from: '', to: '', filters: {}, levels: [] };
}

export function parseX(x) {
  const s = defaults();
  if (!x) return s;
  try {
    const v = JSON.parse(x);
    if (typeof v.text === 'string') s.text = v.text;
    if (RANGES.includes(v.range)) s.range = v.range;
    if (/^\d+$/.test(v.from || '')) s.from = v.from;
    if (/^\d+$/.test(v.to || '')) s.to = v.to;
    if (v.filters && typeof v.filters === 'object') {
      for (const [k, vals] of Object.entries(v.filters)) if (Array.isArray(vals) && vals.length) s.filters[k] = vals.map(String);
    }
    if (Array.isArray(v.levels)) s.levels = v.levels.filter(l => LEVELS.includes(l));
  } catch { /* a broken address is a new search */ }
  return s;
}

export function encodeX(s) {
  const out = {};
  if (s.text) out.text = s.text;
  if (s.from) {
    out.from = s.from;
    if (s.to) out.to = s.to;
  } else if (s.range !== '1h') out.range = s.range;
  const filters = Object.fromEntries(Object.entries(s.filters).filter(([, v]) => v && v.length));
  if (Object.keys(filters).length) out.filters = filters;
  if (s.levels.length) out.levels = s.levels;
  return Object.keys(out).length ? JSON.stringify(out) : '';
}

const MS = { m: 60000, h: 3600000, d: 86400000 };
const nsOf = ms => String(BigInt(Math.round(ms)) * 1000000n);
const msOf = ns => Number(BigInt(ns) / 1000000n);

// span is the search's time in nanoseconds, as text.
function span(s) {
  if (s.from) return { from: s.from, to: s.to || '' };
  const m = /^(\d+)([mhd])$/.exec(s.range);
  return { from: nsOf(Date.now() - Number(m[1]) * MS[m[2]]), to: '' };
}

function query(s, extra) {
  return Object.assign({ ...span(s), filters: s.filters, levels: s.levels, text: s.text }, extra);
}

// loadLogs asks the server for what a page shows. A search it cannot
// read comes back as the page's error, with the search to correct.
export async function loadLogs(view, x, api, signal) {
  if (view !== 'logsources') {
    if (!x && lg.lastX) x = lg.lastX;
    lg.lastX = x || '';
  }
  const s = parseX(x);
  const key = view + '\u0000' + (x || '');
  if (key !== lg.key) {
    lg.key = key;
    lg.extra = [];
    lg.extraStreams = {};
    lg.fresh = new Set();
    lg.open = new Set();
    lg.context = {};
  }
  try {
    switch (view) {
      case 'logsearch': {
        const res = await api('logs/search', { method: 'POST', body: query(s, { limit: PAGE, buckets: 90, facets: true }), signal });
        return { s, x, res, facets: res.facets };
      }
      case 'logpatterns': {
        // The patterns come without counts by label: a search of its own
        // brings them.
        const [res, counts] = await Promise.all([
          api('logs/patterns', { method: 'POST', body: query(s), signal }),
          api('logs/search', { method: 'POST', body: query(s, { limit: 1, facets: true }), signal }),
        ]);
        return { s, x, res, facets: counts.facets };
      }
      case 'logpods': {
        const res = await api('logs/search', { method: 'POST', body: query(s, { limit: 1, perStream: true, facets: true }), signal });
        return { s, x, res, facets: res.facets };
      }
      default:
        return { s, x, res: await api('logs/sources', { signal }) };
    }
  } catch (e) {
    if (e.name === 'AbortError' || e.status !== 400) throw e;
    return { s, x, error: e.message };
  }
}

// go opens a page of the logs with a search. One with nothing in it is
// "{}", since a page opened without a search shows the last one.
function go(ui, view, s) {
  const to = ui.routeHash({ view, x: encodeX(s) || '{}', rest: [] });
  // The same search again: its lines may be others by now.
  if (to === location.hash) ui.refresh();
  else location.hash = to;
}

// searchNamespaces are the namespaces the search of x keeps to (the last
// search's, for a page opened without one), for the namespace picker.
export function searchNamespaces(x) {
  return parseX(x || lg.lastX).filters.namespace || [];
}

// inNamespace is that search kept to one namespace, or to none: the
// workload, pod or container it picked in the one before go with it.
export function inNamespace(x, ns) {
  const s = parseX(x || lg.lastX);
  const filters = { ...s.filters };
  for (const k of ['namespace', 'workload', 'pod', 'container']) delete filters[k];
  if (ns) filters.namespace = [ns];
  return encodeX({ ...s, filters }) || '{}';
}

export function renderLogs(view, data, ui) {
  const { h, t } = ui;
  if (view !== 'logsearch' || (data.s && data.s.from)) stopLive();
  const s = data.s;
  if (view === 'logsources') return renderSources(data.res, ui);
  const parts = [searchBar(view, s, ui, data.facets)];
  if (data.error) {
    parts.push(h('section', { class: 'panel' }, h('div', { class: 'issue' }, h('div', { class: 'what' },
      h('div', { class: 'status-bad' }, '⚠ ' + t('lg.badQuery')), h('div', { class: 'detail mono' }, data.error)))));
    return parts;
  }
  if (data.res && data.res.truncated) parts.push(h('div', { class: 'banner' }, t('lg.truncated')));
  switch (view) {
    case 'logsearch': parts.push(renderSearch(data, ui)); break;
    case 'logpatterns': parts.push(renderPatterns(data, ui)); break;
    case 'logpods': parts.push(renderPods(data, ui)); break;
  }
  return parts;
}

// ---------------------------------------------------------------- the search bar

function searchBar(view, s, ui, facets) {
  const { h, t } = ui;
  // How many lines each level has, the others' filters kept: a level the
  // search finds nothing of shows 0, so that "no lines" explains itself.
  const counts = facets ? Object.fromEntries((facets.level || []).map(v => [v.value, v.count])) : null;
  // What is typed and not searched for yet outlives a redraw, which live
  // lines bring every two seconds.
  const of = encodeX(s);
  const typed = v => { lg.typed = { of, text: v }; };
  const input = h('input', { type: 'search', class: 'mono lg-text', 'data-keep': 'lg-text',
    value: lg.typed && lg.typed.of === of ? lg.typed.text : s.text, placeholder: t('lg.placeholder'), spellcheck: 'false',
    'aria-label': t('lg.text'), oninput: e => typed(e.target.value), onkeydown: e => { if (e.key === 'Enter') run(); } });
  const range = h('select', { 'aria-label': t('lg.range'), onchange: () => run() },
    s.from ? h('option', { value: 'custom', selected: true }, customText(s, ui)) : null,
    RANGES.map(r => h('option', { value: r, selected: !s.from && r === s.range }, t('lg.last', r))));
  const run = (change) => {
    const next = { ...s, text: input.value.trim(), filters: { ...s.filters }, levels: [...s.levels] };
    if (range.value !== 'custom') Object.assign(next, { range: range.value, from: '', to: '' });
    if (change) change(next);
    lg.typed = null;
    go(ui, view, next);
  };
  const levelChip = l => {
    const on = s.levels.includes(l);
    return h('button', { type: 'button', class: 'chip lg-level-chip lv-' + (l || 'none') + (on ? ' active' : ''),
      onclick: () => run(n => { n.levels = on ? n.levels.filter(x => x !== l) : [...n.levels, l]; }) }, t('lg.level.' + (l || 'none')),
      counts ? h('span', { class: 'lg-lcount' }, num(counts[l] || 0)) : null);
  };
  const filters = Object.entries(s.filters).flatMap(([k, vals]) => vals.map(v => h('span', { class: 'label-chip lg-filter' },
    h('span', { class: 'muted' }, t('lg.f.' + k) + ' = '), v,
    h('button', { type: 'button', class: 'chip-x', title: t('lg.remove'), onclick: () => run(n => {
      n.filters[k] = n.filters[k].filter(x => x !== v);
      if (!n.filters[k].length) delete n.filters[k];
    }) }, '✕'))));
  return h('section', { class: 'panel lg-bar' },
    h('div', { class: 'lg-row' }, input, range, h('button', { type: 'button', class: 'btn primary', onclick: () => run() }, t('lg.search')),
      view === 'logsearch' ? h('button', { type: 'button', class: lg.live ? 'chip active' : 'chip', disabled: s.from ? true : null,
        title: s.from ? t('lg.liveRange') : t('lg.liveHint'),
        onclick: () => { lg.live ? stopLive() : startLive(ui); ui.redraw(); } }, (lg.live ? '● ' : '○ ') + t('lg.live')) : null),
    h('div', { class: 'lg-row' }, LEVELS.map(levelChip), filters.length ? h('span', { class: 'lg-sep' }) : null, filters,
      filters.length || s.levels.length || s.text ? h('button', { type: 'button', class: 'link-button muted', onclick: () => go(ui, view, { ...defaults(), range: s.range, from: s.from, to: s.to }) }, t('lg.clear')) : null),
    h('details', { class: 'lg-help' }, h('summary', { class: 'muted' }, t('lg.syntax')),
      h('table', { class: 'flat' }, h('tbody', null, [
        ['timeout "connection refused"', 'lg.syn.words'], ['-healthz', 'lg.syn.not'], ['/ORA-\\d+/', 'lg.syn.regex'],
        ['status=500 user!=admin', 'lg.syn.field'], ['duration_ms>1000 code>=400', 'lg.syn.number'], ['path~^/api/', 'lg.syn.match'],
      ].map(([ex, k]) => h('tr', null, h('td', { class: 'mono' }, h('button', { type: 'button', class: 'link-button',
        onclick: () => { input.value = (input.value ? input.value + ' ' : '') + ex.split(' ')[0]; typed(input.value); input.focus(); } }, ex)), h('td', null, t(k))))))));
}

function customText(s, ui) {
  const f = new Date(msOf(s.from)).toLocaleString();
  return s.to ? f + ' – ' + new Date(msOf(s.to)).toLocaleTimeString() : ui.t('lg.since', f);
}

// ---------------------------------------------------------------- the lines

function renderSearch(data, ui) {
  const { h, t } = ui;
  const res = data.res;
  const lines = lg.fresh.size || lg.extra.length ? mergeLines(res.lines, lg.extra) : res.lines;
  const streams = Object.assign({}, res.streams, lg.extraStreams || {});
  return h('div', { class: 'lg-main' },
      h('section', { class: 'panel' },
        h('div', { class: 'db-list-head' },
          h('strong', null, t('lg.total', num(res.total))),
          h('span', { class: 'muted' }, ' · ' + t('lg.took', res.tookMs)),
          h('span', { class: 'grow' }),
          lines.length ? h('button', { type: 'button', class: 'btn small', onclick: () => ui.download(lines.map(l => lineText(l, streams)).join('\n'), 'logs.txt') }, t('lg.download')) : null),
        res.histogram ? histogram(res.histogram, data, ui) : null),
      h('section', { class: 'panel lg-lines' },
        lines.length ? lines.map(l => lineRow(l, streams, data, ui)) : h('div', { class: 'empty-note' }, t('lg.none')),
        lines.length >= PAGE && lines.length < 5000 ? h('div', { class: 'dialog-actions' },
          h('button', { type: 'button', class: 'btn', onclick: () => older(lines, data, ui) }, t('lg.older'))) : null));
}

function num(n) {
  return Number(n || 0).toLocaleString();
}

// idOf tells a line from the others: a file has many of one moment, some as
// long as each other.
const idOf = l => l.s + ':' + l.t + ':' + l.m;

function newestFirst(a, b) {
  if (a.t.length !== b.t.length) return b.t.length - a.t.length;
  return a.t < b.t ? 1 : a.t > b.t ? -1 : 0;
}

// mergeLines are the lines of a search with those asked for since, the
// newest first, whenever each came.
export function mergeLines(a, b) {
  const seen = new Set();
  const out = [];
  for (const list of [b.filter(x => lg.fresh.has(x)), a, b.filter(x => !lg.fresh.has(x))]) {
    const mine = list.filter(l => !seen.has(idOf(l)));
    for (const l of mine) {
      seen.add(idOf(l));
      out.push(l);
    }
  }
  return out.sort(newestFirst);
}

// older adds the page of lines before the last one shown.
async function older(lines, data, ui) {
  const last = lines[lines.length - 1];
  const key = lg.key;
  const page = to => ui.api('logs/search', { method: 'POST', body: query(data.s, { limit: PAGE, to, from: span(data.s).from }) });
  try {
    // More of the last one's moment may not have fitted on the page.
    let res = await page(last.t);
    const shown = new Set(lines.map(idOf));
    let more = res.lines.filter(l => !shown.has(idOf(l)));
    if (!more.length) {
      res = await page(String(BigInt(last.t) - 1n));
      more = res.lines;
    }
    if (key !== lg.key) return; // another search by now
    if (!more.length) {
      ui.toast(ui.t('lg.none'));
      return;
    }
    lg.extra.push(...more);
    lg.extraStreams = Object.assign(lg.extraStreams || {}, res.streams);
    ui.redraw();
  } catch (e) {
    ui.toast(e.message, true);
  }
}

function where(l, ui) {
  if (!l) return '?';
  if (l.pod) return (l.namespace ? l.namespace + '/' : '') + l.pod + (l.container ? ' · ' + l.container : '');
  return (l.host || l.source) + (l.file ? ' · ' + l.file.split('/').pop() : '');
}

function lineText(l, streams) {
  const st = streams[l.s] || {};
  return new Date(msOf(l.t)).toISOString() + ' ' + (l.l || '-') + ' ' + where(st) + ' ' + l.m;
}

function timeOf(ns) {
  const d = new Date(msOf(ns));
  const p = (n, w = 2) => String(n).padStart(w, '0');
  return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds()) + '.' + p(d.getMilliseconds(), 3);
}

// lowered is text in lower case, letter for letter: the Turkish İ would
// become two, and what comes after it be marked beside itself.
const lowered = text => text.replace(/\u0130/g, 'i').toLowerCase();

// words are the plain words of a search, to mark in the lines.
function words(text) {
  return (text.match(/"[^"]+"|\S+/g) || []).filter(w => !w.startsWith('-') && !/^\/.*\/$/.test(w) && !/^[\w.@-]+(=|!=|~|[<>]=?)/.test(w))
    .map(w => lowered(w.replace(/^"|"$/g, ''))).filter(w => w.length > 1);
}

function marked(h, text, ws) {
  if (!ws.length) return text;
  const lower = lowered(text);
  const out = [];
  let i = 0;
  while (i < text.length) {
    let best = -1;
    let len = 0;
    for (const w of ws) {
      const j = lower.indexOf(w, i);
      if (j >= 0 && (best < 0 || j < best)) { best = j; len = w.length; }
    }
    if (best < 0) break;
    out.push(text.slice(i, best), h('mark', null, text.slice(best, best + len)));
    i = best + len;
  }
  out.push(text.slice(i));
  return out;
}

function lineRow(l, streams, data, ui) {
  const { h, t } = ui;
  const st = streams[l.s] || {};
  const key = idOf(l);
  const open = lg.open.has(key);
  const ws = words(data.s.text);
  const multi = l.m.includes('\n');
  const first = multi && !open ? l.m.split('\n').slice(0, 3).join('\n') : l.m;
  const row = h('div', { class: 'lg-line lv-' + (l.l || 'none') + (open ? ' open' : '') + (lg.fresh.has(l) ? ' fresh' : '') },
    h('button', { type: 'button', class: 'lg-head', 'aria-expanded': open ? 'true' : 'false', onclick: () => {
      if (open) lg.open.delete(key);
      else lg.open.add(key);
      ui.redraw();
    } },
    h('span', { class: 'lg-time mono', title: new Date(msOf(l.t)).toLocaleString() }, timeOf(l.t)),
    h('span', { class: 'lg-lv' }, l.l ? t('lg.level.' + l.l) : '·'),
    h('span', { class: 'lg-where', title: [st.source, st.namespace, st.workload, st.pod, st.container, st.node, st.host, st.file].filter(Boolean).join(' · ') }, where(st)),
    h('span', { class: 'lg-msg mono' + (l.e ? ' stderr' : '') }, marked(h, first, ws), multi && !open ? h('span', { class: 'muted' }, ' …') : null)),
    open ? lineDetail(l, st, data, ui) : null);
  return row;
}

// lineDetail is a line opened: its fields, its labels to search by, and
// the lines around it.
function lineDetail(l, st, data, ui) {
  const { h, t } = ui;
  const key = idOf(l);
  let fields = null;
  const trimmed = l.m.trim();
  if (trimmed.startsWith('{')) {
    try { fields = flatten(JSON.parse(trimmed)); } catch { /* not JSON after all */ }
  }
  const addText = piece => go(ui, 'logsearch', { ...data.s, text: (data.s.text ? data.s.text + ' ' : '') + piece });
  const addFilter = (k, v) => go(ui, 'logsearch', { ...data.s, filters: { ...data.s.filters, [k]: [v] } });
  const ctx = lg.context[key];
  return h('div', { class: 'lg-detail' },
    fields ? h('table', { class: 'flat lg-fields' }, h('tbody', null, Object.entries(fields).slice(0, 80).map(([k, v]) => h('tr', null,
      h('td', { class: 'mono muted' }, k),
      h('td', { class: 'mono' }, String(v)),
      h('td', null, typeof v !== 'object' ? h('button', { type: 'button', class: 'link-button small-text', title: t('lg.byField'),
        onclick: () => addText(k + '=' + (/\s/.test(String(v)) ? JSON.stringify(String(v)) : String(v))) }, '＋') : null)))))
      : h('pre', { class: 'mono lg-full' }, l.m),
    h('div', { class: 'chips lg-labels' }, FACETS.filter(f => f !== 'level' && st[f]).map(f => h('button', { type: 'button', class: 'label-chip clickable',
      title: t('lg.onlyThis'), onclick: () => addFilter(f, st[f]) }, h('span', { class: 'muted' }, t('lg.f.' + f) + ' '), st[f]))),
    h('div', { class: 'dialog-actions' },
      h('button', { type: 'button', class: 'btn small', onclick: () => ui.copyText(l.m) }, t('lg.copy')),
      h('button', { type: 'button', class: 'btn small', onclick: () => loadContext(l, key, ui) }, ctx ? t('lg.contextAgain') : t('lg.context'))),
    ctx ? centred(h('div', { class: 'lg-context' }, ctx.error ? h('div', { class: 'status-bad' }, ctx.error)
      : ctx.lines.map(c => h('div', { class: 'lg-ctx-line mono lv-' + (c.l || 'none') + (c.t === l.t && c.m === l.m ? ' here' : '') },
        h('span', { class: 'lg-time' }, timeOf(c.t)), ' ', c.m)))) : null);
}

// centred scrolls a box of lines to the one they are around, once it is
// on the page.
function centred(box) {
  requestAnimationFrame(() => {
    const here = box.querySelector('.here');
    if (here) box.scrollTop = here.offsetTop - box.clientHeight / 2 + here.clientHeight / 2;
  });
  return box;
}

function flatten(obj, prefix = '', out = {}) {
  for (const [k, v] of Object.entries(obj || {})) {
    if (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(out).length < 200) flatten(v, prefix + k + '.', out);
    else out[prefix + k] = Array.isArray(v) ? JSON.stringify(v) : v;
  }
  return out;
}

async function loadContext(l, key, ui) {
  try {
    lg.context[key] = await ui.api('logs/context', { method: 'POST', body: { stream: l.s, time: l.t, before: 25, after: 25 } });
  } catch (e) {
    lg.context[key] = { error: e.message };
  }
  ui.redraw();
}

// ---------------------------------------------------------------- the histogram

function histogram(hg, data, ui) {
  const { t } = ui;
  const svgNS = 'http://www.w3.org/2000/svg';
  const n = hg.counts.length;
  const W = 900;
  const H = 70;
  const totals = hg.counts.map(c => c.reduce((a, b) => a + b, 0));
  const top = Math.max(1, ...totals);
  const svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('class', 'lg-hist');
  svg.setAttribute('preserveAspectRatio', 'none');
  const bw = W / n;
  // Stacked: errors at the bottom, where they are seen first.
  const order = [4, 3, 2, 1, 0];
  const cls = ['none', 'debug', 'info', 'warn', 'error'];
  const step = BigInt(hg.step);
  const start = BigInt(hg.start);
  hg.counts.forEach((c, i) => {
    let y = H;
    const from = start + step * BigInt(i);
    const g = document.createElementNS(svgNS, 'g');
    g.setAttribute('class', 'lg-hbar');
    const title = document.createElementNS(svgNS, 'title');
    title.textContent = new Date(msOf(String(from))).toLocaleString() + ' — ' + totals[i].toLocaleString() + ' ' + t('lg.lines') +
      order.filter(l => c[l]).map(l => '\n' + t('lg.level.' + cls[l]) + ': ' + c[l].toLocaleString()).join('');
    g.append(title);
    const hit = document.createElementNS(svgNS, 'rect');
    Object.entries({ x: i * bw, y: 0, width: bw, height: H, class: 'lg-hit' }).forEach(([k, v]) => hit.setAttribute(k, v));
    g.append(hit);
    for (const l of order) {
      if (!c[l]) continue;
      const bh = Math.max(1, (c[l] / top) * (H - 4));
      y -= bh;
      const r = document.createElementNS(svgNS, 'rect');
      Object.entries({ x: i * bw + 0.5, y, width: Math.max(1, bw - 1), height: bh, class: 'lv-' + cls[l] }).forEach(([k, v]) => r.setAttribute(k, v));
      g.append(r);
    }
    // A bar's time, searched on its own.
    g.addEventListener('click', () => go(ui, 'logsearch', { ...data.s, from: String(from), to: String(from + step) }));
    svg.append(g);
  });
  // The times are not in the drawing, whose width is stretched to the page's.
  const axis = ui.h('div', { class: 'lg-axis' }, [0, Math.floor(n / 2), n - 1].map(i => {
    const d = new Date(msOf(String(start + step * BigInt(i))));
    return ui.h('span', null, (n * Number(step) > 86400e9 ? d.toLocaleDateString() + ' ' : '') + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
  }));
  return ui.h('div', { class: 'lg-hist-wrap', title: t('lg.zoom') }, svg, axis);
}

// ---------------------------------------------------------------- the counts

// logFacets are the counts by label of a page's search, for the sidebar:
// a value picked narrows the search, on the page it is on. The levels'
// are on the chips of the search bar.
// The groups of the filters that are open, kept in this browser; at first,
// Namespace alone.
const OPEN_KEY = 'kartal.logs.openFilters';
function openGroups() {
  if (!lg.openGroups) {
    let saved = null;
    try { saved = JSON.parse(localStorage.getItem(OPEN_KEY)); } catch { /* none kept */ }
    lg.openGroups = new Set(Array.isArray(saved) ? saved : ['namespace']);
  }
  return lg.openGroups;
}
function toggleGroup(f) {
  const open = openGroups();
  if (open.has(f)) open.delete(f);
  else open.add(f);
  try { localStorage.setItem(OPEN_KEY, JSON.stringify([...open])); } catch { /* kept for this page only */ }
}

// logFacets are the filters of a page's search, for the sidebar: a group
// for each label (source, namespace, workload, pod...), opened and closed
// by its name, its values ticked to narrow the search on the page it is
// on. A group counts its values as if nothing of it were ticked, so that
// more can be; the others count within what is ticked. The levels' counts
// are on the chips of the search bar.
export function logFacets(view, data, ui) {
  if (!data || !data.facets || !data.s || view === 'logsources') return null;
  const { h, t } = ui;
  const s = data.s;
  const all = data.facets;
  const groups = FACETS.filter(f => f !== 'level' && ((all[f] && all[f].length) || (s.filters[f] || []).length));
  if (!groups.length) return null;
  const open = openGroups();
  return [h('h3', null, h('span', null, t('lg.filters'))), groups.map(f => {
    const chosen = s.filters[f] || [];
    const listed = all[f] || [];
    // What is ticked is listed even when the time holds none of its lines,
    // so that it can be unticked.
    const vals = [...chosen.filter(c => !listed.some(v => v.value === c)).map(c => ({ value: c, count: 0 })), ...listed];
    const top = Math.max(1, ...vals.map(v => v.count));
    const isOpen = open.has(f);
    const toggle = v => {
      const next = { ...s, filters: { ...s.filters }, levels: [...s.levels] };
      const cur = next.filters[f] || [];
      next.filters[f] = cur.includes(v) ? cur.filter(x => x !== v) : [...cur, v];
      if (!next.filters[f].length) delete next.filters[f];
      go(ui, view, next);
    };
    const head = h('button', { type: 'button', class: 'lg-fhead', 'aria-expanded': String(isOpen),
      onclick: () => { toggleGroup(f); ui.redraw(); } },
      h('span', { class: 'lg-caret' }, isOpen ? '▾' : '▸'),
      h('span', { class: 'lg-ftitle' }, t('lg.f.' + f)),
      chosen.length ? h('span', { class: 'lg-fpicked', title: t('lg.picked', chosen.length) }, chosen.length) : null,
      h('span', { class: 'lg-fn', title: t('lg.values', listed.length) }, num(listed.length)));
    if (!isOpen) {
      // Closed, a group still shows what is ticked in it, to take away.
      return h('div', { class: 'lg-facet' }, head,
        chosen.length ? h('div', { class: 'lg-fchosen' }, chosen.map(v => h('span', { class: 'label-chip', title: v }, v,
          h('button', { type: 'button', class: 'chip-x', title: t('lg.remove'), onclick: () => toggle(v) }, '✕')))) : null);
    }
    const many = lg.facetAll.has(f);
    const q = ((lg.facetQ || {})[f] || '').trim().toLowerCase();
    // A long list has a search; so does one that a search shortens, so
    // that it can be emptied.
    const searchable = vals.length > 8 || !!q;
    const items = vals.map((v, i) => {
      const on = chosen.includes(v.value);
      return h('button', { type: 'button', class: 'lg-fv' + (on ? ' active' : ''), title: v.value, 'aria-pressed': String(on),
        'data-v': v.value.toLowerCase(), hidden: q ? !v.value.toLowerCase().includes(q) : !many && i >= 8, onclick: () => toggle(v.value) },
        h('span', { class: 'lg-fbar', style: { width: Math.max(2, (v.count / top) * 100) + '%' } }),
        h('span', { class: 'lg-check' }, on ? '✓' : ''),
        h('span', { class: 'lg-fname' }, v.value),
        h('span', { class: 'lg-fcount' }, num(v.count)),
        v.errors ? h('span', { class: 'lg-ferr', title: t('lg.errors') }, num(v.errors)) : null);
    });
    const more = vals.length > 8 ? h('button', { type: 'button', class: 'link-button small-text lg-fmore', hidden: !!q,
      onclick: () => { many ? lg.facetAll.delete(f) : lg.facetAll.add(f); ui.redraw(); } },
      many ? t('lg.fewer') : t('lg.more', vals.length - 8)) : null;
    // A long list is searched where it is, without drawing the page again.
    const find = searchable ? h('input', { type: 'search', class: 'filter lg-ffind', 'data-group': f, value: (lg.facetQ || {})[f] || '',
      placeholder: t('lg.findIn', t('lg.f.' + f)), 'aria-label': t('lg.findIn', t('lg.f.' + f)),
      oninput: e => {
        lg.facetQ = Object.assign(lg.facetQ || {}, { [f]: e.target.value });
        const w = e.target.value.trim().toLowerCase();
        items.forEach((b, i) => { b.hidden = w ? !b.dataset.v.includes(w) : !many && i >= 8; });
        if (more) more.hidden = !!w;
      } }) : null;
    return h('div', { class: 'lg-facet open' }, head, find, items, more);
  })];
}

// ---------------------------------------------------------------- live

// LATE is how far back the live tail looks for lines that came late: a
// server sends its own a little after another, or its clock is behind.
const LATE = 20000;

// The newest lines, every two seconds, on top of those shown; and every
// third time those that came late, where their time puts them.
function startLive(ui) {
  stopLive();
  lg.live = true;
  const loop = lg.loop = {};
  let turn = 0;
  const tick = async () => {
    if (!lg.live || lg.loop !== loop) return;
    if (ui.view() !== 'logsearch') {
      stopLive();
      return;
    }
    const data = ui.data();
    if (data && data.res && !data.error) {
      const key = lg.key;
      const shown = mergeLines(data.res.lines, lg.extra);
      const newest = shown.length ? shown[0].t : nsOf(Date.now() - 5000);
      const ask = extra => ui.api('logs/search', { method: 'POST', body: query(data.s, extra) });
      try {
        const got = [await ask({ from: String(BigInt(newest) + 1n), to: '', asc: true, limit: 500 })];
        // The newest first, as the rest: those of one moment too.
        got[0].lines.reverse();
        if (++turn % 3 === 0) {
          // From now when that is earlier: a server whose clock is ahead
          // would hide what the others say.
          const at = Math.min(msOf(newest), Date.now()) - LATE;
          got.push(await ask({ from: nsOf(at), to: newest, limit: 1000 }));
        }
        if (key === lg.key && lg.live && lg.loop === loop) {
          const have = new Set(shown.map(idOf));
          // What is older than a full page is on the next one, not late.
          const last = shown.length >= PAGE ? shown[shown.length - 1] : null;
          const added = got.flatMap(r => r.lines).filter(l => !have.has(idOf(l)) && !(last && newestFirst(l, last) > 0));
          if (added.length) {
            for (const l of added) lg.fresh.add(l);
            lg.extra = [...added.sort(newestFirst), ...lg.extra].slice(0, 3000);
            for (const r of got) lg.extraStreams = Object.assign(lg.extraStreams || {}, r.streams);
            if (!ui.selecting()) ui.redraw();
          }
        }
      } catch { /* the next tick tries again */ }
    }
    if (lg.live && lg.loop === loop) lg.timer = setTimeout(tick, 2000);
  };
  lg.timer = setTimeout(tick, 500);
}

function stopLive() {
  lg.live = false;
  clearTimeout(lg.timer);
}

// ---------------------------------------------------------------- patterns

function renderPatterns(data, ui) {
  const { h, t } = ui;
  const res = data.res;
  const streams = res.streams || {};
  return h('section', { class: 'panel' },
    h('div', { class: 'db-list-head' }, h('strong', null, t('lg.patternCount', res.patterns.length, num(res.lines))),
      h('span', { class: 'muted' }, ' · ' + t('lg.took', res.tookMs))),
    h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('lg.patternsHint')))),
    res.patterns.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat lg-patterns' },
      h('thead', null, h('tr', null, h('th', null, t('lg.count')), h('th', null, t('lg.levels')), h('th', null, t('lg.pattern')),
        h('th', null, t('lg.where')), h('th', null, t('lg.lastSeen')))),
      h('tbody', null, res.patterns.map(p => {
        const key = 'p:' + p.template;
        const open = lg.open.has(key);
        return [h('tr', { class: 'clickable', onclick: () => { open ? lg.open.delete(key) : lg.open.add(key); ui.redraw(); } },
          h('td', { class: 'num' }, num(p.count)),
          h('td', null, levelBar(h, p.levels, p.count)),
          h('td', { class: 'mono lg-template' }, p.template),
          h('td', { class: 'small-text' }, (p.sources || []).slice(0, 3).map(x => h('div', null, x.value, h('span', { class: 'muted' }, ' ' + num(x.count))))),
          h('td', { class: 'small-text', title: new Date(msOf(p.last)).toLocaleString() }, ui.ago(msOf(p.last)))),
        open ? h('tr', null, h('td', { colspan: '5' },
          h('pre', { class: 'mono lg-full' }, p.sample.m),
          h('div', { class: 'muted small-text' }, where(streams[p.sample.s]) + ' · ' + new Date(msOf(p.sample.t)).toLocaleString()),
          h('div', { class: 'dialog-actions' }, h('button', { type: 'button', class: 'btn small', onclick: () => go(ui, 'logsearch', { ...data.s, text: [data.s.text, phrase(p.template, p.sample.m)].filter(Boolean).join(' ') }) }, t('lg.showLines'))))) : null];
      })))) : h('div', { class: 'empty-note' }, t('lg.none')));
}

// levelBar is a thin bar of the levels of some lines.
function levelBar(h, levels, total) {
  const cls = ['none', 'debug', 'info', 'warn', 'error'];
  return h('div', { class: 'lg-lvbar' }, [4, 3, 2, 1, 0].filter(l => levels[l]).map(l => h('span', {
    class: 'lv-' + cls[l], style: { width: (levels[l] / Math.max(1, total)) * 100 + '%' }, title: cls[l] + ': ' + levels[l],
  })));
}

// phrase is the longest steady part of a pattern, to search its lines by. It
// is quoted, so that nothing in it means something to the search: a - before
// it, a = in it. What a JSON line may write in another way than its message
// reads (quotes, a letter as \u0131) is no part of it.
function phrase(template, sample) {
  const split = String(sample || '').trim().startsWith('{') ? /#|"…"|[^ -~]|["\\'<>&+`]/ : /#|"…"|["\\]/;
  const parts = template.split(split).map(p => p.trim()).filter(p => p.length > 2);
  parts.sort((a, b) => b.length - a.length);
  return parts.length ? '"' + parts[0].slice(0, 80).trim() + '"' : '';
}

// ---------------------------------------------------------------- by pod

function renderPods(data, ui) {
  const { h, t } = ui;
  const rows = (data.res.perStream || []).slice();
  const sortBy = lg.podSort || 'count';
  rows.sort((a, b) => sortBy === 'errors' ? (b.levels[4] - a.levels[4] || b.count - a.count) : sortBy === 'last' ? (Number(BigInt(b.last) - BigInt(a.last))) : b.count - a.count);
  // A workload's pods together: their sum first, then each.
  const groups = new Map();
  for (const r of rows) {
    const l = r.labels;
    const g = l.pod ? l.source + '/' + l.namespace + '/' + (l.workload || l.pod) : l.source + '/' + l.host;
    if (!groups.has(g)) groups.set(g, { labels: l, rows: [], count: 0, levels: [0, 0, 0, 0, 0], last: '0' });
    const gr = groups.get(g);
    gr.rows.push(r);
    gr.count += r.count;
    r.levels.forEach((n, i) => { gr.levels[i] += n; });
    if (BigInt(r.last) > BigInt(gr.last)) gr.last = r.last;
  }
  const sortChip = (k, label) => h('button', { type: 'button', class: sortBy === k ? 'chip active' : 'chip', onclick: () => { lg.podSort = k; ui.redraw(); } }, label);
  const open = l => go(ui, 'logsearch', { ...data.s, filters: Object.fromEntries(['source', 'namespace', 'pod', 'container', 'host', 'file'].filter(f => l[f]).map(f => [f, [l[f]]])) });
  return h('section', { class: 'panel' },
    h('div', { class: 'db-list-head' }, h('strong', null, t('lg.streams', rows.length, num(data.res.total))), h('span', { class: 'grow' }),
      sortChip('count', t('lg.byLines')), sortChip('errors', t('lg.byErrors')), sortChip('last', t('lg.byLast'))),
    rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, h('th', null, t('lg.where')), h('th', null, t('lg.f.container')), h('th', { class: 'num' }, t('lg.lines')),
        h('th', { class: 'num' }, t('lg.level.error')), h('th', { class: 'num' }, t('lg.level.warn')), h('th', null, t('lg.levels')), h('th', null, t('lg.lastSeen')))),
      h('tbody', null, [...groups.values()].flatMap(g => {
        const l = g.labels;
        const head = h('tr', { class: 'lg-group' },
          h('td', { colspan: '2' }, h('strong', null, l.pod ? (l.workload || l.pod) : l.host), h('span', { class: 'muted' }, ' · ' + (l.pod ? l.source + ' / ' + l.namespace : l.source))),
          h('td', { class: 'num' }, num(g.count)), h('td', { class: 'num status-bad' }, g.levels[4] ? num(g.levels[4]) : ''),
          h('td', { class: 'num status-warn' }, g.levels[3] ? num(g.levels[3]) : ''), h('td', null, levelBar(h, g.levels, g.count)),
          h('td', { class: 'small-text' }, ui.ago(msOf(g.last))));
        return [head, ...g.rows.map(r => h('tr', { class: 'clickable', onclick: () => open(r.labels) },
          h('td', { class: 'lg-indent' }, r.labels.pod || r.labels.file), h('td', { class: 'mono' }, r.labels.container || ''),
          h('td', { class: 'num' }, num(r.count)), h('td', { class: 'num status-bad' }, r.levels[4] ? num(r.levels[4]) : ''),
          h('td', { class: 'num status-warn' }, r.levels[3] ? num(r.levels[3]) : ''), h('td', null, levelBar(h, r.levels, r.count)),
          h('td', { class: 'small-text', title: new Date(msOf(r.last)).toLocaleString() }, ui.ago(msOf(r.last)))))];
      })))) : h('div', { class: 'empty-note' }, t('lg.none')));
}

// ---------------------------------------------------------------- sources

function renderSources(res, ui) {
  const { h, t } = ui;
  const st = res.store;
  const stale = x => !x.stats || Date.now() - new Date(x.stats.lastPush).getTime() > 120000;
  return [
    h('section', { class: 'panel' },
      h('h2', null, t('lg.sources')),
      res.sources.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
        h('thead', null, h('tr', null, h('th', null, t('lg.source')), h('th', null, t('lg.kind')), h('th', { class: 'num' }, t('lg.perMinute')),
          h('th', { class: 'num' }, t('lg.sinceStart')), h('th', null, t('lg.lastPush')), h('th', { class: 'num' }, t('lg.dropped')))),
        h('tbody', null, res.sources.map(x => h('tr', null,
          h('td', null, h('a', { class: 'ns-link', href: ui.routeHash({ view: 'logsearch', x: encodeX({ ...defaults(), filters: { source: [x.name] } }), rest: [] }) }, h('strong', null, x.name))),
          h('td', null, x.cluster ? t('lg.kindCluster') : t('lg.kindServers')),
          h('td', { class: 'num' }, x.stats ? num(x.stats.perMinute) : '—'),
          h('td', { class: 'num' }, x.stats ? num(x.stats.lines) + ' · ' + ui.bytes(x.stats.bytes) : '—'),
          h('td', null, x.stats ? h('span', { class: stale(x) ? 'status-warn' : 'status-ok' }, ui.ago(x.stats.lastPush)) : h('span', { class: 'muted' }, t('lg.notSince'))),
          h('td', { class: 'num' }, x.stats && x.stats.dropped ? h('span', { class: 'status-warn', title: t('lg.droppedHint') }, num(x.stats.dropped)) : '')))))) :
        h('div', { class: 'empty-note' }, t('lg.noSources'))),
    st ? h('section', { class: 'panel' },
      h('h2', null, t('lg.storage')),
      h('div', { class: 'lg-stats' }, [
        [t('lg.used'), ui.bytes(st.bytes) + (st.maxBytes ? ' / ' + ui.bytes(st.maxBytes) : '')],
        [t('lg.lines'), num(st.lines)],
        [t('lg.streamCount'), num(st.streams)],
        [t('lg.oldest'), st.oldest ? new Date(msOf(st.oldest)).toLocaleString() : '—'],
        [t('lg.retention'), t('lg.days', Math.round(st.retentionSeconds / 86400))],
        [t('lg.waiting'), num(st.waiting)],
      ].map(([k, v]) => h('div', null, h('div', { class: 'muted small-text' }, k), h('div', { class: 'lg-stat' }, v))))) : null,
    h('section', { class: 'panel' },
      h('h2', null, t('lg.addServer')),
      h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('lg.addServerHint')))),
      h('pre', { class: 'mono lg-full' }, 'KARTAL_LOGS_URL=https://logs.example.org\nKARTAL_LOGS_TOKEN=<' + t('lg.tokenOf') + '>\n' +
        'KARTAL_LOGSHIP_FILES=/opt/jboss/server/default/log/server.log,/var/log/nginx/*.log\nkartal-logship')),
  ];
}

// The network map: how traffic reaches the pods, left to right: where it
// comes in, the routes, the Services and what is behind them, with what is
// wrong on the way. The server works out what leads to what (netmap.go);
// this draws it a namespace at a time and lights up the path of a box that
// is pointed at or chosen. app.js hands in its helpers (ui).

const SVG = 'http://www.w3.org/2000/svg';
const COLUMNS = ['nm.colEntry', 'nm.colRoute', 'nm.colService', 'nm.colBackend'];
// Kinds that are no Kubernetes kind, by the word for them.
const KIND_WORD = { EntryPoint: 'nm.kindEntry', IngressClass: 'nm.kindClass', Address: 'nm.kindAddress' };
const RANK = { bad: 2, warn: 1 };

// AT_ONCE is about how many boxes are drawn at a time: a big cluster has
// more than a browser can lay out without halting.
const AT_ONCE = 1200;

// What the page keeps across redraws: the box chosen, the filters and how
// many boxes to draw.
const nm = { focus: null, problems: false, system: false, limit: AT_ONCE };
// The sections drawn last, whose links follow their size.
let observers = [];
// How many boxes come up to the end of the section that a box is in.
let upTo = new Map();

function worst(problems) {
  let w = '';
  for (const p of problems || []) if ((RANK[p.severity] || 0) > (RANK[w] || 0)) w = p.severity;
  return w;
}
function boxStatus(b) {
  return worst([...(b.problems || []), ...(b.rows || []).flatMap(r => r.problems || [])]);
}

// graph indexes the map: boxes by id, the box of each row, and which boxes
// lead to which.
function graph(map) {
  const byId = new Map(map.boxes.map(b => [b.id, b]));
  const ownerOf = new Map();
  for (const b of map.boxes) for (const r of b.rows || []) ownerOf.set(r.id, b.id);
  const owner = id => ownerOf.get(id) || id;
  const out = new Map();
  const inn = new Map();
  const links = new Map(); // by the box they come from
  const add = (m, k, v) => { if (!m.has(k)) m.set(k, new Set()); m.get(k).add(v); };
  for (const l of map.links) {
    const f = owner(l.from);
    const to = owner(l.to);
    if (byId.has(f) && byId.has(to)) {
      add(links, f, l);
      add(out, f, to);
      add(inn, to, f);
    }
  }
  return { byId, owner, out, inn, links };
}

// along is a box and all it leads from and to, each way on its own: the
// path through it, not everything that shares an entry point with it. Given
// within, the path stays among those boxes.
function along(g, id, within) {
  const seen = new Set([id]);
  for (const next of [g.inn, g.out]) {
    const queue = [id];
    const mine = new Set([id]);
    while (queue.length) {
      for (const y of next.get(queue.pop()) || []) {
        if (!mine.has(y) && (!within || within.has(y))) {
          mine.add(y);
          seen.add(y);
          queue.push(y);
        }
      }
    }
  }
  return seen;
}

// sections groups the boxes by namespace: each namespace's routes,
// Services and what backs them, with the entry points its routes come in
// through and the Services of other namespaces they send traffic to.
function sections(map, g, only) {
  const home = new Map();
  for (const b of map.boxes) {
    if (b.column === 0 && (b.kind === 'EntryPoint' || b.kind === 'IngressClass')) continue;
    const ns = b.namespace || '';
    if (only && ns !== only) continue;
    if (!home.has(ns)) home.set(ns, new Set());
    home.get(ns).add(b.id);
  }
  for (const [ns, set] of home) {
    for (const id of [...set]) {
      if (g.byId.get(id).column !== 1) continue;
      for (const src of g.inn.get(id) || []) if (g.byId.get(src).column === 0) set.add(src);
      for (const dst of g.out.get(id) || []) {
        if (set.has(dst)) continue;
        set.add(dst);
        // A Service of another namespace, with what is behind it.
        for (const behind of g.out.get(dst) || []) set.add(behind);
      }
    }
    if (!set.size) home.delete(ns);
  }
  return [...home.entries()].sort((a, b) => a[0].localeCompare(b[0]));
}

function boxWords(b) {
  return [b.kind, b.name, b.namespace, ...(b.rows || []).map(r => r.text), ...(b.facts || []).flatMap(f => f.args || [])];
}

// keep narrows a section to what the filters ask for, and the paths
// through it.
function keep(g, ids, test) {
  const out = new Set();
  for (const id of ids) {
    if (!test(g.byId.get(id))) continue;
    for (const x of along(g, id, ids)) out.add(x);
  }
  return out;
}

// order puts the boxes of each column where their links cross least: the
// routes by the entry points they come in through, everything after by
// where what leads to it stands.
function order(g, ids, links) {
  const cols = [[], [], [], []];
  for (const id of ids) cols[g.byId.get(id).column].push(g.byId.get(id));
  const pos = new Map();
  const place = col => col.forEach((b, i) => {
    pos.set(b.id, i);
    (b.rows || []).forEach((r, j) => pos.set(r.id, i + (j + 1) / ((b.rows.length || 0) + 2)));
  });
  const byName = (a, b) => a.kind.localeCompare(b.kind) || a.name.localeCompare(b.name);
  cols[0].sort(byName);
  place(cols[0]);
  const into = new Map();
  for (const l of links) {
    const to = g.owner(l.to);
    if (!into.has(to)) into.set(to, []);
    into.get(to).push(l.from);
  }
  for (let c = 1; c < 4; c++) {
    const at = b => {
      const from = (into.get(b.id) || []).filter(f => pos.has(f));
      return from.length ? from.reduce((s, f) => s + pos.get(f), 0) / from.length : Infinity;
    };
    const weight = new Map(cols[c].map(b => [b.id, at(b)]));
    cols[c].sort((a, b) => weight.get(a.id) - weight.get(b.id) || byName(a, b));
    place(cols[c]);
  }
  return cols;
}

// renderNetMap draws the map the server sent.
export function renderNetMap(map, ui) {
  const { h, t } = ui;
  for (const o of observers) o.disconnect();
  observers = [];
  const g = graph(map);
  const words = ui.words();
  const system = ns => /^kube-/.test(ns);
  let hiddenSystem = 0;
  const found = [];
  const problems = [];
  let boxes = 0;
  upTo = new Map();
  for (const [ns, all] of sections(map, g, ui.namespace())) {
    if (!nm.system && system(ns)) {
      hiddenSystem++;
      continue;
    }
    let ids = all;
    if (words.length) ids = keep(g, ids, b => ui.matches(words, boxWords(b)));
    if (nm.problems) ids = keep(g, ids, b => boxStatus(b) !== '');
    if (!ids.size) continue;
    for (const id of ids) {
      const b = g.byId.get(id);
      if (b.namespace !== ns && b.column !== 0) continue;
      // The list names each cause once: a missing Service is the route's
      // problem, pods that are not ready the Service's. The boxes still
      // say it.
      for (const p of b.problems || []) if (b.column < 3 && p.code !== 'missing') problems.push({ b, p });
      for (const r of b.rows || []) for (const p of r.problems || []) problems.push({ b, p, r });
    }
    found.push({ ns, ids, before: boxes });
    boxes += ids.size;
    for (const id of ids) if (!upTo.has(id)) upTo.set(id, boxes);
  }
  const parts = found.filter(x => x.before < nm.limit).map(x => section(x.ns, x.ids, g, ui));
  // Each problem once, though a box may be drawn in two sections.
  const seen = new Set();
  const unique = problems.filter(x => {
    const k = x.b.id + '|' + (x.r ? x.r.id : '') + '|' + x.p.code + '|' + (x.p.args || []).join();
    return !seen.has(k) && seen.add(k);
  }).sort((a, b) => (RANK[b.p.severity] || 0) - (RANK[a.p.severity] || 0));
  const bad = unique.filter(x => x.p.severity === 'bad').length;
  const counts = [bad ? t('nm.broken', bad) : '', unique.length > bad ? t('nm.toLook', unique.length - bad) : ''].filter(Boolean).join(' · ');
  const chip = (label, on, flip) => h('button', { type: 'button', class: on ? 'chip active' : 'chip', onclick: () => { flip(); ui.redraw(); } }, label);
  return [
    !map.endpointsKnown ? h('div', { class: 'banner' }, t('nm.noEndpoints')) : null,
    !map.traefikKnown && map.boxes.some(b => b.column === 1 && b.kind !== 'Ingress') ? h('div', { class: 'banner' }, t('nm.noTraefik')) : null,
    h('section', { class: 'panel' },
      h('div', { class: 'db-list-head' },
        chip('⚠ ' + t('problemsOnly'), nm.problems, () => { nm.problems = !nm.problems; }),
        chip(t('placeSystem') + (hiddenSystem && !nm.system ? ' (' + hiddenSystem + ')' : ''), nm.system, () => { nm.system = !nm.system; }),
        h('span', { class: 'grow' }),
        unique.length ? h('span', { class: bad ? 'status-bad' : 'status-warn' }, counts)
          : parts.length ? h('span', { class: 'status-ok' }, '✓ ' + t('nm.allFine')) : null),
      h('div', { class: 'nm-hint' }, h('p', null, t('nm.hint')), h('p', null, t('nm.outbound'))),
      unique.length ? problemList(unique, ui) : null),
    parts.length ? [parts, parts.length < found.length ? h('div', { class: 'more-note' }, t('nm.shown', parts.length, found.length), ' ',
      h('button', { type: 'button', class: 'btn', onclick: () => { nm.limit += AT_ONCE; ui.redraw(); } }, t('showMore'))) : null] : h('div', { class: 'panel' }, h('div', { class: 'empty-note' }, map.boxes.length ? t('noMatch') : t('nm.empty'))),
  ];
}

function problemText(t, p) {
  if (p.code === 'noPort' && !p.args[1]) return t('nmp.noPortNamed', p.args[0]);
  return t('nmp.' + p.code, ...(p.args || []));
}

function kindText(t, kind) {
  return KIND_WORD[kind] ? t(KIND_WORD[kind]) : kind;
}

function problemList(items, ui) {
  const { h, t } = ui;
  const show = items.slice(0, 12);
  return h('ul', { class: 'nm-problems' }, show.map(({ b, p, r }) => h('li', null,
    h('span', { class: 'status-' + p.severity }, p.severity === 'bad' ? '✗ ' : '⚠ '),
    h('button', { type: 'button', class: 'link-button', onclick: () => {
      // One further down than what is drawn has its section drawn first.
      if (upTo.get(b.id) > nm.limit) { nm.limit = upTo.get(b.id); ui.redraw(); }
      focusOn(b.id, true);
    } },
      (b.namespace ? b.namespace + ' / ' : '') + kindText(t, b.kind) + ' ' + b.name),
    r ? h('span', { class: 'mono muted' }, ' ' + r.text) : null,
    h('span', null, ' — ' + problemText(t, p)))),
  items.length > show.length ? h('li', { class: 'muted' }, t('nm.more', items.length - show.length)) : null);
}

// focusOn lights up the path through a box in every section it is drawn in;
// scroll brings the first one into view.
function focusOn(id, scroll) {
  nm.focus = nm.focus === id && !scroll ? null : id;
  for (const grid of document.querySelectorAll('.nm-grid')) grid._light(nm.focus);
  if (scroll && nm.focus) {
    const el = document.querySelector('.nm-box[data-id="' + CSS.escape(id) + '"]');
    // Smoothly, unless the system was asked for less motion.
    if (el) el.scrollIntoView({ block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  }
}

// drawSoon draws the links of all the sections that changed at once: first
// every place is read, then every link written. One after the other, each
// link would have the browser lay out the whole page again.
let waiting = [];
function drawSoon(measure) {
  if (!waiting.length) {
    requestAnimationFrame(() => {
      const all = waiting;
      waiting = [];
      for (const write of all.map(m => m())) write();
    });
  }
  waiting.push(measure);
}

function section(ns, ids, g, ui) {
  const { h, t } = ui;
  const links = [...ids].flatMap(id => [...g.links.get(id) || []]).filter(l => ids.has(g.owner(l.to)));
  const cols = order(g, ids, links);
  const els = new Map();
  const grid = h('div', { class: 'nm-grid' },
    COLUMNS.map(c => h('div', { class: 'nm-col-head' }, t(c))),
    cols.map(col => h('div', { class: 'nm-col' }, col.map(b => {
      const el = boxEl(b, ui, els);
      els.set(b.id, el);
      return el;
    }))));
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('class', 'nm-links');
  grid.prepend(svg);
  const paths = links.map(l => {
    const p = document.createElementNS(SVG, 'path');
    if (l.status) p.setAttribute('class', l.status);
    return { l, p, from: g.owner(l.from), to: g.owner(l.to) };
  });
  svg.append(...paths.map(x => x.p));

  // measure reads where everything is, and gives what then draws it.
  const measure = () => {
    if (!grid.isConnected) return () => {};
    const at = grid.getBoundingClientRect();
    const lines = [];
    for (const { l, p } of paths) {
      const a = els.get(l.from) || els.get(g.owner(l.from));
      const b = els.get(l.to) || els.get(g.owner(l.to));
      if (!a || !b) continue;
      const ab = a.closest('.nm-box').getBoundingClientRect();
      const bb = b.closest('.nm-box').getBoundingClientRect();
      const ay = mid(a, at);
      const by = mid(b, at);
      const x1 = ab.right - at.left;
      const x2 = bb.left - at.left;
      const dx = Math.max(24, (x2 - x1) / 2);
      lines.push([p, `M${x1} ${ay} C${x1 + dx} ${ay} ${x2 - dx} ${by} ${x2} ${by}`]);
    }
    return () => {
      svg.setAttribute('viewBox', '0 0 ' + at.width + ' ' + at.height);
      for (const [p, d] of lines) p.setAttribute('d', d);
    };
  };
  grid._light = id => {
    const on = id && ids.has(id) ? along(g, id) : null;
    grid.classList.toggle('focus', !!on);
    for (const [bid, el] of els) {
      if (!el.classList.contains('nm-box')) continue;
      el.classList.toggle('on', !!on && on.has(bid));
      el.classList.toggle('chosen', bid === nm.focus && !!on);
    }
    for (const x of paths) x.p.classList.toggle('on', !!on && on.has(x.from) && on.has(x.to));
  };
  grid.addEventListener('mouseover', e => {
    const el = e.target.closest('.nm-box');
    grid._light(el ? el.dataset.id : nm.focus);
  });
  grid.addEventListener('mouseleave', () => grid._light(nm.focus));
  const ro = new ResizeObserver(() => {
    if (!grid.isConnected) ro.disconnect();
    else drawSoon(measure);
  });
  ro.observe(grid);
  observers.push(ro);
  requestAnimationFrame(() => grid._light(nm.focus));

  const routes = cols[1].filter(b => b.namespace === ns).length;
  const services = cols[2].filter(b => b.namespace === ns).length;
  const status = worst([...ids].filter(id => g.byId.get(id).namespace === ns).map(id => ({ severity: boxStatus(g.byId.get(id)) })));
  return h('section', { class: 'panel nm-section' },
    h('h2', null, ns ? ui.nsLink(ns) : '—',
      h('span', { class: 'muted nm-count' }, ' · ' + t('nm.counts', routes, services)),
      status ? h('span', { class: 'status-' + status }, status === 'bad' ? ' ✗' : ' ⚠') : null),
    h('div', { class: 'nm-wrap' }, grid));
}

// mid is the height a link meets an element at: a row's middle, or a
// box's title.
function mid(el, at) {
  const target = el.classList.contains('nm-box') ? el.querySelector('.nm-title') || el : el;
  const r = target.getBoundingClientRect();
  return r.top + r.height / 2 - at.top;
}

function boxEl(b, ui, els) {
  const { h, t } = ui;
  const status = boxStatus(b);
  const facts = [];
  const dbs = [];
  for (const f of b.facts || []) {
    if (f.code === 'db') dbs.push(f.args[0]);
    else facts.push(t('nmf.' + f.code, ...(f.args || [])));
  }
  const name = b.object ? ui.nameLink(b.kind, b.namespace, b.name)
    : h('strong', { class: b.kind === 'Address' || b.kind === 'ExternalName' ? 'mono' : null }, b.name || t('nm.default'));
  const el = h('div', { class: 'nm-box' + (status ? ' ' + status : ''), 'data-id': b.id, tabindex: '0',
    onclick: e => { if (!e.target.closest('button, a')) focusOn(b.id, false); },
    onkeydown: e => { if ((e.key === 'Enter' || e.key === ' ') && e.target === e.currentTarget) { e.preventDefault(); focusOn(b.id, false); } } },
  h('div', { class: 'nm-title' }, h('span', { class: 'nm-kind' }, kindText(t, b.kind)), name,
    dbs.map(db => h('span', { class: 'nm-tag db', title: t('nm.dbGuess') }, db))),
  facts.length ? h('div', { class: 'nm-facts' }, facts.join(' · ')) : null,
  (b.rows || []).length ? h('div', { class: 'nm-rows' }, b.rows.map(r => {
    const rs = worst(r.problems);
    const row = h('div', { class: 'nm-row' + (rs ? ' ' + rs : ''), 'data-row': r.id },
      h('span', null, r.text || '—'),
      (r.tags || []).map(tag => {
        const [k, v] = [tag.slice(0, tag.indexOf(':')), tag.slice(tag.indexOf(':') + 1)];
        if (k === 'db') return h('span', { class: 'nm-tag db', title: t('nm.dbGuess') }, v);
        if (k === 'mw') return h('span', { class: 'nm-tag', title: t('nm.middleware') }, v);
        if (k === 'default') return h('span', { class: 'nm-tag', title: t('nm.defaultBackendHelp') }, t('nm.defaultBackend'));
        return h('span', { class: 'nm-tag', title: 'nodePort' }, ':' + v);
      }),
      (r.problems || []).map(p => h('div', { class: 'nm-problem status-' + p.severity }, problemText(t, p))));
    els.set(r.id, row);
    return row;
  })) : null,
  (b.problems || []).map(p => h('div', { class: 'nm-problem status-' + p.severity }, problemText(t, p))));
  return el;
}

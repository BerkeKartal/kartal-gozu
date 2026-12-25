// The buckets module: the S3 buckets that admins of a cluster look at, and
// those its databases are backed up to. The cluster's agent has the keys
// and asks the bucket; what a page shows of it comes when the page is
// opened or reloaded, not every few seconds. Nothing here writes or deletes
// a file: what deletes old files is a rule that the bucket itself keeps.
// app.js hands in its helpers (ui).

import { bucketPrep, word, foundMatches, foundPanel } from './databases.js';

export const BUCKET_VIEWS = ['buckets', 'bucket'];

const TABS = ['files', 'usage', 'rules'];
// Files above this do not go through the server, as it has it too.
const MAX_DOWNLOAD = 2 * 2 ** 30;
const HOUR = 3600;

const enc = encodeURIComponent;
const tabOf = rest => (TABS.includes(rest[2]) ? rest[2] : 'files');
const dirOf = rest => (tabOf(rest) === 'files' ? rest[3] || '' : '');
const count = n => (n || 0).toLocaleString();

// How the files are sorted: '' is as the bucket gives them, by name.
const sort = { by: '', down: true };

// loadBuckets asks for what a page shows. had is what it shows already, for
// a refresh of its own: what the bucket said (live) stays as it is.
export async function loadBuckets(view, rest, api, signal, had) {
  const list = await api('buckets', { signal });
  if (view === 'buckets') return { list };
  const [cluster, id] = rest;
  const base = 'clusters/' + enc(cluster || '') + '/buckets/' + enc(id || '');
  const tab = tabOf(rest);
  const dir = dirOf(rest);
  const b = await api(base, { signal });
  const out = { list, b, tab, dir, base, c: list.clusters.find(c => c.name === cluster) || {}, live: {} };
  if (tab === 'usage') return out;
  if (had && had.base === base && had.tab === tab && had.dir === dir) return Object.assign(out, { live: had.live });
  try {
    if (tab === 'rules') out.live.rules = await api(base + '/rules', { signal });
    else out.live.page = await api(base + '/files?dir=' + enc(dir), { signal });
  } catch (e) {
    if (e.name === 'AbortError' || e.status === 401) throw e;
    out.live.problem = e.message;
  }
  return out;
}

export function renderBuckets(view, data, ui) {
  return view === 'buckets' ? listPage(data.list, ui) : bucketPage(data, ui);
}

const pageOf = (ui, b, tab, dir) => ui.routeHash({ view: 'bucket', ns: '', rest: [b.cluster, b.id, ...(tab ? [tab] : []), ...(dir ? [dir] : [])] });

function capabilityNote(c, ui) {
  if (!c.online) return ui.t('dbx.offline', c.name);
  if (!c.capable) return ui.t('bkt.agentOff', c.name);
  return '';
}

async function act(ui, f) {
  try {
    await f();
    ui.refresh();
    return true;
  } catch (e) {
    if (e.status !== 401) ui.toast(e.message, true);
    return false;
  }
}

// ---------------------------------------------------------------- list

// counted says when a bucket's files were counted.
function counted(b, ui) {
  const { h, t, ago } = ui;
  return [
    b.counting ? h('div', { class: 'muted small-text' }, '⏳ ' + t('bkt.counting')) : b.counted ? h('div', { class: 'muted small-text' }, t('dbx.agoSpan', ago(b.counted))) : null,
    b.by ? h('div', { class: 'muted small-text', title: t('bkt.byHint', b.by) }, t('bkt.by', b.by)) : null,
    b.problem ? h('div', { class: 'status-bad small-text dbx-why' }, '⚠ ' + b.problem) : null,
    !b.counted && !b.counting && !b.problem ? h('div', { class: 'muted small-text' }, t('bkt.notCounted')) : null,
  ];
}

const atLeast = (b, text) => (b.more ? '≥ ' : '') + text;

function listPage(list, ui) {
  const { h, t, button, bytes, emptyState, matches, mono } = ui;
  if (!list.clusters.length) return emptyState(t('dbx.noClusters'));
  const able = list.clusters.filter(c => c.capable);
  const rows = list.buckets.filter(b => matches(ui.words(), [b.name, b.cluster, b.address, ...(b.backups || [])]));
  return [
    list.where ? null : h('div', { class: 'banner' }, t('mailNotKept')),
    able.length ? null : h('div', { class: 'banner' }, t('bkt.noneCapable')),
    h('section', { class: 'panel' },
      h('div', { class: 'issue' },
        h('div', { class: 'what' }, h('div', { class: 'detail' }, t('bkt.hint'))),
        h('div', { class: 'actions' }, h('button', { type: 'button', class: 'btn primary', disabled: !able.length, onclick: () => bucketForm(list, null, ui) }, '+ ' + t('bkt.add')))),
      rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat bkt-list' },
        h('thead', null, h('tr', null, h('th', null, t('bkt.col.bucket')), h('th', { class: 'num' }, t('bkt.col.size')), h('th', { class: 'num' }, t('bkt.col.files')), h('th', null, t('bkt.col.counted')), h('th'))),
        h('tbody', null, rows.map(b => {
          const note = capabilityNote(list.clusters.find(c => c.name === b.cluster) || {}, ui);
          return h('tr', { class: b.problem ? 'problem' : null },
            h('td', null, h('a', { class: 'ns-link', href: pageOf(ui, b) }, h('strong', null, b.name)),
              h('div', { class: 'muted small-text' }, b.cluster + ' · ', mono(b.address)),
              (b.backups || []).length ? h('div', { class: 'small-text' }, t('bkt.backupsOf', b.backups.join(', '))) : null,
              note ? h('div', { class: 'status-warn small-text' }, '⚠ ' + note) : null),
            h('td', { class: 'num' }, b.bytes == null ? '—' : atLeast(b, bytes(b.bytes))),
            h('td', { class: 'num' }, b.files == null ? '—' : atLeast(b, count(b.files))),
            h('td', null, counted(b, ui)),
            h('td', { class: 'actions-cell' }, h('a', { class: 'btn small', href: pageOf(ui, b) }, t('dbx.open')),
              b.derived ? null : [button(t('edit'), () => bucketForm(list, b, ui), 'small'), button(t('dsRemove'), () => removeBucket(ui, b), 'small')]));
        }))))
        : list.buckets.length || !list.found.length ? h('div', { class: 'empty-note' }, list.buckets.length ? t('noMatch') : t('bkt.none')) : null),
    list.found.length ? foundPanel(list, list.found.filter(f => foundMatches(f, ui)), ['service', 'state', 'use', 'disk', 'here'], t('bkt.foundHint'), ui, f => [
      h('td', null, f.buckets ? count(f.buckets) : h('span', { class: 'muted' }, '—')),
      h('td', { class: 'actions-cell' }, h('button', { type: 'button', class: 'btn small', disabled: !(list.clusters.find(c => c.name === f.cluster) || {}).capable, onclick: () => serviceForm(f, ui) }, t('bkt.showThese'))),
    ]) : null,
  ];
}

async function removeBucket(ui, b) {
  const { t } = ui;
  if (!await ui.ask({ title: t('dbx.removeTitle', b.name), message: t('bkt.removeText'), confirm: t('dsRemove'), danger: true })) return;
  if (await act(ui, () => ui.api('clusters/' + enc(b.cluster) + '/buckets/' + enc(b.id), { method: 'DELETE' })) && ui.view() === 'bucket') {
    location.hash = ui.routeHash({ view: 'buckets', ns: '', rest: [] });
  }
}

// ---------------------------------------------------------------- form

function bucketForm(list, b, ui) {
  const { h, t, dialogField, formNote, button } = ui;
  const v = b || { pathStyle: true };
  const text = (value, attrs) => h('input', Object.assign({ type: 'text', value: value == null ? '' : String(value), autocomplete: 'off', spellcheck: 'false', class: 'mono' }, attrs));
  const cluster = h('select', { disabled: !!b }, (b ? [b.cluster] : list.clusters.filter(c => c.capable).map(c => c.name)).map(n => h('option', { value: n }, n)));
  const name = text(v.name, { maxlength: '37', placeholder: 'media' });
  const ns = text(v.namespace, { placeholder: 'shop' });
  const secret = text(v.secret, { placeholder: 'media-bucket' });
  const endpoint = text(v.endpoint, { placeholder: 'https://s3.example.org', inputmode: 'url' });
  const publicEndpoint = text(v.publicEndpoint, { inputmode: 'url' });
  const region = text(v.region, { placeholder: 'us-east-1' });
  const bucket = text(v.bucket, { placeholder: 'media' });
  const prefix = text(v.prefix);
  const pathStyle = h('input', { type: 'checkbox', checked: !!v.pathStyle });
  const val = el => el.value.trim();
  const prep = h('pre', { class: 'dbx-prep mono' });
  const showPrep = () => {
    prep.textContent = '# kubectl\n' + bucketPrep(word(val(ns), 'NAMESPACE'), word(val(secret), 'SECRET'), [val(endpoint), ...(val(publicEndpoint) ? [val(publicEndpoint)] : [])]);
  };
  const note = formNote();
  const save = h('button', { type: 'submit', class: 'btn primary' }, t('dbx.save'));
  const form = h('form', {
    class: 'dialog wide',
    oninput: showPrep,
    onsubmit: async e => {
      e.preventDefault();
      const body = { name: val(name), namespace: val(ns), secret: val(secret), endpoint: val(endpoint), publicEndpoint: val(publicEndpoint), region: val(region),
        bucket: val(bucket), prefix: val(prefix), pathStyle: pathStyle.checked };
      save.disabled = true;
      try {
        await ui.api('clusters/' + enc(cluster.value) + '/buckets' + (b ? '/' + enc(b.id) : ''), { method: b ? 'PUT' : 'POST', body });
        close();
        ui.toast(t('dbx.saved', body.name));
        ui.refresh();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        save.disabled = false;
      }
    },
  },
  h('h2', null, b ? t('dbx.editTitle', b.name) : t('bkt.add')),
  h('div', { class: 'field-row' }, dialogField(t('dbx.f.name'), name, t('bkt.f.nameHelp')), dialogField(t('dbx.f.cluster'), cluster)),
  h('div', { class: 'field-row three' }, dialogField(t('dbx.f.endpoint'), endpoint), dialogField(t('dbx.f.bucket'), bucket), dialogField(t('dbx.f.prefix'), prefix, t('bkt.f.prefixHelp'))),
  h('div', { class: 'field-row three' }, dialogField(t('dbx.f.namespace'), ns, t('bkt.f.namespaceHelp')), dialogField(t('dbx.f.bucketSecret'), secret, t('bkt.f.secretHelp')), dialogField(t('dbx.f.region'), region)),
  h('div', { class: 'field-row' }, dialogField(t('bkt.f.public'), publicEndpoint, t('bkt.f.publicHelp'))),
  h('label', { class: 'check-line' }, pathStyle, t('dbx.f.pathStyle')),
  h('details', { class: 'dbx-prepare', open: !b }, h('summary', null, t('dbx.prepare')), h('p', { class: 'muted small-text' }, t('bkt.prepareHelp')), prep),
  note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), save));
  showPrep();
  const close = ui.modal(form);
  name.focus();
}

// serviceForm asks an S3 service that was found which buckets it has, with
// the keys of a Secret, and adds those that are picked.
function serviceForm(f, ui) {
  const { h, t, dialogField, formNote, button } = ui;
  const text = (value, attrs) => h('input', Object.assign({ type: 'text', value: value || '', autocomplete: 'off', spellcheck: 'false', class: 'mono' }, attrs));
  const base = 'clusters/' + enc(f.cluster) + '/buckets';
  const ns = text(f.namespace);
  const secret = text('', { placeholder: f.name });
  const endpoint = text(f.endpoint, { inputmode: 'url' });
  const region = text('', { placeholder: 'us-east-1' });
  const val = el => el.value.trim();
  const prep = h('pre', { class: 'dbx-prep mono' });
  const showPrep = () => { prep.textContent = '# kubectl\n' + bucketPrep(word(val(ns), 'NAMESPACE'), word(val(secret), 'SECRET'), [val(endpoint)]); };
  const note = formNote();
  const names = h('div', { class: 'bkt-found' });
  const askIt = h('button', { type: 'submit', class: 'btn primary' }, t('bkt.askThese'));
  const add = h('button', { type: 'button', class: 'btn primary', hidden: true });
  // What was asked, and which of its buckets are to be added.
  let asked = null;
  let adding = false;
  const left = () => asked.buckets.filter(b => !b.added && !b.skip);
  const label = () => {
    const n = left().length;
    add.textContent = t('bkt.addThese', n);
    add.disabled = adding || !n;
  };
  // An answer is of what was typed when it was asked for.
  const forget = () => {
    asked = null;
    names.replaceChildren();
    add.hidden = true;
    askIt.hidden = false;
  };
  const show = () => {
    names.replaceChildren(
      h('strong', null, asked.buckets.length ? t('bkt.itHas', count(asked.buckets.length)) : t('bkt.itHasNone')),
      ...asked.buckets.map(b => h('label', { class: 'check-line' },
        h('input', { type: 'checkbox', checked: !b.added && !b.skip, disabled: !!b.added, onchange: e => { b.skip = !e.target.checked; label(); } }), h('span', { class: 'mono' }, b.bucket),
        b.added ? h('span', { class: 'muted small-text' }, t('bkt.addedAs', b.added)) : null)),
      asked.others ? h('div', { class: 'muted small-text' }, t('bkt.otherNames', count(asked.others))) : '');
    const news = asked.buckets.some(b => !b.added);
    askIt.hidden = news;
    add.hidden = !news;
    label();
  };
  add.addEventListener('click', async () => {
    if (adding || !asked) return;
    const { at } = asked;
    const list = left();
    adding = true;
    label();
    note.say('');
    let done = 0;
    try {
      for (const b of list) {
        await ui.api(base, { method: 'POST', body: { ...at, name: b.name, bucket: b.bucket, pathStyle: true } });
        b.added = b.name;
        done++;
      }
      close();
      ui.toast(t('bkt.addedAll', done));
    } catch (err) {
      adding = false;
      // An address typed since has not been asked for its buckets yet.
      if (asked) show();
      if (err.status !== 401) note.say((done ? t('bkt.addedAll', done) + ' ' : '') + err.message, 'bad');
    }
    ui.refresh();
  });
  const form = h('form', {
    class: 'dialog wide',
    oninput: e => {
      if (e.target.type === 'checkbox') return;
      showPrep();
      forget();
    },
    onsubmit: async e => {
      e.preventDefault();
      if (asked && !add.hidden) return;
      const at = { namespace: val(ns), secret: val(secret), endpoint: val(endpoint), region: val(region) };
      askIt.disabled = true;
      note.say('');
      try {
        const answer = await ui.api(base + '/find', { method: 'POST', body: at });
        if (JSON.stringify(at) === JSON.stringify({ namespace: val(ns), secret: val(secret), endpoint: val(endpoint), region: val(region) })) {
          asked = { ...answer, at };
          show();
        }
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
      }
      askIt.disabled = false;
    },
  },
  h('h2', null, t('bkt.findTitle', f.name)),
  h('p', { class: 'muted small-text' }, t('bkt.findHelp')),
  h('div', { class: 'field-row' }, dialogField(t('dbx.f.namespace'), ns, t('bkt.f.namespaceHelp')), dialogField(t('dbx.f.bucketSecret'), secret, t('bkt.f.keysHelp'))),
  h('div', { class: 'field-row' }, dialogField(t('dbx.f.endpoint'), endpoint), dialogField(t('dbx.f.region'), region)),
  h('details', { class: 'dbx-prepare', open: true }, h('summary', null, t('dbx.prepare')), h('p', { class: 'muted small-text' }, t('bkt.prepareHelp')), prep),
  names, note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), askIt, add));
  showPrep();
  const close = ui.modal(form);
  secret.focus();
}

// ---------------------------------------------------------------- one bucket

function bucketPage(data, ui) {
  const { h, t, button, mono } = ui;
  const { b, c, tab, live } = data;
  const note = capabilityNote(c, ui);
  let body;
  if (tab === 'usage') body = usageTab(data, ui);
  else if (live.problem) body = ui.panel('⚠ ' + t('bkt.cannotAsk'), h('div', { class: 'issue' }, h('div', { class: 'what mono' }, live.problem)), 'errors');
  else if (tab === 'rules') body = rulesTab(data, ui);
  else body = filesTab(data, ui);
  return [
    note && !live.problem ? h('div', { class: 'banner' }, '⚠ ' + note) : null,
    h('div', { class: 'dbx-head' },
      h('a', { class: 'ns-link', href: ui.routeHash({ view: 'buckets', ns: '', rest: [] }) }, '← ' + t('buckets')),
      h('h2', null, b.name), h('span', { class: 'muted' }, b.cluster + ' · ', mono(b.address)), h('span', { class: 'grow' }),
      b.derived ? null : [button(t('edit'), () => bucketForm(data.list, b, ui), 'small'), button(t('dsRemove'), () => removeBucket(ui, b), 'small')]),
    (b.backups || []).length ? h('div', { class: 'muted small-text' }, t(b.derived ? 'bkt.derived' : 'bkt.backupsOf', b.backups.join(', '))) : null,
    h('nav', { class: 'detail-tabs reg-tabs' }, TABS.map(k => h('a', {
      class: k === tab ? 'dtab active' : 'dtab', href: pageOf(ui, b, k), 'aria-current': k === tab ? 'page' : null,
    }, t('bkt.tab.' + k)))),
    body,
  ];
}

// path is where in the bucket a directory is, each part of it a link.
function path(b, dir, ui) {
  const { h } = ui;
  const parts = dir.split('/').slice(0, -1);
  return h('div', { class: 'reg-crumbs bkt-path' }, h('a', { href: pageOf(ui, b, 'files') }, b.bucket + (b.prefix ? '/' + b.prefix : '')),
    parts.map((p, i) => [h('span', { class: 'muted' }, ' / '), i === parts.length - 1 ? h('span', null, p || '·')
      : h('a', { href: pageOf(ui, b, 'files', parts.slice(0, i + 1).join('/') + '/') }, p || '·')]));
}

const base = name => name.slice(name.lastIndexOf('/', name.length - 2) + 1);

function filesTab(data, ui) {
  const { h, t, button, bytes, age, matches, pill } = ui;
  const { b, c, dir, live: { page } } = data;
  const words = ui.words();
  const dirs = page.dirs.filter(d => matches(words, [base(d)]));
  const files = page.files.filter(f => matches(words, [base(f.name)]));
  if (sort.by) files.sort((x, y) => (sort.by === 'size' ? x.bytes - y.bytes : new Date(x.modified) - new Date(y.modified)) * (sort.down ? -1 : 1));
  const by = (k, label) => h('th', {
    class: 'num sortable', title: t('bkt.sort'), 'aria-sort': sort.by === k ? (sort.down ? 'descending' : 'ascending') : 'none',
    onclick: () => {
      if (sort.by !== k) Object.assign(sort, { by: k, down: true });
      else if (sort.down) sort.down = false;
      else sort.by = '';
      ui.redraw();
    },
  }, label, sort.by === k ? (sort.down ? ' ▼' : ' ▲') : '');
  const more = async e => {
    e.target.disabled = true;
    try {
      const next = await ui.api(data.base + '/files?dir=' + enc(dir) + '&next=' + enc(page.next));
      page.dirs.push(...next.dirs);
      page.files.push(...next.files);
      page.next = next.next;
      ui.redraw();
    } catch (err) {
      if (err.status !== 401) ui.toast(err.message, true);
      e.target.disabled = false;
    }
  };
  const all = page.dirs.length + page.files.length;
  return h('section', { class: 'panel' },
    h('div', { class: 'issue' }, h('div', { class: 'what' }, path(b, dir, ui), c.files ? null : h('div', { class: 'detail' }, t('bkt.filesOff')))),
    dirs.length + files.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat bkt-files' },
      h('thead', null, h('tr', null, h('th', null, t('bkt.col.name')), by('size', t('bkt.col.size')), by('age', t('bkt.col.modified')), h('th'))),
      h('tbody', null,
        dirs.map(d => h('tr', null, h('td', { colspan: '4' }, h('a', { class: 'ns-link', href: pageOf(ui, b, 'files', d) }, h('span', { class: 'bkt-icon', 'aria-hidden': 'true' }, '▸'), base(d))))),
        files.map(f => h('tr', null,
          h('td', null, h('span', { class: 'bkt-name' }, base(f.name) || '·'), f.class ? h('span', null, ' ', pill(f.class, 'idle')) : null),
          h('td', { class: 'num' }, bytes(f.bytes)),
          h('td', { class: 'num' }, age(f.modified)),
          h('td', { class: 'actions-cell' }, c.files ? [
            h('button', { type: 'button', class: 'btn small', disabled: f.bytes > MAX_DOWNLOAD, title: f.bytes > MAX_DOWNLOAD ? t('bkt.tooLarge') : null, onclick: e => save(e.target, data, f, ui) }, t('bkt.download')),
            button(t('bkt.share'), () => shareDialog(data, f, ui), 'small')] : null))))))
      : h('div', { class: 'empty-note' }, t(all ? 'noMatch' : 'bkt.empty')),
    page.next || all > 100 ? h('div', { class: 'more-note' }, t('bkt.shown', count(all)), page.next ? [' ', button(t('bkt.more'), more, 'small')] : null) : null);
}

// save has the browser download a file: the server gives a ticket for it,
// as a link that the browser opens cannot carry the user's token.
async function save(btn, data, f, ui) {
  btn.disabled = true;
  try {
    const { url } = await ui.api(data.base + '/download', { method: 'POST', body: { name: f.name } });
    const a = ui.h('a', { href: url, download: base(f.name) });
    document.body.append(a);
    a.click();
    a.remove();
  } catch (e) {
    if (e.status !== 401) ui.toast(e.message, true);
  }
  btn.disabled = false;
}

function shareDialog(data, f, ui) {
  const { h, t, button, dialogField, formNote } = ui;
  const { b } = data;
  const long = h('select', null, [[HOUR, 'bkt.for.hour'], [24 * HOUR, 'bkt.for.day'], [3 * 24 * HOUR, 'bkt.for.days3'], [7 * 24 * HOUR, 'bkt.for.days7']].map(([s, k]) => h('option', { value: s }, t(k))));
  const note = formNote();
  const out = h('div', { class: 'bkt-link' });
  const make = h('button', { type: 'submit', class: 'btn primary' }, t('bkt.makeLink'));
  const form = h('form', {
    class: 'dialog',
    onsubmit: async e => {
      e.preventDefault();
      make.disabled = true;
      note.say('');
      try {
        const link = await ui.api(data.base + '/share', { method: 'POST', body: { name: f.name, seconds: Number(long.value) } });
        const area = h('textarea', { class: 'mono', rows: '4', readOnly: true, 'aria-label': t('bkt.link'), onfocus: x => x.target.select() }, link.url);
        out.replaceChildren(area, h('div', { class: 'dbx-bar' }, button(t('bkt.copy'), () => ui.copyText(link.url), 'primary'),
          h('span', { class: 'muted small-text' }, t('bkt.until', new Date(link.expires).toLocaleString()))));
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
      }
      make.disabled = false;
    },
  },
  h('h2', null, t('bkt.shareTitle')),
  h('p', { class: 'mono bkt-name' }, f.name),
  h('p', { class: 'muted small-text' }, t('bkt.shareText')),
  (b.backups || []).length ? h('p', { class: 'status-warn small-text' }, '⚠ ' + t('bkt.shareBackup')) : null,
  h('p', { class: 'muted small-text' }, t('bkt.shareAt', b.publicEndpoint || b.endpoint)),
  dialogField(t('bkt.for'), long), note, out,
  h('div', { class: 'dialog-actions' }, button(t('close'), () => close()), make));
  const close = ui.modal(form);
  long.focus();
}

// ---------------------------------------------------------------- what it holds

function usageTab({ b, c, base: at }, ui) {
  const { h, t, bytes, age, ago, panel } = ui;
  const u = b.usage;
  const again = h('button', {
    type: 'button', class: 'btn', disabled: b.counting || !c.capable || !c.online, onclick: () => act(ui, () => ui.api(at + '/measure', { method: 'POST' })),
  }, b.counting ? '⏳ ' + t('bkt.counting') : t('bkt.countNow'));
  const head = h('section', { class: 'panel' }, h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, b.by ? t('bkt.byHint', b.by) : t('bkt.usageHint')),
    b.problem ? h('div', { class: 'status-bad' }, '⚠ ' + b.problem) : null), h('div', { class: 'actions' }, again)));
  if (!u) return [head, b.problem ? null : ui.emptyState(t(b.counting ? 'bkt.counting' : 'bkt.notCounted'))];
  const card = (label, value, small) => h('div', { class: 'card' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value, small ? h('small', null, ' ' + small) : null));
  const where = f => pageOf(ui, b, 'files', f.name.slice(0, f.name.lastIndexOf('/') + 1));
  return [
    head,
    b.more ? h('div', { class: 'banner' }, t('bkt.notAll')) : null,
    h('div', { class: 'cards' },
      card(t('bkt.col.size'), atLeast(b, bytes(u.bytes))),
      card(t('bkt.col.files'), atLeast(b, count(u.files))),
      b.by ? null : card(t('bkt.newest'), u.newest ? t('dbx.agoSpan', ago(u.newest.modified)) : '—'),
      card(t('bkt.col.counted'), t('dbx.agoSpan', ago(b.counted)))),
    u.dirs.length ? panel(t('bkt.byDir'), [h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, h('th', null, t('bkt.col.dir')), h('th', { class: 'num' }, t('bkt.col.size')), h('th', { class: 'num' }, t('bkt.col.files')))),
      h('tbody', null, u.dirs.map(d => h('tr', null,
        h('td', null, d.name ? h('a', { class: 'ns-link', href: pageOf(ui, b, 'files', d.name) }, d.name) : h('span', { class: 'muted' }, t('bkt.noDir')),
          h('div', { class: 'bar' }, h('span', { style: { width: Math.round(100 * d.bytes / (u.bytes || 1)) + '%' } }))),
        h('td', { class: 'num' }, bytes(d.bytes)), h('td', { class: 'num' }, b.by ? '—' : count(d.files))))))),
    u.moreDirs ? h('div', { class: 'more-note' }, t('bkt.moreDirs', count(u.moreDirs))) : null]) : null,
    u.largest.length ? panel(t('bkt.largest'), h('div', { class: 'table-wrap' }, h('table', { class: 'flat' },
      h('thead', null, h('tr', null, h('th', null, t('bkt.col.name')), h('th', { class: 'num' }, t('bkt.col.size')), h('th', { class: 'num' }, t('bkt.col.modified')))),
      h('tbody', null, u.largest.map(f => h('tr', null, h('td', null, h('a', { class: 'ns-link bkt-name', href: where(f) }, f.name)), h('td', { class: 'num' }, bytes(f.bytes)), h('td', { class: 'num' }, age(f.modified)))))))) : null,
  ];
}

// ---------------------------------------------------------------- rules

function rulesTab(data, ui) {
  const { h, t, button, pill } = ui;
  const { c, live } = data;
  const v = live.rules;
  const harms = v.harms || {};
  const what = r => [
    r.days ? h('div', null, t('bkt.rule.days', r.days)) : null,
    r.oldDays ? h('div', null, t('bkt.rule.old', r.oldDays)) : null,
    (r.also || []).map(x => h('div', { class: 'muted' }, x)),
  ];
  const remove = async r => {
    if (!await ui.ask({ title: t('bkt.rule.removeTitle'), message: t('bkt.rule.removeText', r.prefix || t('bkt.rule.whole')), confirm: t('dsRemove'), danger: true })) return;
    try {
      live.rules = await ui.api(data.base + '/rules/' + enc(r.key) + '?version=' + enc(v.version), { method: 'DELETE' });
      ui.redraw();
    } catch (e) {
      if (e.status !== 401) ui.toast(e.message, true);
      if (e.status === 412) ui.refresh();
    }
  };
  return h('section', { class: 'panel' },
    h('div', { class: 'issue' },
      h('div', { class: 'what' }, h('div', { class: 'detail' }, t('bkt.rulesHint')), v.versioned === false ? null : h('div', { class: 'detail' }, t(v.versioned ? 'bkt.versioned' : 'bkt.versionUnknown')),
        c.rules ? null : h('div', { class: 'detail' }, t('bkt.rulesOff'))),
      c.rules ? h('div', { class: 'actions' }, button('+ ' + t('bkt.rule.add'), () => ruleDialog(data, ui), 'primary')) : null),
    v.rules.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat bkt-rules' },
      h('thead', null, h('tr', null, h('th', null, t('bkt.col.which')), h('th', null, t('bkt.col.does')), h('th', null, t('dbx.col.state')), h('th'))),
      h('tbody', null, v.rules.map(r => h('tr', { class: harms[r.key] ? 'problem' : null },
        h('td', null, r.prefix ? h('span', { class: 'mono bkt-name' }, r.prefix) : h('strong', null, t('bkt.rule.whole')),
          (r.only || []).map(x => h('div', { class: 'muted small-text' }, x)), r.id ? h('div', { class: 'muted small-text' }, r.id) : null),
        h('td', null, what(r), harms[r.key] ? h('div', { class: 'status-bad small-text dbx-why' }, '⚠ ' + t('bkt.rule.harms', harms[r.key].join(', '))) : null),
        h('td', null, r.enabled ? pill(t('mod.on'), 'ok') : pill(t('mod.isOff'), 'idle')),
        h('td', { class: 'actions-cell' }, c.rules ? button(t('dsRemove'), () => remove(r), 'small') : null))))))
      : h('div', { class: 'empty-note' }, t('bkt.noRules')));
}

function ruleDialog(data, ui) {
  const { h, t, button, dialogField, formNote } = ui;
  const { b, live } = data;
  const v = live.rules;
  const own = b.prefix ? b.prefix + '/' : '';
  const prefix = h('input', { type: 'text', class: 'mono', value: own, placeholder: 'tmp/', maxlength: '1024', autocomplete: 'off', spellcheck: 'false' });
  const days = h('input', { type: 'number', min: '1', max: '3650', value: '30', required: true });
  const oldDays = h('input', { type: 'number', min: '1', max: '3650', value: '30' });
  const everything = h('input', { type: 'checkbox' });
  const all = h('label', { class: 'check-line status-bad' }, everything, t('bkt.rule.everything'));
  const says = h('div', { class: 'small-text' });
  const show = () => {
    const p = prefix.value.trim();
    all.hidden = !!p;
    says.textContent = p ? t('bkt.rule.says', p, days.value || '…') : t('bkt.rule.saysAll', days.value || '…');
    says.className = p ? 'small-text' : 'small-text status-bad';
  };
  const note = formNote();
  const add = h('button', { type: 'submit', class: 'btn danger' }, t('bkt.rule.add'));
  const form = h('form', {
    class: 'dialog',
    oninput: show,
    onsubmit: async e => {
      e.preventDefault();
      const p = prefix.value.trim();
      add.disabled = true;
      note.say('');
      try {
        live.rules = await ui.api(data.base + '/rules', {
          method: 'POST', body: { prefix: p, days: Number(days.value) || 0, oldDays: v.versioned ? Number(oldDays.value) || 0 : 0, everything: !p && everything.checked, version: v.version },
        });
        close();
        ui.redraw();
      } catch (err) {
        add.disabled = false;
        if (err.status === 412) {
          // Somebody else changed them: they are shown as they are now.
          close();
          ui.toast(err.message, true);
          ui.refresh();
        } else if (err.status !== 401) note.say(err.message, 'bad');
      }
    },
  },
  h('h2', null, t('bkt.rule.addTitle')),
  dialogField(t('bkt.rule.prefix'), prefix, t('bkt.rule.prefixHelp')),
  h('div', { class: v.versioned ? 'field-row' : null }, dialogField(t('bkt.rule.after'), days), v.versioned ? dialogField(t('bkt.rule.oldAfter'), oldDays, t('bkt.rule.oldHelp')) : null),
  all, says,
  h('p', { class: 'muted small-text' }, t('bkt.rule.warn')), note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), add));
  show();
  const close = ui.modal(form);
  prefix.focus();
}

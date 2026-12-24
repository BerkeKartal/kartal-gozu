// The databases module: the PostgreSQL databases that admins of a cluster
// set up, how each is doing now, and its backups. app.js hands in its
// helpers (ui). What a server says comes live from the cluster's agent, so
// a page asks for it when it is opened or reloaded, not every few seconds.

export const DB_VIEWS = ['databases', 'database'];

const TABS = ['status', 'sessions', 'statements', 'tables', 'backups', 'console'];
// The tabs that show what the server says of itself.
const LIVE = new Set(['status', 'sessions', 'statements', 'tables']);

const enc = encodeURIComponent;
const LABEL = 'kartal-gozu.io/database=true';
// The label and the annotation of a bucket's Secret (buckets.js too).
export const BUCKET_LABEL = 'kartal-gozu.io/bucket=true';
export const BUCKET_ENDPOINTS = 'kartal-gozu.io/endpoints';

// What the console keeps from one drawing to the next, by database.
const consoles = new Map();
const opened = new Set();

function tabOf(rest) { return TABS.includes(rest[2]) ? rest[2] : 'status'; }

// typing tells whether a refresh of its own would throw away what is being
// written.
export function databasesBusy(view, rest) { return view === 'database' && tabOf(rest) === 'console'; }

// loadDatabases asks for what a page shows. had is what it shows already,
// for a refresh of its own: what the server said stays as it is.
export async function loadDatabases(view, rest, api, signal, had) {
  const list = await api('databases', { signal });
  if (view === 'databases') return { list };
  const [cluster, id] = rest;
  const base = 'clusters/' + enc(cluster || '') + '/databases/' + enc(id || '');
  const tab = tabOf(rest);
  const d = await api(base, { signal });
  const out = { list, d, tab, base, c: list.clusters.find(c => c.name === cluster) || {} };
  if (!LIVE.has(tab)) return out;
  if (had && had.base === base && (had.now || had.nowError)) return Object.assign(out, { now: had.now, nowError: had.nowError, at: had.at });
  try {
    out.now = await api(base + '/overview', { signal });
  } catch (e) {
    if (e.name === 'AbortError' || e.status === 401) throw e;
    out.nowError = e.message;
  }
  out.at = Date.now();
  return out;
}

export function renderDatabases(view, data, ui) {
  return view === 'databases' ? listPage(data.list, ui) : databasePage(data, ui);
}

const pageOf = (ui, d, tab) => ui.routeHash({ view: 'database', ns: '', rest: tab ? [d.cluster, d.name, tab] : [d.cluster, d.name] });

// ---------------------------------------------------------------- list

// backupState says in a line how a database's backups are.
function backupState(d, ui) {
  const { h, t, ago, bytes, pill } = ui;
  const b = d.backup;
  if (!b.bucket) return h('span', { class: 'muted' }, t('dbx.noBackup'));
  const out = [];
  const last = d.lastBackup;
  if (d.problem) out.push(h('div', { class: 'status-bad small-text dbx-why' }, '⚠ ' + d.problem));
  else if (d.lastRun && d.lastRun.state === 'running') out.push(h('div', { class: 'status-warn' }, '⏳ ' + t('dbx.running', ago(d.lastRun.started))));
  else if (d.lastRun && d.lastRun.state === 'failed') out.push(h('div', { class: 'status-bad' }, '✗ ' + t('dbx.failed', ago(d.lastRun.finished || d.lastRun.started))),
    h('div', { class: 'muted small-text dbx-why' }, d.lastRun.detail));
  if (last) out.push(h('div', null, pill((d.late ? '⚠ ' : '✓ ') + t('dbx.lastGood', ago(last.finished)), d.late ? 'bad' : 'ok'), h('span', { class: 'muted' }, ' · ' + bytes(last.bytes))));
  else if (!d.known) out.push(h('div', { class: 'muted' }, t('dbx.notKnown')));
  else out.push(h('div', { class: d.late ? 'status-bad' : 'muted' }, (d.late ? '⚠ ' : '') + t('dbx.neverBacked')));
  return out;
}

function schedule(d, ui) {
  const b = d.backup;
  if (!b.bucket) return '—';
  if (!b.enabled) return ui.h('span', { class: 'muted' }, ui.t('dbx.byHand'));
  return ui.t('dbx.daily', String(b.hour).padStart(2, '0') + ':' + String(b.minute).padStart(2, '0'), b.timeZone, b.keepDays);
}

// restorable says whether the latest backup tried came back.
function restorable(d, ui) {
  const { h, t, ago, pill } = ui;
  const r = d.lastDrill;
  if (!d.backup.bucket) return h('span', { class: 'muted' }, '—');
  const stuck = d.untried ? h('div', { class: 'status-warn small-text dbx-why' }, '⚠ ' + d.untried) : null;
  if (!r) return h('div', null, h('span', { class: 'muted' }, t('dbx.notTried')), stuck);
  if (r.state === 'running') return h('span', { class: 'status-warn' }, '⏳ ' + t('dbx.trying'));
  if (r.state === 'done') {
    return h('div', null, pill('✓ ' + t('dbx.restorable'), 'ok'),
      h('div', { class: 'muted small-text' }, t('dbx.cameBack', ago(r.finished), r.tables || 0, (r.rows || 0).toLocaleString())), stuck);
  }
  return h('div', null, pill('✗ ' + t('dbx.notRestorable'), 'bad'), h('div', { class: 'muted small-text dbx-why' }, r.detail), stuck);
}

// replication says in a line how a database's replicas are, when they are
// watched.
function replication(d, ui) {
  const { h, t } = ui;
  const r = d.replication;
  if (!r) return null;
  const bad = r.problems || [];
  if (bad.includes('DatabaseUnwatched')) return h('div', { class: 'status-bad small-text dbx-why' }, '⚠ ' + t('dbx.unwatched') + ' ' + r.error);
  if (!r.at) return null;
  const parts = [t('dbx.replicasNow', d.replicas ? r.count + '/' + d.replicas : r.count), r.lag == null ? null : t('dbx.lagNow', secs(ui, r.lag))].filter(Boolean).join(' · ');
  return !bad.length && !r.count && !d.replicas ? null : h('div', { class: bad.length ? 'status-warn small-text' : 'muted small-text' }, (bad.length ? '⚠ ' : '') + parts);
}

function capabilityNote(c, ui) {
  const { t } = ui;
  if (!c.online) return t('dbx.offline', c.name);
  if (!c.capable) return t('dbx.agentOff', c.name);
  return '';
}

function listPage(list, ui) {
  const { h, t, button, emptyState, matches, mono } = ui;
  const rows = list.databases.filter(d => matches(ui.words(), [d.name, d.cluster, d.address, d.backup.bucket]));
  const able = list.clusters.filter(c => c.capable);
  if (!list.clusters.length) return emptyState(t('dbx.noClusters'));
  const found = list.found.filter(f => foundMatches(f, ui));
  const orphans = list.clusters.flatMap(c => (c.orphans || []).map(o => ({ ...o, cluster: c.name })));
  return [
    list.where ? null : h('div', { class: 'banner' }, t('mailNotKept')),
    able.length ? null : h('div', { class: 'banner' }, t('dbx.noneCapable')),
    list.clusters.filter(c => c.error).map(c => h('div', { class: 'banner' }, '⚠ ' + t('dbx.lookFailed', c.name) + ' ' + c.error)),
    h('section', { class: 'panel' },
      h('div', { class: 'issue' },
        h('div', { class: 'what' }, h('div', { class: 'detail' }, t('dbx.hint'))),
        h('div', { class: 'actions' }, h('button', { type: 'button', class: 'btn primary', disabled: !able.length, onclick: () => databaseForm(list, null, ui) }, '+ ' + t('dbx.add')))),
      rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat dbx-list' },
        h('thead', null, h('tr', null, ['name', 'schedule', 'backup', 'restore'].map(k => h('th', null, t('dbx.col.' + k))), h('th'))),
        h('tbody', null, rows.map(d => {
          const c = list.clusters.find(c => c.name === d.cluster) || {};
          const note = capabilityNote(c, ui);
          return h('tr', { class: d.late || d.problem ? 'problem' : null },
            h('td', null, h('a', { class: 'ns-link', href: pageOf(ui, d) }, h('strong', null, d.name)),
              h('div', { class: 'muted small-text' }, d.cluster + ' · ', mono(d.address)), replication(d, ui),
              note ? h('div', { class: 'status-warn small-text' }, '⚠ ' + note) : null),
            h('td', { class: 'small-text' }, schedule(d, ui)),
            h('td', null, backupState(d, ui)),
            h('td', null, restorable(d, ui)),
            h('td', { class: 'actions-cell' },
              h('a', { class: 'btn small', href: pageOf(ui, d) }, t('dbx.open')),
              d.backup.bucket ? h('button', { type: 'button', class: 'btn small', disabled: !c.backups || !c.online, onclick: () => start(ui, d, 'backup') }, t('dbx.backupNow')) : null,
              button(t('edit'), () => databaseForm(list, d, ui), 'small'),
              button(t('dsRemove'), () => removeDatabase(ui, d), 'small')));
        }))))
        : list.databases.length || !list.found.length ? h('div', { class: 'empty-note' }, list.databases.length ? t('noMatch') : t('dbx.none')) : null),
    list.found.length ? foundPanel(list, found, ['server', 'state', 'use', 'disk', 'others'], t('dbx.foundHint'), ui, f => [
      h('td', null, outerBackups(f, ui)),
      h('td', { class: 'actions-cell' },
        (f.added || []).length
          ? h('a', { class: 'btn small', href: pageOf(ui, { cluster: f.cluster, name: f.added[0] }) }, t('dbx.open'))
          : h('button', { type: 'button', class: 'btn small', disabled: !clusterOf(list, f).capable, onclick: () => databaseForm(list, null, ui, f) }, t('dbx.addThis'))),
    ]) : null,
    orphans.length ? ui.panel('⚠ ' + t('dbx.orphans'), [
      h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('dbx.orphansHint')))),
      orphans.map(o => h('div', { class: 'issue' },
        h('div', { class: 'what' }, mono(o.namespace + '/' + o.cronJob), h('span', { class: 'muted' }, ' · ' + o.cluster)),
        button(t('dbx.orphanRemove'), () => removeOrphan(ui, o), 'small danger'))),
    ]) : null,
  ];
}

// ---------------------------------------------------------------- what runs in the clusters

const clusterOf = (list, f) => list.clusters.find(c => c.name === f.cluster) || {};

// foundMatches tells whether the filter leaves a server that was found.
export function foundMatches(f, ui) {
  return ui.matches(ui.words(), [f.name, f.namespace, f.cluster, f.service, f.product, f.image, ...(f.nodes || []), ...(f.added || [])]);
}

// foundPanel lists the servers of a kind that run in the clusters, seen
// from their pods, added here or not; more gives a row's last cells.
export function foundPanel(list, rows, cols, hint, ui, more) {
  const { h, t, mono, cpu, bytes, volumeUse } = ui;
  const image = f => f.image.replace(/@.*$/, '').split('/').pop();
  const state = f => {
    const well = f.ready === f.pods;
    return [
      h('div', { class: well ? 'status-ok' : f.ready ? 'status-warn' : 'status-bad' }, (well ? '● ' : '⚠ ') + t('dbx.podsReady', f.ready, f.pods)),
      !well && f.reason ? h('div', { class: 'status-bad small-text dbx-why' }, f.reason) : null,
      h('div', { class: 'muted small-text' }, (f.nodes || []).join(', ')),
    ];
  };
  const use = f => (f.usage ? [
    h('div', null, cpu(f.usage.cpuMilli), h('span', { class: 'muted' }, f.limits && f.limits.cpuMilli ? ' / ' + cpu(f.limits.cpuMilli) : '')),
    h('div', null, bytes(f.usage.memoryBytes), h('span', { class: 'muted' }, f.limits && f.limits.memoryBytes ? ' / ' + bytes(f.limits.memoryBytes) : '')),
  ] : h('span', { class: 'muted' }, '—'));
  const disk = f => ((f.volumes || []).length ? f.volumes.map(v => h('div', { title: v.name },
    v.capacityBytes ? volumeUse(v) : h('span', { class: 'muted' }, v.capacity || '—'))) : h('span', { class: 'muted' }, '—'));
  return ui.panel(t('dbx.found'), [
    h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, hint))),
    rows.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat dbx-found' },
      h('thead', null, h('tr', null, cols.map(k => h('th', null, t('dbx.col.' + k))), h('th'))),
      h('tbody', null, rows.map(f => {
        const c = clusterOf(list, f);
        return h('tr', { class: f.ready < f.pods ? 'problem' : null },
          h('td', null, h('a', { class: 'ns-link', href: ui.routeHash({ cluster: f.cluster, view: 'pods', ns: f.namespace, q: f.name }) }, h('strong', null, f.name)),
            h('div', { class: 'muted small-text' }, f.cluster + ' · ' + f.namespace + ' · ', mono(f.service + ':' + f.port)),
            h('div', { class: 'muted small-text', title: f.image }, f.product + ' · ' + image(f)),
            c.online ? null : h('div', { class: 'status-warn small-text' }, '⚠ ' + t('dbx.offline', f.cluster))),
          h('td', null, state(f)), h('td', null, use(f)), h('td', null, disk(f)), more(f));
      })))) : h('div', { class: 'empty-note' }, t('noMatch')),
  ]);
}

// outerBackups are the backups of a database that are not taken here, as
// metrics tell of them.
function outerBackups(f, ui) {
  const { h, t, ago, bytes, pill } = ui;
  if (!(f.backups || []).length) return h('span', { class: 'muted', title: t('dbx.outerHelp') }, '—');
  return f.backups.map(b => h('div', null,
    pill((b.late ? '⚠ ' : '✓ ') + (b.at ? t('dbx.lastGood', ago(b.at)) : t('dbx.neverBacked')), b.late ? 'bad' : 'ok'),
    h('span', { class: 'muted' }, [b.bytes ? ' · ' + bytes(b.bytes) : '', b.place ? ' · ' + b.place : ''].join(''))));
}

// freeName is what a server that was found could be named here.
function freeName(list, f) {
  const taken = new Set(list.databases.filter(d => d.cluster === f.cluster).map(d => d.name));
  const ok = s => /^[a-z0-9]([a-z0-9-]{0,35}[a-z0-9])?$/.test(s) && !taken.has(s);
  return [f.name, f.namespace + '-' + f.name, f.namespace].find(ok) || '';
}

// ---------------------------------------------------------------- changes

async function act(ui, f) {
  try {
    const res = await f();
    if (res && res.message) ui.toast(res.message);
    ui.refresh();
    return true;
  } catch (e) {
    if (e.status !== 401) ui.toast(e.message, true);
    return false;
  }
}

function start(ui, d, what) {
  return act(ui, async () => {
    await ui.api('clusters/' + enc(d.cluster) + '/databases/' + enc(d.id) + '/' + what, { method: 'POST' });
    return { message: ui.t(what === 'drill' ? 'dbx.drillStarted' : 'dbx.backupStarted', d.name) };
  });
}

async function removeDatabase(ui, d) {
  const { t } = ui;
  if (!await ui.ask({ title: t('dbx.removeTitle', d.name), message: t(d.backup.bucket ? 'dbx.removeWithBackups' : 'dbx.removeText'), confirm: t('dsRemove'), danger: true })) return;
  if (await act(ui, () => ui.api('clusters/' + enc(d.cluster) + '/databases/' + enc(d.id), { method: 'DELETE' })) && ui.view() === 'database') {
    location.hash = ui.routeHash({ view: 'databases', ns: '', rest: [] });
  }
}

async function removeOrphan(ui, o) {
  const { t } = ui;
  if (!await ui.ask({ title: t('dbx.orphanRemove'), message: t('dbx.orphanText', o.namespace + '/' + o.cronJob), confirm: t('dbx.orphanRemove'), danger: true })) return;
  act(ui, () => ui.api('clusters/' + enc(o.cluster) + '/databases/orphans/' + enc(o.id), { method: 'DELETE' }));
}

// ---------------------------------------------------------------- form

const browserZone = () => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'Etc/UTC';
  } catch {
    return 'Etc/UTC';
  }
};

const quoteIdent = s => '"' + s.replaceAll('"', '""') + '"';
// A shell takes these as they are: the names may have no other characters.
export const word = (s, otherwise) => (/^[A-Za-z0-9._-]+$/.test(s) ? s : otherwise);
const address = s => (/^https?:\/\/[A-Za-z0-9.:/_[\]-]+$/.test(s) ? s : 'https://S3-ADDRESS');

// bucketPrep are the commands that let a bucket's Secret be used, for these
// addresses alone.
export function bucketPrep(space, secret, endpoints) {
  const n = 'kubectl -n ' + space + ' ';
  return n + 'label secret ' + secret + ' ' + BUCKET_LABEL + '\n' +
    n + "annotate secret " + secret + " --overwrite '" + BUCKET_ENDPOINTS + '=' + endpoints.map(e => address(e.replace(/\/+$/, ''))).join(',') + "'";
}

// databaseForm sets up a database: d as it is now, or a new one, whose
// address is that of a server that was found, when one is given.
function databaseForm(list, d, ui, from) {
  const { h, t, dialogField, formNote, button } = ui;
  const v = d || { port: 5432, tls: 'prefer', passwordKey: 'password', backup: {},
    ...(from ? { name: freeName(list, from), namespace: from.namespace, service: from.service, port: from.port } : null) };
  const b = v.backup;
  const fresh = !b.bucket;
  const text = (value, attrs) => h('input', Object.assign({ type: 'text', value: value == null ? '' : String(value), autocomplete: 'off', spellcheck: 'false', class: 'mono' }, attrs));
  const number = (value, min, max) => h('input', { type: 'number', min: String(min), max: String(max), value: String(value) });
  const check = on => h('input', { type: 'checkbox', checked: !!on });
  const cluster = h('select', { disabled: !!d }, (d ? [d.cluster] : list.clusters.filter(c => c.capable).map(c => c.name)).map(n => h('option', { value: n, selected: !!from && n === from.cluster }, n)));
  const name = text(v.name, { maxlength: '37', placeholder: 'shop', disabled: !!d });
  const ns = text(v.namespace, { placeholder: 'shop', list: 'dbx-namespaces' });
  const service = text(v.service, { placeholder: 'postgres', list: 'dbx-services' });
  const nsList = h('datalist', { id: 'dbx-namespaces' });
  const serviceList = h('datalist', { id: 'dbx-services' });
  const port = number(v.port, 1, 65535);
  const database = text(v.database, { maxlength: '63', placeholder: 'shop' });
  const user = text(v.user, { maxlength: '63', placeholder: 'kartal' });
  const secret = text(v.secret, { placeholder: 'shop-db' });
  const passwordKey = text(v.passwordKey, { placeholder: 'password' });
  const tls = h('select', null, ['prefer', 'require', 'disable'].map(k => h('option', { value: k, selected: k === v.tls }, t('dbx.tls.' + k))));
  const allowConsole = check(v.console);
  const replicas = number(v.replicas || 0, 0, 50);
  const lagSeconds = number(d ? v.lagSeconds || 0 : 300, 0, 604800);
  const enabled = check(b.enabled);
  const time = h('input', { type: 'time', value: String(b.hour == null || fresh ? 3 : b.hour).padStart(2, '0') + ':' + String(fresh ? 30 : b.minute).padStart(2, '0') });
  const zone = text(fresh ? browserZone() : b.timeZone, { list: 'dbx-zones' });
  const zones = h('datalist', { id: 'dbx-zones' }, (Intl.supportedValuesOf ? Intl.supportedValuesOf('timeZone') : []).map(z => h('option', { value: z })));
  const keepDays = number(b.keepDays || 14, 1, 3650);
  const maxGB = number(b.maxGB || 20, 1, 2000);
  const drillDays = number(fresh ? 7 : b.drillDays || 0, 0, 365);
  const endpoint = text(b.endpoint, { placeholder: 'https://s3.example.org', inputmode: 'url' });
  const region = text(b.region, { placeholder: 'us-east-1' });
  const bucket = text(b.bucket, { placeholder: 'backups' });
  const prefix = text(b.prefix, { placeholder: 'databases' });
  const pathStyle = check(fresh || b.pathStyle);
  const bucketSecret = text(b.secret, { placeholder: 'backup-bucket' });

  // Services of the cluster that listen where PostgreSQL does.
  let services = [];
  const offer = () => {
    nsList.replaceChildren(...[...new Set(services.map(s => s.namespace))].map(n => h('option', { value: n })));
    serviceList.replaceChildren(...services.filter(s => !ns.value.trim() || s.namespace === ns.value.trim())
      .map(s => h('option', { value: s.name }, s.namespace + '/' + s.name)));
  };
  const ask = async () => {
    const of = cluster.value;
    try {
      const all = await ui.api('clusters/' + enc(of) + '/services');
      if (of !== cluster.value) return;
      services = (all || []).filter(s => /postgres|pg|5432/i.test(s.name + ' ' + JSON.stringify(s.ports || '')));
      offer();
    } catch { /* the names can be typed */ }
  };
  ns.addEventListener('input', offer);
  cluster.addEventListener('change', ask);
  ask();

  // What has to be done in the cluster first, with the names typed here.
  const prep = h('pre', { class: 'dbx-prep mono' });
  const showPrep = () => {
    const space = word(ns.value.trim(), 'NAMESPACE');
    const typed = user.value.trim() || 'kartal';
    const role = /^[a-z_][a-z0-9_]*$/.test(typed) ? typed : quoteIdent(typed);
    // Ending sessions is for agents that may change things.
    const write = (list.clusters.find(c => c.name === cluster.value) || {}).write;
    prep.textContent = '-- psql\nCREATE ROLE ' + role + " LOGIN PASSWORD '…';\nGRANT pg_monitor, pg_read_all_data" + (write ? ', pg_signal_backend' : '') + ' TO ' + role +
      ';\n\n# kubectl\nkubectl -n ' + space + ' label secret ' + word(secret.value.trim(), 'SECRET') + ' ' + LABEL +
      (bucketSecret.value.trim() ? '\n' + bucketPrep(space, word(bucketSecret.value.trim(), 'BUCKET-SECRET'), [endpoint.value.trim()]) : '');
  };
  const policy = h('div', null,
    h('div', { class: 'field-row three' }, dialogField(t('dbx.f.time'), time), dialogField(t('dbx.f.zone'), zone), dialogField(t('dbx.f.keep'), keepDays, t('dbx.f.keepHelp'))),
    h('div', { class: 'field-row' }, dialogField(t('dbx.f.drill'), drillDays, t('dbx.f.drillHelp')), dialogField(t('dbx.f.max'), maxGB, t('dbx.f.maxHelp'))),
    h('div', { class: 'field-row three' }, dialogField(t('dbx.f.endpoint'), endpoint), dialogField(t('dbx.f.bucket'), bucket), dialogField(t('dbx.f.prefix'), prefix)),
    h('div', { class: 'field-row' }, dialogField(t('dbx.f.bucketSecret'), bucketSecret, t('dbx.f.bucketSecretHelp')), dialogField(t('dbx.f.region'), region)),
    h('label', { class: 'check-line' }, pathStyle, t('dbx.f.pathStyle')));
  const note = formNote();
  const save = h('button', { type: 'submit', class: 'btn primary' }, t('dbx.save'));
  const val = el => el.value.trim();
  const form = h('form', {
    class: 'dialog wide',
    oninput: showPrep,
    onsubmit: async e => {
      e.preventDefault();
      const [hour, minute] = (time.value || '03:30').split(':').map(Number);
      const target = val(endpoint) || val(bucket) || val(bucketSecret) || enabled.checked;
      const body = {
        name: val(name), namespace: val(ns), service: val(service), port: Number(port.value) || 0, database: val(database), user: val(user),
        secret: val(secret), passwordKey: val(passwordKey), tls: tls.value, console: allowConsole.checked,
        replicas: Number(replicas.value) || 0, lagSeconds: Number(lagSeconds.value) || 0,
        backup: !target ? {} : {
          enabled: enabled.checked, hour, minute, timeZone: val(zone), keepDays: Number(keepDays.value) || 0, maxGB: Number(maxGB.value) || 0, drillDays: Number(drillDays.value) || 0,
          endpoint: val(endpoint), region: val(region), bucket: val(bucket), prefix: val(prefix), pathStyle: pathStyle.checked,
          secret: val(bucketSecret),
        },
      };
      save.disabled = true;
      try {
        await ui.api('clusters/' + enc(cluster.value) + '/databases' + (d ? '/' + enc(d.id) : ''), { method: d ? 'PUT' : 'POST', body });
        close();
        ui.toast(t('dbx.saved', body.name));
        ui.refresh();
      } catch (err) {
        if (err.status !== 401) note.say(err.message, 'bad');
        save.disabled = false;
      }
    },
  },
  h('h2', null, d ? t('dbx.editTitle', d.name) : t('dbx.addTitle')),
  h('div', { class: 'field-row' }, dialogField(t('dbx.f.name'), name, t('dbx.f.nameHelp')), dialogField(t('dbx.f.cluster'), cluster)),
  h('div', { class: 'field-row three' }, dialogField(t('dbx.f.namespace'), ns), dialogField(t('dbx.f.service'), service, t('dbx.f.serviceHelp')), dialogField(t('dbx.f.port'), port)),
  h('div', { class: 'field-row three' }, dialogField(t('dbx.f.database'), database), dialogField(t('dbx.f.user'), user), dialogField(t('dbx.f.tls'), tls)),
  h('div', { class: 'field-row' }, dialogField(t('dbx.f.secret'), secret, t('dbx.f.secretHelp')), dialogField(t('dbx.f.passwordKey'), passwordKey)),
  h('div', { class: 'field-row' }, dialogField(t('dbx.f.replicas'), replicas, t('dbx.f.replicasHelp')), dialogField(t('dbx.f.lag'), lagSeconds, t('dbx.f.lagHelp'))),
  h('label', { class: 'check-line' }, allowConsole, t('dbx.f.console')),
  h('fieldset', null, h('legend', null, t('dbx.f.backups')), h('label', { class: 'check-line' }, enabled, t('dbx.f.enabled')), policy),
  h('details', { class: 'dbx-prepare', open: !d }, h('summary', null, t('dbx.prepare')), h('p', { class: 'muted small-text' }, t('dbx.prepareHelp')), prep),
  nsList, serviceList, zones, note,
  h('div', { class: 'dialog-actions' }, button(t('cancel'), () => close()), save));
  showPrep();
  const close = ui.modal(form);
  (d ? ns : from ? database : name).focus();
}

// ---------------------------------------------------------------- one database

function databasePage(data, ui) {
  const { h, t, button, mono } = ui;
  const { d, c, tab } = data;
  const note = capabilityNote(c, ui);
  const tabs = h('nav', { class: 'detail-tabs reg-tabs' }, TABS.filter(k => k !== 'console' || d.console).map(k => h('a', {
    class: k === tab ? 'dtab active' : 'dtab', href: pageOf(ui, d, k), 'aria-current': k === tab ? 'page' : null,
  }, t('dbx.tab.' + k), k === 'sessions' && data.now && blockedCount(data.now) ? h('span', { class: 'tab-count' }, '⚠ ' + blockedCount(data.now)) : null)));
  const head = h('div', { class: 'dbx-head' },
    h('a', { class: 'ns-link', href: ui.routeHash({ view: 'databases', ns: '', rest: [] }) }, '← ' + t('databases')),
    h('h2', null, d.name), h('span', { class: 'muted' }, d.cluster + ' · ', mono(d.address)), h('span', { class: 'grow' }),
    data.now ? h('span', { class: 'muted small-text' }, t('dbx.asked', new Date(data.at).toLocaleTimeString(), data.now.millis)) : null,
    button(t('edit'), () => databaseForm(data.list, d, ui), 'small'),
    button(t('dsRemove'), () => removeDatabase(ui, d), 'small'));
  let body;
  if (tab === 'backups') body = backupsTab(data, ui);
  else if (tab === 'console') body = d.console ? consoleTab(data, ui) : ui.emptyState(t('dbx.consoleOff'));
  else if (data.nowError) body = ui.panel('⚠ ' + t('dbx.cannotAsk'), h('div', { class: 'issue' }, h('div', { class: 'what mono' }, data.nowError)), 'errors');
  else if (tab === 'sessions') body = sessionsTab(data, ui);
  else if (tab === 'statements') body = statementsTab(data.now, ui);
  else if (tab === 'tables') body = tablesTab(data.now, ui);
  else body = statusTab(data, ui);
  return [note && !data.nowError ? h('div', { class: 'banner' }, '⚠ ' + note) : null, head, tabs, body];
}

const blockedCount = v => v.sessions.filter(s => (s.blockedBy || []).length).length;
const secs = (ui, s) => (s == null ? '—' : s < 1 ? Math.round(s * 1000) + ' ms' : ui.span(s * 1000));
const millis = (ui, ms) => (ms < 1000 ? (ms < 10 ? ms.toFixed(2) : Math.round(ms)) + ' ms' : ms < 60000 ? (ms / 1000).toFixed(1) + ' s' : ui.span(ms));
const count = n => (n || 0).toLocaleString();
const hitRate = x => (x.hit + x.read > 0 ? (100 * x.hit / (x.hit + x.read)).toFixed(1) + '%' : '—');

// sql shows a statement's first lines, and all of it when clicked.
function sql(text, ui, key) {
  const { h } = ui;
  if (!text) return h('span', { class: 'muted' }, '—');
  const el = h('code', {
    class: opened.has(key) ? 'dbx-sql open' : 'dbx-sql', title: ui.t('dbx.wholeStatement'),
    onclick: () => {
      if (ui.selecting()) return;
      if (opened.has(key)) opened.delete(key);
      else opened.add(key);
      el.classList.toggle('open');
    },
  }, text.trim());
  return el;
}

// worries are what of a server's state needs somebody.
function worries(v, ui) {
  const { t, bytes } = ui;
  const out = [];
  const used = Object.values(v.connections || {}).reduce((a, n) => a + n, 0);
  if (v.maxConnections && used >= v.maxConnections * 0.85) out.push(['bad', t('dbx.w.connections', used, v.maxConnections)]);
  const blocked = blockedCount(v);
  if (blocked) out.push(['bad', t('dbx.w.blocked', blocked), 'sessions']);
  for (const s of v.sessions) {
    if ((s.state || '').startsWith('idle in transaction') && s.xactAge > 300) out.push(['warn', t('dbx.w.idle', s.pid, s.app || s.user, secs(ui, s.xactAge)), 'sessions']);
    else if (s.state === 'active' && s.queryAge > 300) out.push(['warn', t('dbx.w.long', s.pid, s.app || s.user, secs(ui, s.queryAge)), 'sessions']);
  }
  for (const s of v.slots) if (!s.active && s.bytes > 2 ** 30) out.push([s.bytes > 10 * 2 ** 30 ? 'bad' : 'warn', t('dbx.w.slot', s.name, bytes(s.bytes))]);
  for (const r of v.replicas) if (r.lag > 60) out.push(['warn', t('dbx.w.replica', r.name, secs(ui, r.lag))]);
  if (v.replica && v.replayLag > 60) out.push(['warn', t('dbx.w.behind', secs(ui, v.replayLag))]);
  for (const d of v.databases) if (d.xidAge > 1e9) out.push([d.xidAge > 1.6e9 ? 'bad' : 'warn', t('dbx.w.xid', d.name, count(d.xidAge))]);
  return out;
}

function table(ui, cols, rows, cls) {
  const { h, t } = ui;
  return h('div', { class: 'table-wrap' }, h('table', { class: 'flat ' + (cls || '') },
    h('thead', null, h('tr', null, cols.map(k => h('th', { class: k.startsWith('#') ? 'num' : null }, k ? t('dbx.col.' + k.replace('#', '')) : '')))),
    h('tbody', null, rows)));
}
const num = (ui, ...x) => ui.h('td', { class: 'num' }, ...x);

function statusTab({ d, now: v }, ui) {
  const { h, t, bytes, pill, panel, mono } = ui;
  const conns = v.connections || {};
  const used = Object.values(conns).reduce((a, n) => a + n, 0);
  const total = v.databases.reduce((a, x) => a + (x.bytes || 0), 0);
  const all = v.databases.reduce((a, x) => ({ hit: a.hit + x.hit, read: a.read + x.read }), { hit: 0, read: 0 });
  const card = (label, value, small, bad) => h('div', { class: bad ? 'card bad' : 'card' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value, small ? h('small', null, ' ' + small) : null));
  const list = worries(v, ui);
  return [
    v.seesAll || v.superuser ? null : h('div', { class: 'banner' }, t('dbx.seesLittle', v.user)),
    h('div', { class: 'cards' },
      card(t('dbx.connections'), String(used), '/ ' + v.maxConnections, v.maxConnections && used >= v.maxConnections * 0.85),
      card(t('dbx.active'), String(conns.active || 0)),
      card(t('dbx.idleInTx'), String(Object.entries(conns).filter(([k]) => k.startsWith('idle in transaction')).reduce((a, [, n]) => a + n, 0))),
      card(t('dbx.size'), bytes(total)),
      card(t('dbx.hit'), hitRate(all)),
      card(t('dbx.up'), ui.span(v.uptime * 1000))),
    list.length ? panel('⚠ ' + t('dbx.attention'), list.map(([kind, text, tab]) => h('div', { class: 'issue' }, h('div', { class: 'what' }, h('span', { class: 'status-' + kind }, text)),
      tab ? h('a', { class: 'btn small', href: pageOf(ui, d, tab) }, t('dbx.tab.' + tab)) : null)), 'errors') : null,
    panel(t('dbx.databases'), table(ui, ['database', '#size', '#sessions', '#hit', '#commits', '#rollbacks', '#deadlocks', '#temp'], v.databases.map(x => h('tr', null,
      h('td', null, h('strong', null, x.name)), num(ui, bytes(x.bytes)), num(ui, count(x.sessions)), num(ui, hitRate(x)), num(ui, count(x.commits)), num(ui, count(x.rollbacks)),
      num(ui, count(x.deadlocks)), num(ui, bytes(x.tempBytes)))))),
    v.replica || v.replicas.length ? panel(t('dbx.replication'), [
      h('div', { class: 'issue' }, h('div', { class: 'what' }, v.replica ? t('dbx.isReplica', secs(ui, v.replayLag)) : t('dbx.isPrimary'),
        v.pod || v.address ? h('div', { class: 'detail' }, t('dbx.thisServer') + ' ', mono(v.pod || v.address)) : null)),
      v.replicas.length ? table(ui, ['replica', 'client', 'state', 'sync', '#behind', '#lag'], v.replicas.map(r => h('tr', null,
        h('td', null, h('strong', null, r.name || '—'), r.logical || r.walOnly ? h('div', { class: 'muted small-text' }, t(r.logical ? 'dbx.logical' : 'dbx.walOnly')) : null),
        h('td', { class: 'mono' }, r.pod || r.client || '—', r.pod ? h('div', { class: 'muted small-text' }, r.client) : null),
        h('td', null, pill(r.state || '—', r.state === 'streaming' ? 'ok' : 'warn')), h('td', null, r.sync),
        num(ui, bytes(r.bytes)), num(ui, r.lag == null ? '—' : secs(ui, r.lag))))) : null]) : null,
    v.slots.length ? panel(t('dbx.slots'), [table(ui, ['slot', 'type', 'state', '#kept'], v.slots.map(s => h('tr', null,
      h('td', null, h('strong', null, s.name)), h('td', null, s.type), h('td', null, s.active ? pill(t('dbx.inUse'), 'ok') : pill(t('dbx.unused'), 'warn')), num(ui, bytes(s.bytes))))),
    h('div', { class: 'more-note' }, t('dbx.slotsHint'))]) : null,
    (v.skipped || []).length ? panel('⚠ ' + t('dbx.skipped'), h('ul', null, v.skipped.map(s => h('li', { class: 'mono small-text' }, s))), 'errors') : null,
    h('div', { class: 'more-note' }, v.version + ' · ' + t('dbx.signedInAs', v.user) + ' · ' + t(v.encrypted ? 'dbx.encrypted' : 'dbx.plain')),
  ];
}

function sessionsTab({ d, c, now: v }, ui) {
  const { h, t, button, matches, pill } = ui;
  const holds = new Map();
  for (const s of v.sessions) for (const p of s.blockedBy || []) holds.set(p, (holds.get(p) || 0) + 1);
  const rows = v.sessions.filter(s => matches(ui.words(), [s.pid, s.database, s.user, s.app, s.client, s.state, s.wait, s.query]));
  const mayEnd = c.write && (v.signals || v.superuser);
  const end = async (s, op) => {
    const who = (s.app || s.user) + ' (' + s.pid + ')';
    if (!await ui.ask({ title: t('dbx.' + op + 'Title', who), message: t('dbx.' + op + 'Text'), confirm: t('dbx.' + op), danger: op === 'terminate' })) return;
    act(ui, () => ui.api('clusters/' + enc(d.cluster) + '/databases/' + enc(d.id) + '/sessions/' + s.pid + '/' + op, { method: 'POST', body: { started: s.started } }));
  };
  return h('section', { class: 'panel' },
    h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('dbx.sessionsHint'), mayEnd ? '' : ' ' + t(c.write ? 'dbx.noSignal' : 'dbx.noWrite')))),
    rows.length ? table(ui, ['session', 'state', 'statement', '#age', ''], rows.map(s => {
      const blocked = (s.blockedBy || []).length;
      const holding = holds.get(s.pid);
      const idleTx = (s.state || '').startsWith('idle in transaction');
      return h('tr', { class: blocked || holding ? 'problem' : null },
        h('td', null, h('strong', null, s.app || s.user || '—'), h('div', { class: 'muted small-text' }, 'PID ' + s.pid + ' · ' + s.user + '@' + s.database), s.client ? h('div', { class: 'muted small-text mono' }, s.client) : null),
        h('td', null, pill(s.state || '—', blocked ? 'bad' : idleTx ? 'warn' : s.state === 'active' ? 'ok' : 'idle'),
          blocked ? h('div', { class: 'status-bad small-text' }, '⛔ ' + t('dbx.blockedBy', s.blockedBy.join(', ')), s.waitsFor ? h('div', { class: 'muted' }, s.waitsFor) : null)
            : s.wait && s.state === 'active' ? h('div', { class: 'muted small-text' }, s.wait) : null,
          holding ? h('div', { class: 'status-warn small-text' }, '⚠ ' + t('dbx.holds', holding)) : null),
        h('td', null, sql(s.query, ui, 's' + s.pid)),
        num(ui, h('div', null, secs(ui, s.state === 'active' ? s.queryAge : s.stateAge)), s.xactAge != null && s.xactAge > 1 ? h('div', { class: 'muted small-text' }, t('dbx.xact', secs(ui, s.xactAge))) : null),
        h('td', { class: 'actions-cell' }, mayEnd ? [s.state === 'active' ? button(t('dbx.cancel'), () => end(s, 'cancel'), 'small') : null, button(t('dbx.terminate'), () => end(s, 'terminate'), 'small danger')] : null));
    }), 'dbx-wide') : h('div', { class: 'empty-note' }, v.sessions.length ? t('noMatch') : t('dbx.noSessions')));
}

function statementsTab(v, ui) {
  const { h, t, matches } = ui;
  if (v.statementsOff) return ui.panel(t('dbx.tab.statements'), h('div', { class: 'issue' }, h('div', { class: 'what' }, t('dbx.statements.' + v.statementsOff),
    h('pre', { class: 'mono dbx-prep' }, (v.statementsOff === 'unloaded' ? "shared_preload_libraries = 'pg_stat_statements'\n" : '') + 'CREATE EXTENSION IF NOT EXISTS pg_stat_statements;'))));
  const all = v.statements.reduce((a, s) => a + s.total, 0);
  const rows = v.statements.filter(s => matches(ui.words(), [s.query, s.database, s.user]));
  return h('section', { class: 'panel' },
    h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('dbx.statementsHint')))),
    rows.length ? table(ui, ['statement', '#total', '#calls', '#mean', '#rows', '#hit'], rows.map(s => h('tr', null,
      h('td', null, sql(s.query, ui, 'q' + s.id + s.user), h('div', { class: 'muted small-text' }, s.user + '@' + s.database)),
      num(ui, millis(ui, s.total), h('div', { class: 'bar' }, h('span', { style: { width: Math.round(100 * s.total / (all || 1)) + '%' } }))),
      num(ui, count(s.calls)), num(ui, millis(ui, s.mean)), num(ui, count(s.rows)), num(ui, hitRate(s)))), 'dbx-wide')
      : h('div', { class: 'empty-note' }, v.statements.length ? t('noMatch') : t('dbx.noStatements')));
}

function tablesTab(v, ui) {
  const { h, t, bytes, matches } = ui;
  const rows = v.tables.filter(x => matches(ui.words(), [x.name]));
  return h('section', { class: 'panel' },
    h('div', { class: 'issue' }, h('div', { class: 'what' }, h('div', { class: 'detail' }, t('dbx.tablesHint')))),
    rows.length ? table(ui, ['table', '#size', '#live', '#dead', '#seq', '#idx', '#vacuum'], rows.map(x => {
      const bloat = x.live + x.dead > 10000 && x.dead > (x.live + x.dead) * 0.2;
      return h('tr', null, h('td', { class: 'mono' }, x.name), num(ui, bytes(x.bytes)), num(ui, count(x.live)),
        num(ui, h('span', { class: bloat ? 'status-warn' : null }, (bloat ? '⚠ ' : '') + count(x.dead))), num(ui, count(x.seqScans)), num(ui, count(x.idxScans)),
        num(ui, x.vacuumed == null ? h('span', { class: 'muted' }, t('dbx.never')) : t('dbx.agoSpan', ui.span(x.vacuumed * 1000))));
    })) : h('div', { class: 'empty-note' }, v.tables.length ? t('noMatch') : t('dbx.noTables')));
}

function backupsTab({ d, c }, ui) {
  const { h, t, button, age, bytes, duration, pill, panel, mono } = ui;
  const b = d.backup;
  if (!b.bucket) return ui.emptyState(t('dbx.noBackupYet'));
  const able = c.backups && c.online;
  const running = r => (r || []).some(x => x.state === 'running');
  const state = r => (r.state === 'done' ? pill('✓ ' + t('dbx.done'), 'ok') : r.state === 'running' ? pill('⏳ ' + t('dbx.runs'), 'warn') : pill('✗ ' + t('dbx.didFail'), 'bad'));
  const key = r => (r.key ? h('div', { class: 'mono small-text' }, (b.prefix ? b.prefix + '/' : '') + r.key) : null);
  const row = drill => r => h('tr', { class: r.state === 'failed' ? 'problem' : null },
    h('td', null, age(r.started), h('div', { class: 'muted small-text' }, new Date(r.started).toLocaleString())),
    h('td', null, state(r), r.manual ? h('div', { class: 'muted small-text' }, t('dbx.byHand')) : null),
    num(ui, r.finished ? duration(r.started, r.finished) : '—'),
    num(ui, r.bytes ? bytes(r.bytes) : '—'),
    h('td', null, key(r), r.detail ? h('div', { class: 'small-text dbx-why ' + (r.state === 'failed' ? 'status-bad' : 'status-warn') }, r.detail) : null,
      drill && r.state === 'done' ? h('div', null, t('dbx.broughtBack', count(r.tables), count(r.rows))) : null));
  const last = d.lastBackup;
  return [
    c.capable && !c.backups ? h('div', { class: 'banner' }, t('dbx.backupsOff')) : null,
    d.problem ? h('div', { class: 'banner' }, '⚠ ' + d.problem) : null,
    d.untried ? h('div', { class: 'banner' }, '⚠ ' + d.untried) : null,
    h('section', { class: 'panel' },
      h('div', { class: 'issue dbx-plan' }, h('div', { class: 'what' },
        h('div', { class: 'title' }, schedule(d, ui)),
        h('div', { class: 'detail' }, mono(b.endpoint + '/' + b.bucket + (b.prefix ? '/' + b.prefix : '')), last && last.kept ? ' · ' + t('dbx.kept', last.kept, bytes(last.keptBytes)) : ''),
        h('div', { class: 'detail' }, b.drillDays ? t('dbx.drillEvery', b.drillDays) : t('dbx.drillByHand'))),
      h('div', { class: 'actions' },
        h('button', { type: 'button', class: 'btn primary', disabled: !able || running(d.runs), onclick: () => start(ui, d, 'backup') }, t('dbx.backupNow')),
        h('button', { type: 'button', class: 'btn', disabled: !able || !last || running(d.drills), title: t('dbx.drillTitle'), onclick: () => start(ui, d, 'drill') }, t('dbx.drillNow')),
        ui.me().buckets ? button(t('dbx.files'), () => showFiles(ui, d)) : null)),
      h('div', { class: 'issue dbx-plan' }, h('div', { class: 'what' }, backupState(d, ui)), h('div', null, restorable(d, ui)))),
    panel(t('dbx.runsTitle'), (d.runs || []).length ? table(ui, ['when', 'state', '#took', '#size', 'result'], d.runs.map(row(false)), 'dbx-runs') : h('div', { class: 'empty-note' }, t('dbx.noRuns'))),
    panel(t('dbx.drillsTitle'), (d.drills || []).length ? table(ui, ['when', 'state', '#took', '#size', 'result'], d.drills.map(row(true)), 'dbx-runs') : h('div', { class: 'empty-note' }, t('dbx.noDrills'))),
    h('div', { class: 'more-note' }, t('dbx.backupsHint')),
  ];
}

// showFiles opens the bucket of a database's backups where they are.
async function showFiles(ui, d) {
  try {
    const { buckets } = await ui.api('buckets');
    const b = buckets.find(x => x.cluster === d.cluster && (x.backups || []).includes(d.name));
    if (!b) throw new Error(ui.t('bkt.gone'));
    const key = (d.lastBackup || {}).key || '';
    const dir = key.slice(0, key.lastIndexOf('/') + 1);
    location.hash = ui.routeHash({ view: 'bucket', ns: '', rest: dir ? [b.cluster, b.id, 'files', dir] : [b.cluster, b.id] });
  } catch (e) {
    if (e.status !== 401) ui.toast(e.message, true);
  }
}

function consoleTab({ d, c }, ui) {
  const { h, t } = ui;
  const key = d.cluster + '/' + d.id;
  if (!consoles.has(key)) consoles.set(key, { sql: '', out: null, error: '', busy: false });
  const con = consoles.get(key);
  const out = h('div', { class: 'dbx-out' });
  const input = h('textarea', { rows: '6', class: 'mono dbx-input', spellcheck: 'false', placeholder: 'SELECT …', 'aria-label': t('dbx.tab.console'), oninput: e => { con.sql = e.target.value; } }, con.sql);
  const run = h('button', { type: 'button', class: 'btn primary', disabled: !c.console || con.busy }, t('dbx.run'));
  const show = () => {
    run.disabled = !c.console || con.busy;
    if (con.busy) return out.replaceChildren(h('div', { class: 'empty-note' }, t('loading')));
    if (con.error) return out.replaceChildren(h('div', { class: 'issue' }, h('div', { class: 'what mono status-bad' }, con.error)));
    if (!con.out) return out.replaceChildren();
    const o = con.out;
    return out.replaceChildren(
      h('div', { class: 'more-note' }, t('dbx.rowsIn', o.rows.length, o.millis), o.truncated ? h('span', { class: 'status-warn' }, ' · ' + t('dbx.cut')) : null),
      o.columns.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'flat dbx-rows' },
        h('thead', null, h('tr', null, o.columns.map(x => h('th', null, x)))),
        h('tbody', null, o.rows.map(r => h('tr', null, r.map(x => h('td', { class: 'mono' }, x == null ? h('span', { class: 'muted' }, 'NULL') : x))))))) : h('div'));
  };
  // The page may be drawn again while the server works: what is shown then
  // is where the answer goes.
  con.show = show;
  const go = async () => {
    if (con.busy || !con.sql.trim()) return;
    Object.assign(con, { busy: true, error: '', out: null });
    show();
    try {
      con.out = await ui.api('clusters/' + enc(d.cluster) + '/databases/' + enc(d.id) + '/query', { method: 'POST', body: { sql: con.sql } });
    } catch (e) {
      con.error = e.message;
    }
    con.busy = false;
    con.show();
  };
  run.addEventListener('click', go);
  input.addEventListener('keydown', e => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      go();
    }
  });
  show();
  return [
    c.console ? null : h('div', { class: 'banner' }, t('dbx.consoleAgentOff')),
    h('section', { class: 'panel dbx-console' }, input,
      h('div', { class: 'dbx-bar' }, run, h('kbd', null, 'Ctrl Enter'), h('span', { class: 'muted small-text' }, t('dbx.consoleHint'))), out),
  ];
}

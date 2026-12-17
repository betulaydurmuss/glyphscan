// glyphscan panel: hash-routed pages over the JSON API, redrawn when the
// server says a capture changed.
import { glyph, matrix, strip, beat, versions } from './charts.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');

const state = {
  token: '',
  meta: null,
  policy: null,
  captures: [],
  cid: sessionStorage.getItem('glyphscan.capture') || '',
  view: null,
  viewKey: '',
  checks: null,
  sessUI: { q: '', state: '' },
  clientUI: { q: '' },
  findUI: { level: '', open: new Set() },
  checkText: '',
  checkResult: null,
};

// --- DOM helper; text is always set as text ----------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API -----------------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

const current = () => state.captures.find((c) => c.id === state.cid) || null;

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  return state.view;
}

async function checks() {
  if (!state.checks) state.checks = await api('/api/checks');
  return state.checks;
}

const checkFor = (code) => (state.checks || []).find((c) => c.code === code) || { code, level: 'warn', title: code, why: '', fix: '' };

// --- formatting ----------------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');
const plural = (n, noun, many) => `${num(n)} ${n === 1 ? noun : many || noun + 's'}`;
const clock = (iso) => (iso && !iso.startsWith('0001') ? new Date(iso).toISOString().slice(11, 19) : '–');
const day = (iso) => (iso && !iso.startsWith('0001') ? new Date(iso).toISOString().slice(0, 10) : '–');
const mono = (t) => h('span', { class: 'mono' }, t);
const dash = (v) => (v ? v : h('span', { class: 'muted' }, '–'));

function fmtSecs(sec) {
  if (!(sec > 0)) return '0 s';
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  if (sec < 60) return `${sec.toFixed(1)} s`;
  sec = Math.round(sec);
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${sec % 60} s`;
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
}

function size(n) {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

// show replaces the page, leaving out the parts a page did not need.
function show(...kids) {
  page.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}

// --- pieces ----------------------------------------------------------------------
function head(title, sub, ...right) {
  return h('div', { class: 'head' },
    h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null),
    right.length ? h('div', { class: 'head-right' }, right) : null);
}

// crumb is the path above a detail page, in the voice of the top bar.
function crumb(...parts) {
  return h('p', { class: 'crumb' }, parts.map((p, i) => [i ? h('span', { class: 'slash' }, ' / ') : null, p]));
}

function noCapture() {
  show(head('No capture yet', 'Load one on the captures page, or start glyphscan with a file.'),
    h('p', {}, h('a', { class: 'btn', href: '#/captures' }, 'Go to captures')));
}

const LEVEL = { bad: 'serious', warn: 'warning', info: 'note' };
const level = (lv) => h('span', { class: `lv ${lv || 'none'}` }, LEVEL[lv] || 'fine');

const fpHref = (ja4) => `#/fingerprint/${encodeURIComponent(ja4)}`;
const clientHref = (addr) => `#/client/${encodeURIComponent(addr)}`;
const serverHref = (ap) => `#/server/${encodeURIComponent(ap)}`;
const sessionHref = (id) => `#/session/${encodeURIComponent(id)}`;
const hrefs = { fingerprint: fpHref, client: clientHref };

// addrOf takes the address out of "address:port" or "[address]:port".
function addrOf(ap) {
  if (ap.startsWith('[')) return ap.slice(1, ap.indexOf(']'));
  const i = ap.lastIndexOf(':');
  return i > 0 && ap.indexOf(':') === i ? ap.slice(0, i) : ap;
}

// fp shows a fingerprint as its glyph, its software and, small, its JA4.
function fp(ja4, label, policy, opts) {
  const o = opts || {};
  return h('a', { href: fpHref(ja4), class: 'fp' }, glyph(ja4, o.size || 20, policy === 'denied' ? 'denied' : ''),
    h('span', { class: 'fp-text' }, label ? h('span', { class: 'fp-label' }, label, policy === 'client' ? h('span', { class: 'known', title: 'named by the policy' }, ' ✓') : null) : null,
      o.noCode ? null : h('span', { class: 'mono fp-code' }, ja4)));
}

function chips(list, cls, limit) {
  const items = (list || []).slice(0, limit || 99);
  const more = (list || []).length - items.length;
  return h('span', { class: 'chips' }, items.map((x) => h('span', { class: `chip ${cls || ''}` }, x)), more > 0 ? h('span', { class: 'chip' }, `+${more}`) : null);
}

function table(cols, rows) {
  return h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { colspan: cols.length, class: 'muted' }, 'Nothing here.')))));
}

function td(content, cls) { return h('td', { class: cls || '' }, content); }

function kv(list) {
  return h('dl', { class: 'kv' }, list.filter(Boolean).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
}

function stats(list) {
  return h('dl', { class: 'stats' }, list.filter(Boolean).map(([k, v, cls]) => h('div', { class: cls || '' }, h('dt', {}, k), h('dd', {}, v))));
}

function seg(options, on, set) {
  return h('div', { class: 'seg', role: 'group' }, options.map(([k, label]) => h('button', { 'aria-pressed': String(on === k), onclick: () => set(k) }, label)));
}

function findingList(fs) {
  if (!fs.length) return h('p', { class: 'muted' }, 'No findings.');
  return h('ul', { class: 'flist' }, fs.map((f) => h('li', {}, level(f.level), h('div', {}, h('strong', {}, f.title), h('div', { class: 'muted' }, f.detail)))));
}

function subjectOf(f) {
  switch (f.kind) {
    case 'fingerprint': {
      const known = state.view && state.view.fingerprints.find((x) => x.ja4 === f.subject);
      return fp(f.subject, f.label, known ? known.policy : '', { size: 16 });
    }
    case 'client': return h('a', { href: clientHref(f.subject), class: 'mono' }, f.subject);
    case 'server': return h('a', { href: serverHref(f.subject), class: 'mono' }, f.subject);
    default: return h('span', { class: 'mono' }, f.label || f.subject);
  }
}

const VERDICT = { bad: 'Denied software, broken TLS or interception', warn: 'Needs attention', info: 'Nothing out of place', '': 'Nothing out of place' };

function worstOf(s) {
  if (s.bad) return 'bad';
  if (s.warn) return 'warn';
  return s.info ? 'info' : '';
}

function stateText(x) {
  return x.alert ? `${x.state} · ${x.alert}` : x.state;
}

function sessionTable(list, opts) {
  const o = opts || {};
  return table([{ label: 'Session' }, { label: 'Started' }, o.noClient ? null : { label: 'Client' }, { label: 'Server' }, { label: 'Name' },
    { label: 'Agreed' }, o.noFp ? null : { label: 'Software' }, { label: 'State' }].filter(Boolean),
  list.map((x) => h('tr', {},
    td(h('a', { href: sessionHref(x.id), class: 'mono' }, x.id)),
    td(clock(x.start), 'mono'),
    o.noClient ? null : td(h('a', { href: clientHref(addrOf(x.client)), class: 'mono' }, x.client)),
    td(h('a', { href: serverHref(x.server), class: 'mono' }, x.server)),
    td(dash(x.serverName)),
    td(x.version ? h('span', {}, x.version, h('span', { class: 'muted small block' }, x.cipher)) : dash('')),
    o.noFp ? null : td(fp(x.ja4, x.label, '', { size: 16, noCode: true })),
    td(h('span', { class: x.worst ? `${x.worst}-text` : '' }, stateText(x))))));
}

function useTable(list, what, link) {
  return table([{ label: what }, { label: 'Sessions', num: true }, { label: 'First' }, { label: 'Last' }],
    list.map((u) => h('tr', {}, td(link(u)), td(num(u.sessions), 'num'), td(clock(u.first), 'mono'), td(clock(u.last), 'mono'))));
}

function certBlock(c, i) {
  const now = state.view ? Date.parse(state.view.summary.end) : Date.now();
  const expired = Date.parse(c.notAfter) < now;
  return h('div', { class: 'cert' },
    h('div', { class: 'cert-head' }, h('span', { class: 'muted small' }, i === 0 ? 'leaf' : `chain ${i}`), h('strong', {}, c.subject),
      c.selfSigned ? h('span', { class: 'tag warn' }, 'self-signed') : null, expired ? h('span', { class: 'tag bad' }, 'expired') : null),
    kv([
      ['Issued by', c.issuer],
      ['Names', c.names.length ? chips(c.names, 'mono') : dash('')],
      ['Valid', `${day(c.notBefore)} to ${day(c.notAfter)}`],
      ['Key', `${c.key}, signed ${c.signature}`],
      ['SHA-256', h('span', { class: 'mono small wrap' }, c.sha256)],
    ]));
}

// --- Overview --------------------------------------------------------------------
async function overviewPage() {
  setNav('overview');
  const v = await view();
  if (!v) return noCapture();
  const s = v.summary;
  const w = worstOf(s);
  const cells = new Map();
  for (const x of v.sessions) {
    const k = addrOf(x.client) + '|' + x.ja4;
    cells.set(k, (cells.get(k) || 0) + 1);
  }
  const clients = [...v.clients].sort((a, b) => a.addr.localeCompare(b.addr, 'en', { numeric: true }));
  const fps = v.fingerprints;
  const top = v.findings.filter((f) => f.level !== 'info').slice(0, 6);
  show(
    h('div', { class: `verdict ${w || 'clean'}` }, h('span', { class: 'v-mark' }), h('div', {}, h('h1', {}, VERDICT[w]),
      h('p', { class: 'sub' }, `${current().name} · ${plural(s.sessions, 'TLS session')} from ${plural(s.clients, 'host')} to ${plural(s.servers, 'server')} over ${fmtSecs(s.duration)}`))),
    stats([
      ['Fingerprints', num(s.fingerprints)],
      ['Server names', num(s.names)],
      ['Refused or reset', num(s.failed), s.failed ? 'warn' : ''],
      ['Serious', num(s.bad), s.bad ? 'bad' : ''],
      ['Warnings', num(s.warn), s.warn ? 'warn' : ''],
      ['Notes', num(s.info)],
    ]),
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Who ran what'), h('a', { href: '#/fingerprints' }, 'All fingerprints')),
      h('p', { class: 'muted' }, 'One row per host, one column per fingerprint. Each glyph is drawn from the JA4 hash, so the same software always looks the same; a dot is a host that sent it, larger for more sessions, coloured by the worst finding about the software.'),
      h('div', { class: 'matrix-wrap' },
        h('div', { class: 'scroll' }, matrix(clients, fps, (a, j) => cells.get(a + '|' + j) || 0, hrefs)),
        h('ol', { class: 'fp-key' }, fps.map((f) => h('li', {}, fp(f.ja4, f.label, f.policy, { size: 18, noCode: true }), h('span', { class: 'muted small' }, plural(f.clients.length, 'host')))))),
      h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'sw none' }), 'nothing found'), h('span', {}, h('i', { class: 'sw info' }), 'note'),
        h('span', {}, h('i', { class: 'sw warn' }), 'warning'), h('span', {}, h('i', { class: 'sw bad' }), 'serious'))),
    h('div', { class: 'cols-2' },
      h('section', {}, h('h2', {}, 'Agreed versions'), versions(s.versions),
        h('ul', { class: 'vlist' }, Object.entries(s.versions || {}).sort().reverse().map(([k, n]) => h('li', {}, h('span', {}, k), h('span', { class: 'mono' }, num(n)))))),
      h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Look at first'), h('a', { href: '#/findings' }, 'All findings')),
        top.length ? h('ul', { class: 'first' }, top.map((f) => h('li', {}, level(f.level), h('span', {}, h('strong', {}, f.title), h('span', { class: 'muted block' }, subjectOf(f)))))) : h('p', { class: 'muted' }, 'Nothing serious and no warnings.'))),
    h('section', {}, h('h2', {}, 'Handshakes over time'), strip(v.activity), h('p', { class: 'muted small' }, 'Client hellos per interval; the red top of a bar is the part a server refused or reset.')));
}

// --- Fingerprints ----------------------------------------------------------------
async function fingerprintsPage() {
  setNav('fingerprints');
  const v = await view();
  if (!v) return noCapture();
  const rows = v.fingerprints.map((f) => h('tr', {},
    td(fp(f.ja4, f.label, f.policy, { size: 26 })),
    td(f.version),
    td(num(f.clients.length), 'num'),
    td(num(f.sessions), 'num'),
    td(h('span', { title: f.ja3.length > 1 ? 'The client shuffles its extensions, so JA3 changes and JA4 does not.' : '' }, num(f.ja3.length)), 'num'),
    td(f.alpn.length ? chips(f.alpn, 'mono') : dash('')),
    td(chips(f.names, '', 2)),
    td(level(f.worst))));
  show(head('Fingerprints', 'Every distinct ClientHello by its JA4: the software that sent it, how many hosts did, and how many JA3 values it hid behind.'),
    table([{ label: 'Software' }, { label: 'Best version' }, { label: 'Hosts', num: true }, { label: 'Sessions', num: true }, { label: 'JA3s', num: true }, { label: 'ALPN' }, { label: 'Names' }, { label: 'Worst' }], rows));
}

// ja4Parts writes the three parts of a JA4 under one another with what
// each says.
function ja4Parts(ja4) {
  const [a, b, c] = ja4.split('_');
  if (!c) return mono(ja4);
  const proto = { t: 'TCP', q: 'QUIC', d: 'DTLS' }[a[0]] || a[0];
  const ver = { 13: 'TLS 1.3', 12: 'TLS 1.2', 11: 'TLS 1.1', 10: 'TLS 1.0', s3: 'SSL 3.0' }[a.slice(1, 3)] || a.slice(1, 3);
  const sni = a[3] === 'd' ? 'a name' : 'an IP or nothing';
  const alpn = a.slice(8, 10) === '00' ? 'no ALPN' : `ALPN ${a[8]}…${a[9]}`;
  return h('div', { class: 'parts' },
    h('div', {}, h('span', { class: 'mono part' }, a), h('span', { class: 'muted' }, `${proto}, ${ver}, SNI ${sni}, ${Number(a.slice(4, 6))} ciphers, ${Number(a.slice(6, 8))} extensions, ${alpn}`)),
    h('div', {}, h('span', { class: 'mono part' }, b), h('span', { class: 'muted' }, 'the cipher suites, sorted and hashed')),
    h('div', {}, h('span', { class: 'mono part' }, c), h('span', { class: 'muted' }, 'the extensions, sorted, and the signature algorithms in order, hashed')));
}

function helloLists(hl) {
  const list = (title, items) => (items && items.length ? h('div', { class: 'hlist' }, h('h3', {}, title, h('span', { class: 'muted' }, ` ${items.length}`)),
    h('ol', {}, items.map((it) => h('li', { class: it.name === 'GREASE' ? 'grease' : it.note ? 'weak' : '' }, h('span', { class: 'mono code' }, it.code), h('span', {}, it.name), it.note ? h('span', { class: 'note' }, it.note) : null)))) : null);
  return h('div', { class: 'hello' },
    list('Cipher suites', hl.ciphers), list('Extensions', hl.extensions),
    h('div', {}, list('Versions', hl.versions), list('Groups', hl.groups), list('Key shares', hl.keyShares)),
    list('Signature algorithms', hl.sigAlgs));
}

async function fingerprintPage(ja4) {
  setNav('fingerprints');
  const c = current();
  if (!c) return noCapture();
  await view();
  const f = await api(`/api/captures/${c.id}/fingerprints/${encodeURIComponent(ja4)}`);
  const pol = { client: 'named by the policy', denied: 'denied by the policy' }[f.policy] || 'not in the policy';
  show(crumb(h('a', { href: '#/fingerprints' }, 'fingerprints'), mono(f.ja4)),
    h('div', { class: 'fp-hero' }, glyph(f.ja4, 76, f.policy === 'denied' ? 'denied' : ''),
      h('div', {}, h('h1', {}, f.label), h('p', { class: 'sub' }, `${f.family} · ${pol} · ${plural(f.sessions, 'session')} from ${plural(f.clients.length, 'host')}`), level(f.worst))),
    h('div', { class: 'cols-2' },
      h('section', {}, h('h2', {}, 'JA4'), ja4Parts(f.ja4), h('p', { class: 'mono small wrap muted raw' }, f.ja4Raw)),
      h('section', {}, h('h2', {}, 'At a glance'), kv([
        ['Best version', f.version],
        ['ALPN', f.alpn.length ? chips(f.alpn, 'mono') : dash('')],
        ['GREASE', f.grease ? 'yes, like a browser' : 'no'],
        ['Weak offers', f.weak.length ? chips(f.weak, 'mono bad') : 'none'],
        ['JA3', f.ja3.length > 3 ? `${num(f.ja3.length)} different values: the extensions arrive in a new order each time` : h('span', { class: 'mono small' }, f.ja3.join(' '))],
        ['Seen', `${clock(f.first)} to ${clock(f.last)}`],
      ]))),
    h('section', {}, h('h2', {}, 'Findings'), findingList(f.findings)),
    h('div', { class: 'cols-2' },
      h('section', {}, h('h2', {}, 'Hosts that sent it'), useTable(f.hosts, 'Host', (u) => h('a', { href: clientHref(u.key), class: 'mono' }, u.key))),
      h('section', {}, h('h2', {}, 'Where it went'), useTable(f.targets, 'Name', (u) => h('span', { class: 'mono' }, u.key)))),
    h('section', {}, h('h2', {}, 'The hello'), helloLists(f.hello)),
    h('section', {}, h('h2', {}, 'Latest sessions'), sessionTable(f.recent, { noFp: true })));
}

// --- Clients -------------------------------------------------------------------------
async function clientsPage() {
  setNav('clients');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.clientUI;
  const fpOf = new Map(v.fingerprints.map((f) => [f.ja4, f]));
  const list = v.clients.filter((c) => !ui.q || (c.addr + ' ' + c.label + ' ' + c.names.join(' ')).toLowerCase().includes(ui.q.toLowerCase()));
  const search = h('input', { type: 'search', placeholder: 'address, software or name', value: ui.q, 'aria-label': 'Filter clients' });
  search.addEventListener('input', () => { ui.q = search.value; clientsPage().then(() => { const el = $('.toolbar input'); el.focus(); el.setSelectionRange(ui.q.length, ui.q.length); }); });
  show(head('Clients', 'Hosts that opened TLS, the software their hellos give away and where they went.'),
    h('div', { class: 'toolbar' }, search),
    table([{ label: 'Host' }, { label: 'Software' }, { label: 'Sessions', num: true }, { label: 'Refused', num: true }, { label: 'Servers', num: true }, { label: 'Names' }, { label: 'Worst' }],
      list.map((c) => h('tr', {},
        td(h('a', { href: clientHref(c.addr), class: 'mono' }, c.addr, c.local ? null : h('span', { class: 'muted' }, ' · outside'))),
        td(h('span', { class: 'glyph-row' }, c.fingerprints.map((j) => { const f = fpOf.get(j) || {}; return h('a', { href: fpHref(j), title: `${f.label || ''}\n${j}` }, glyph(j, 18, f.policy === 'denied' ? 'denied' : '')); }), h('span', {}, c.label))),
        td(num(c.sessions), 'num'), td(c.failed ? num(c.failed) : dash(''), 'num'), td(num(c.servers), 'num'), td(chips(c.names, '', 2)), td(level(c.worst))))));
}

async function clientPage(addr) {
  setNav('clients');
  const c = current();
  if (!c) return noCapture();
  const v = await view();
  const d = await api(`/api/captures/${c.id}/clients/${encodeURIComponent(addr)}`);
  const fpOf = new Map(v.fingerprints.map((f) => [f.ja4, f]));
  show(crumb(h('a', { href: '#/clients' }, 'clients'), mono(d.addr)),
    head(d.addr, `${d.label} · ${d.local ? 'inside the network' : 'outside the network'} · ${plural(d.sessions, 'session')} to ${plural(d.servers, 'server')}`, level(d.worst)),
    h('section', {}, h('h2', {}, 'Findings'), findingList(d.findings)),
    h('section', {}, h('h2', {}, 'Software'),
      h('ul', { class: 'uses' }, d.uses.map((u) => { const f = fpOf.get(u.key) || {}; return h('li', {}, fp(u.key, u.label, f.policy, { size: 34 }), h('span', { class: 'muted' }, `${plural(u.sessions, 'session')}, ${clock(u.first)} to ${clock(u.last)}`)); }))),
    d.beats.length ? h('section', {}, h('h2', {}, 'When it connected'),
      h('p', { class: 'muted' }, 'One line per destination; a tick is a handshake, red when refused. Evenly spaced ticks to one place are a program on a timer, not a person.'),
      h('div', { class: 'scroll' }, beat(d.beats, v.summary.start, v.summary.end))) : null,
    h('section', {}, h('h2', {}, 'Where it went'), useTable(d.targets, 'Name', (u) => h('span', { class: 'mono' }, u.key))),
    h('section', {}, h('h2', {}, 'Latest sessions'), sessionTable(d.recent, { noClient: true })));
}

// --- Servers ---------------------------------------------------------------------------
async function serversPage() {
  setNav('servers');
  const v = await view();
  if (!v) return noCapture();
  show(head('Servers', 'What each server agreed to and the certificate it showed.'),
    table([{ label: 'Server' }, { label: 'Names' }, { label: 'Versions' }, { label: 'Cipher' }, { label: 'Certificate' }, { label: 'Sessions', num: true }, { label: 'Clients', num: true }, { label: 'Worst' }],
      v.servers.map((x) => {
        const cert = x.certificate;
        return h('tr', {},
          td(h('a', { href: serverHref(x.addr), class: 'mono' }, x.addr, x.local ? h('span', { class: 'muted' }, ' · inside') : null)),
          td(chips(x.names, '', 2)),
          td(x.versions.length ? chips(x.versions, x.versions.some((y) => y !== 'TLS 1.3' && y !== 'TLS 1.2') ? 'bad' : '') : dash('')),
          td(h('span', { class: 'mono small' }, x.ciphers[0] || '–')),
          td(cert ? h('span', {}, cert.subject, h('span', { class: 'muted small block' }, `until ${day(cert.notAfter)}${cert.selfSigned ? ' · self-signed' : ''}`)) : h('span', { class: 'muted' }, 'hidden by TLS 1.3')),
          td(num(x.sessions), 'num'), td(num(x.clients), 'num'), td(level(x.worst)));
      })));
}

async function serverPage(ap) {
  setNav('servers');
  const c = current();
  if (!c) return noCapture();
  await view();
  const d = await api(`/api/captures/${c.id}/servers/${encodeURIComponent(ap)}`);
  show(crumb(h('a', { href: '#/servers' }, 'servers'), mono(d.addr)),
    head(d.addr, `${d.names.length ? d.names.join(', ') : 'no server name'} · ${d.local ? 'inside the network' : 'outside the network'} · ${plural(d.sessions, 'session')} from ${plural(d.clients, 'client')}`, level(d.worst)),
    h('section', {}, h('h2', {}, 'Findings'), findingList(d.findings)),
    h('div', { class: 'cols-2' },
      h('section', {}, h('h2', {}, 'Agreed'), kv([
        ['Versions', d.versions.length ? chips(d.versions) : dash('')],
        ['Ciphers', d.ciphers.length ? h('ul', { class: 'plain mono small' }, d.ciphers.map((x) => h('li', {}, x))) : dash('')],
        ['JA4S', d.ja4s.length ? h('ul', { class: 'plain mono small' }, d.ja4s.map((x) => h('li', {}, x))) : dash('')],
      ])),
      h('section', {}, h('h2', {}, 'Certificates'), d.chain.length ? d.chain.map(certBlock) : h('p', { class: 'muted' }, 'None seen: TLS 1.3 sends the certificate encrypted.'))),
    h('section', {}, h('h2', {}, 'Software that connected'), useTable(d.uses, 'Software', (u) => fp(u.key, u.label, '', { size: 16 }))),
    h('section', {}, h('h2', {}, 'Latest sessions'), sessionTable(d.recent)));
}

// --- Sessions ---------------------------------------------------------------------------
async function sessionsPage() {
  setNav('sessions');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.sessUI;
  const q = ui.q.toLowerCase();
  const all = v.sessions.filter((x) => (!ui.state || (ui.state === 'failed' ? x.state !== 'established' : x.state === 'established')) &&
    (!q || (x.client + ' ' + x.server + ' ' + x.serverName + ' ' + x.label + ' ' + x.ja4 + ' ' + (x.version || '')).toLowerCase().includes(q)));
  const list = all.slice(0, 300);
  const search = h('input', { type: 'search', placeholder: 'address, name, software or JA4', value: ui.q, 'aria-label': 'Filter sessions' });
  search.addEventListener('input', () => { ui.q = search.value; sessionsPage().then(() => { const el = $('.toolbar input'); el.focus(); el.setSelectionRange(ui.q.length, ui.q.length); }); });
  show(head('Sessions', `Every TLS handshake in ${current().name}, newest last.`),
    h('div', { class: 'toolbar' }, search, seg([['', 'All'], ['ok', 'Established'], ['failed', 'Refused or reset']], ui.state, (k) => { ui.state = k; sessionsPage(); })),
    sessionTable(list),
    all.length > list.length ? h('p', { class: 'muted small' }, `Showing ${num(list.length)} of ${num(all.length)}; narrow the filter to see the rest.`) : null);
}

async function sessionPage(id) {
  setNav('sessions');
  const c = current();
  if (!c) return noCapture();
  await view();
  const d = await api(`/api/captures/${c.id}/sessions/${encodeURIComponent(id)}`);
  const sh = d.serverHello;
  show(crumb(h('a', { href: '#/sessions' }, 'sessions'), mono(d.id)),
    head(`${d.serverName || addrOf(d.server)}`, `${d.client} to ${d.server} · ${clock(d.start)} · ${stateText(d)}`, level(d.worst)),
    h('div', { class: 'shake' },
      h('div', { class: 'side' }, h('h2', {}, 'Client said'), fp(d.ja4, d.label, '', { size: 34 }),
        kv([['Offered', d.offered], ['ALPN', d.hello.alpn.length ? chips(d.hello.alpn, 'mono') : dash('')], ['JA3', h('span', { class: 'mono small' }, d.ja3)], ['Sent', size(d.up)]])),
      h('div', { class: 'arrow', 'aria-hidden': 'true' }, h('span', {}, d.setup > 0 ? fmtSecs(d.setup) : '')),
      h('div', { class: 'side' }, h('h2', {}, 'Server answered'),
        sh ? kv([
          ['Version', sh.version],
          ['Cipher', h('span', {}, h('span', { class: 'mono' }, sh.cipher.name), sh.cipher.note ? h('span', { class: 'bad-text block small' }, sh.cipher.note) : null)],
          ['ALPN', dash(sh.alpn)],
          ['JA4S', h('span', { class: 'mono small' }, d.ja4s)],
          ['Sent', size(d.down)],
        ]) : h('p', { class: 'muted' }, d.alert ? `No hello; the alert says ${d.alert}.` : 'No hello came back.'))),
    h('section', {}, h('h2', {}, 'Findings'), findingList(d.findings)),
    d.chain.length ? h('section', {}, h('h2', {}, 'Certificates'), h('div', { class: 'cols-2' }, d.chain.map(certBlock))) : null,
    h('section', {}, h('h2', {}, 'ClientHello'), helloLists(d.hello), h('p', { class: 'mono small wrap muted raw' }, d.ja4Raw)));
}

// --- Findings ----------------------------------------------------------------------------
async function findingsPage(query) {
  setNav('findings');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const ui = state.findUI;
  const q = new URLSearchParams(query || '');
  if (q.has('level')) ui.level = q.get('level');
  const counts = { bad: 0, warn: 0, info: 0 };
  for (const f of v.findings) counts[f.level]++;
  const list = v.findings.filter((f) => !ui.level || f.level === ui.level);
  const items = list.map((f) => {
    const key = f.code + '|' + f.subject;
    const c = checkFor(f.code);
    const open = ui.open.has(key);
    return h('li', { class: `finding ${f.level}` },
      h('button', { class: 'frow', 'aria-expanded': String(open), onclick: () => { if (open) ui.open.delete(key); else ui.open.add(key); findingsPage(); } },
        level(f.level), h('span', { class: 'ftitle' }, f.title), h('span', { class: 'fsub' }, f.kind === 'fingerprint' ? f.label : f.subject),
        h('span', { class: 'fcount' }, `×${num(f.count)}`), h('span', { class: 'fwhen' }, clock(f.last))),
      open ? h('div', { class: 'fbody' },
        h('p', {}, subjectOf(f)), h('p', {}, f.detail),
        f.hosts.length ? h('p', {}, h('span', { class: 'muted' }, 'Hosts: '), f.hosts.map((x) => [h('a', { href: clientHref(x), class: 'mono' }, x), ' '])) : null,
        h('p', { class: 'muted' }, c.why),
        h('p', {}, h('b', {}, 'What to do. '), c.fix),
        h('p', { class: 'muted small' }, `Code ${f.code} · first ${clock(f.first)}, last ${clock(f.last)}`)) : null);
  });
  show(head('Findings', 'Denied software, broken TLS and interception first, then what falls short of the policy, then things worth knowing. Open one for what it means.'),
    h('div', { class: 'toolbar' }, seg([['', `All ${num(v.findings.length)}`], ['bad', `Serious ${num(counts.bad)}`], ['warn', `Warnings ${num(counts.warn)}`], ['info', `Notes ${num(counts.info)}`]],
      ui.level, (k) => { ui.level = k; findingsPage(); })),
    items.length ? h('ul', { class: 'findings' }, items) : h('p', { class: 'muted' }, 'No findings at this level.'));
}

// --- Policy ---------------------------------------------------------------------------------
async function copyText(btn, text) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
}

const VERSIONS = { 769: 'TLS 1.0', 770: 'TLS 1.1', 771: 'TLS 1.2', 772: 'TLS 1.3' };

async function policyPage() {
  setNav('policy');
  const pv = await api('/api/policy');
  const c = current();
  const p = pv.policy;
  const knownList = (list, cls) => (list.length ? h('ul', { class: 'known-list' }, list.map((k) => h('li', { class: cls }, fp(k.fingerprint, k.label, cls === 'denied' ? 'denied' : '', { size: 22 })))) : h('p', { class: 'muted' }, 'None.'));
  const inForce = p ? h('section', {},
    h('h2', {}, `In force: ${p.source}`),
    h('div', { class: 'cols-2' },
      kv([
        ['Networks', p.networks.length ? chips(p.networks, 'mono') : 'taken from the capture'],
        ['Oldest version', VERSIONS[p.minVersion || 771]],
        ['TLS ports', p.tlsPorts.length ? chips(p.tlsPorts.map(String), 'mono') : 'the usual ones'],
        ['Expiry warning', `${Math.round((p.expiryWarning || 30 * 864e11) / 864e11)} days ahead`],
      ]),
      h('div', {}, h('h3', {}, 'Known clients'), knownList(p.clients, 'client'), h('h3', {}, 'Denied'), knownList(p.denied, 'denied'))))
    : h('section', {}, h('h2', {}, 'No policy'), h('p', { class: 'muted' }, 'Without a policy glyphscan cannot tell known software from strangers: it allows TLS 1.2 and up on the usual ports and warns 30 days before a certificate expires. Start it with -policy, or draft one below.'));

  const area = h('textarea', { rows: 9, spellcheck: 'false', 'aria-label': 'Policy to check', placeholder: 'network 192.0.2.0/24\nclient t13d1516h2_8daaf6152771_a66db7f775f8 office browser\ndeny t12i070500_86b16ec9ee9c_3883367850d7 old loader\nmin-version 1.2\ntls-ports 443 993 8443' });
  area.value = state.checkText;
  const out = h('p', { class: 'status-line' });
  const showResult = () => {
    const r = state.checkResult;
    if (!r) return;
    out.className = r.ok ? 'status-line ok-text' : 'status-line bad-text';
    out.textContent = r.ok ? `Reads fine: ${plural(r.policy.networks.length, 'network')}, ${plural(r.policy.clients.length, 'known client')}, ${plural(r.policy.denied.length, 'denied fingerprint')}.` : r.error;
  };
  const run = async () => {
    state.checkText = area.value;
    state.checkResult = await api('/api/policy/check', { method: 'POST', body: area.value });
    showResult();
  };
  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  showResult();

  let draft = null;
  if (c) {
    const d = await api(`/api/captures/${c.id}/learn`);
    const copy = h('button', { class: 'btn small', onclick: () => copyText(copy, d.text) }, 'Copy');
    draft = h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, `Drafted from ${c.name}`),
      h('div', {}, copy, ' ', h('button', { class: 'btn small', onclick: () => { area.value = d.text; state.checkText = d.text; area.focus(); } }, 'Edit below'))),
    h('p', { class: 'muted' }, 'The networks of the clients and the software that more than one host ran without a finding. Give each client a better label and check it before you rely on it.'),
    h('pre', { class: 'code-block' }, d.text),
    d.skipped.length ? h('details', {}, h('summary', {}, `Left out ${plural(d.skipped.length, 'item')}`),
      h('ul', { class: 'plain' }, d.skipped.map((x) => h('li', {}, mono(x.what), h('span', { class: 'muted' }, ` · ${x.why}`))))) : null);
  }
  show(head('Policy', 'The networks of the clients, the software allowed on them, and what servers must offer.'),
    inForce, draft,
    h('section', {}, h('h2', {}, 'Check a policy'), area, h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: run }, 'Check'), h('span', { class: 'muted small' }, 'Ctrl+Enter')), out));
}

// --- Captures --------------------------------------------------------------------------------
async function capturesPage() {
  setNav('captures');
  const statusLine = h('p', { class: 'status-line' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('strong', {}, 'Drop a pcap or pcapng here'),
    h('span', { class: 'muted' }, 'or ', h('button', { class: 'linkish', onclick: () => input.click() }, 'choose one'), '. The first packets of each connection are all glyphscan needs, so a capture with a snap length of a few kilobytes is plenty. It is read in memory; nothing leaves this machine.'));
  const upload = async (file) => {
    if (!file) return;
    statusLine.className = 'status-line';
    statusLine.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      pick(info.id);
      statusLine.textContent = `${info.name}: ${plural(info.frames, 'frame')} (${info.link}).`;
      await refreshCaptures();
      location.hash = '#/overview';
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      statusLine.className = 'status-line bad-text';
      statusLine.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => {
    const skipped = Object.values(c.skipped || {}).reduce((a, b) => a + b, 0);
    return h('tr', {},
      td([h('a', { href: '#/overview', onclick: () => pick(c.id) }, c.name), h('div', { class: 'muted small' }, c.source)]),
      td(c.format ? `${c.format} · ${c.link}` : '–'),
      td(num(c.frames), 'num'),
      td(skipped ? h('span', { title: Object.entries(c.skipped).map(([k, n]) => `${k}: ${n}`).join(', ') }, num(skipped)) : '–', 'num'),
      td(c.live ? h('span', { class: 'ok-text' }, 'live') : c.error ? h('span', { class: 'warn-text', title: c.error }, 'stopped early') : h('span', { class: 'muted' }, 'read')),
      td(h('div', { class: 'actions' }, ['markdown', 'json', 'table'].map((f) => h('a', { class: 'btn small', href: withToken(`/api/captures/${c.id}/report?format=${f}`) }, f === 'table' ? 'text' : f)))));
  });
  show(head('Captures', 'Files this panel has read. Frames that are not TCP are counted and skipped. Reports carry the summary, the software, the servers and every finding.'),
    table([{ label: 'Name' }, { label: 'Format' }, { label: 'Frames', num: true }, { label: 'Skipped', num: true }, { label: 'State' }, { label: 'Report' }], rows),
    h('section', {}, h('h2', {}, 'Add a capture'),
      state.meta && state.meta.uploads ? [drop, input, statusLine] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- About -----------------------------------------------------------------------------------
async function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  const all = await checks();
  show(head('About', `glyphscan ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'glyphscan reads the start of TLS connections out of packet captures. It puts the TCP stream back together, parses the ClientHello and the server\'s answer, and fingerprints both sides: JA3 and JA4 for the client, JA3S and JA4S for the server. Before TLS 1.3 it also reads the certificate the server showed. It never sends a packet and never decrypts anything.'),
      h('h2', {}, 'Why JA4'),
      h('p', {}, 'JA3 hashes the extensions in the order the client sent them, and browsers now shuffle that order on every connection, so one browser makes a new JA3 each time. JA4 sorts the lists before hashing and keeps a readable prefix with the version, the counts and the ALPN, so one piece of software keeps one JA4. The glyph next to each fingerprint is drawn from that hash.'),
      h('h2', {}, 'Policy'),
      h('p', {}, 'A policy names the networks of the clients, the fingerprints of the software allowed there, fingerprints to deny outright, the oldest TLS version servers may agree to, the ports TLS belongs on and how early to warn about expiring certificates. ', h('code', {}, 'glyphscan learn'), ' drafts one from a capture.'),
      h('h2', {}, 'What it checks'),
      h('table', { class: 'checks' }, h('tbody', {}, all.map((c) => h('tr', {}, h('th', {}, level(c.level)), h('td', {}, h('strong', {}, c.title), h('span', { class: 'code' }, c.code), c.policy ? h('span', { class: 'code' }, 'policy') : null, h('p', {}, c.why)))))),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'A capture shows which hosts talked to which names and when. It stays in this process; the panel listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')));
}

// --- token prompt -----------------------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('glyphscan.token', state.token); boot(); } },
    input, h('button', { class: 'btn primary', type: 'submit' }, 'Open'));
  show(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- picker and navigation ---------------------------------------------------------------------
function pick(id) {
  state.cid = id;
  sessionStorage.setItem('glyphscan.capture', id);
  renderPicker();
}

function renderPicker() {
  const sel = $('#capture-pick');
  sel.replaceChildren(...(state.captures.length
    ? state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, `${c.name}${c.live ? ' · live' : ''}`))
    : [h('option', { value: '' }, 'no capture')]));
}

$('#capture-pick').addEventListener('change', (e) => { pick(e.target.value); route(); });

function setNav(name) {
  for (const a of document.querySelectorAll('.path a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  const [path, query] = (location.hash || '#/overview').split('?');
  const [, name, ...rest] = path.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'fingerprints': await fingerprintsPage(); break;
      case 'fingerprint': await fingerprintPage(arg); break;
      case 'clients': await clientsPage(); break;
      case 'client': await clientPage(arg); break;
      case 'servers': await serversPage(); break;
      case 'server': await serverPage(arg); break;
      case 'sessions': await sessionsPage(); break;
      case 'session': await sessionPage(arg); break;
      case 'findings': await findingsPage(keep ? '' : query); break;
      case 'policy': await policyPage(); break;
      case 'captures': await capturesPage(); break;
      case 'about': await aboutPage(); break;
      default: await overviewPage();
    }
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else show(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderPicker();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a capture grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'policy' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.className = 'conn on'; conn.title = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.className = 'conn off'; conn.title = 'reconnecting'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('glyphscan.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('glyphscan.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
    state.policy = (await api('/api/policy')).policy;
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    show(head('Cannot reach glyphscan', e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
  stream();
  route();
}

boot();

// Drawings of the panel: the glyph that stands for a fingerprint, the
// matrix of hosts and the software they ran, the beat of a host's
// connections, and the strip of handshakes over time. Everything is SVG
// built with DOM calls; colours come from classes in styles.css.

const NS = 'http://www.w3.org/2000/svg';

export function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

const ms = (iso) => (iso && !iso.startsWith('0001') ? Date.parse(iso) : 0);
const r1 = (n) => Math.round(n * 10) / 10;

function hover(el, text) {
  el.prepend(s('title', {}, text));
  return el;
}

// --- glyph ------------------------------------------------------------------------
// bits turns the hashed parts of a JA4 into bits. The first part names the
// version and counts; the hashes behind it pick the cells.
function bits(ja4) {
  const parts = String(ja4 || '').split('_');
  const hex = ((parts[1] || '') + (parts[2] || '')).replace(/[^0-9a-f]/g, '');
  const out = [];
  for (const c of hex.length ? hex : '0') {
    const n = parseInt(c, 16);
    out.push(n & 1, (n >> 1) & 1, (n >> 2) & 1, (n >> 3) & 1);
  }
  return out;
}

// glyph draws a fingerprint as a 5 by 5 mirrored grid. Two clients with
// the same glyph sent the same hello; one cell more or less is another
// piece of software. A cell is solid, light or empty.
export function glyph(ja4, size, cls) {
  const b = bits(ja4);
  const cell = 3;
  const cells = [];
  let i = 0;
  for (let y = 0; y < 5; y++) {
    for (let x = 0; x < 3; x++) {
      const on = b[i % b.length];
      const tone = b[(i + 61) % b.length];
      i += 1;
      if (!on && !tone) continue;
      const c = on ? 'g-on' : 'g-soft';
      cells.push(s('rect', { class: c, x: x * cell, y: y * cell, width: cell, height: cell }));
      if (x < 2) cells.push(s('rect', { class: c, x: (4 - x) * cell, y: y * cell, width: cell, height: cell }));
    }
  }
  return s('svg', { class: `glyph ${cls || ''}`, viewBox: '-1 -1 17 17', width: size || 20, height: size || 20, 'aria-hidden': 'true' },
    s('rect', { class: 'g-bg', x: -1, y: -1, width: 17, height: 17, rx: 2 }), cells);
}

// --- matrix -------------------------------------------------------------------------
// matrix draws one row per client host and one column per fingerprint. A
// dot sits where a host ran that software, its area by sessions; its
// colour is the worst finding about the fingerprint.
export function matrix(clients, fps, cellOf, hrefs) {
  const left = 132;
  const top = 46;
  const step = 26;
  const w = left + fps.length * step + 16;
  const hgt = top + clients.length * step + 8;
  let max = 1;
  for (const c of clients) for (const f of fps) max = Math.max(max, cellOf(c.addr, f.ja4));
  const out = [];
  fps.forEach((f, j) => {
    const x = left + j * step;
    const g = glyph(f.ja4, 18, f.policy === 'denied' ? 'denied' : '');
    g.setAttribute('x', x + 4);
    g.setAttribute('y', 8);
    out.push(s('a', { href: hrefs.fingerprint(f.ja4) }, hover(s('g', {}, g, s('rect', { class: 'hit', x: x + 2, y: 6, width: 22, height: 22 })), `${f.label}\n${f.ja4}\n${f.sessions} sessions`)));
    out.push(s('line', { class: 'm-col', x1: x + 13, x2: x + 13, y1: top - 6, y2: hgt - 6 }));
  });
  clients.forEach((c, i) => {
    const y = top + i * step + 13;
    out.push(s('line', { class: 'm-row', x1: left - 4, x2: w - 10, y1: y, y2: y }));
    out.push(s('a', { href: hrefs.client(c.addr) }, s('text', { class: `m-host ${c.worst || ''}`, x: left - 12, y: y + 4, 'text-anchor': 'end' }, c.addr)));
    fps.forEach((f, j) => {
      const n = cellOf(c.addr, f.ja4);
      if (!n) return;
      const r = 2.5 + 7 * Math.sqrt(n / max);
      out.push(hover(s('circle', { class: `m-dot ${f.worst || 'none'}`, cx: left + j * step + 13, cy: y, r: r1(r) }), `${c.addr} ran ${f.label}\n${n} session${n === 1 ? '' : 's'}`));
    });
  });
  return s('svg', { class: 'matrix', viewBox: `0 0 ${w} ${hgt}`, width: w, height: hgt, role: 'img', 'aria-label': 'Client hosts and the fingerprints they sent' }, out);
}

// --- strip ------------------------------------------------------------------------------
const clockOf = (t) => new Date(t).toISOString().slice(11, 19);

function ticks(span) {
  for (const step of [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600]) {
    if (span / step <= 8) return step;
  }
  return 7200;
}

function axis(x0, x1, start, span, y, height) {
  const step = ticks(span);
  const out = [];
  const first = Math.ceil(start / 1000 / step) * step * 1000;
  for (let t = first; t <= start + span * 1000; t += step * 1000) {
    const x = x0 + ((t - start) / 1000 / span) * (x1 - x0);
    out.push(s('line', { class: 'grid', x1: r1(x), x2: r1(x), y1: y, y2: y + height }));
    out.push(s('text', { class: 'tick', x: r1(x), y: y + height + 14, 'text-anchor': 'middle' }, clockOf(t).slice(0, step < 60 ? 8 : 5)));
  }
  return out;
}

// strip draws the handshakes of every second, refused ones on top in red.
export function strip(a) {
  const w = 1100;
  const hgt = 74;
  const n = (a.hellos || []).length;
  if (!n) return null;
  const start = ms(a.start);
  const span = n * a.step;
  // Sum seconds into at most 300 columns so the bars stay readable.
  const per = Math.max(1, Math.ceil(n / 300));
  const cols = Math.ceil(n / per);
  const hel = new Array(cols).fill(0);
  const bad = new Array(cols).fill(0);
  for (let i = 0; i < n; i++) {
    hel[Math.floor(i / per)] += a.hellos[i];
    bad[Math.floor(i / per)] += (a.failed || [])[i] || 0;
  }
  const max = Math.max(1, ...hel);
  const bw = w / cols;
  const out = [s('line', { class: 'base', x1: 0, x2: w, y1: hgt, y2: hgt }), axis(0, w, start, span, 0, hgt)];
  hel.forEach((v, i) => {
    if (!v) return;
    const bh = Math.max(1.5, (v / max) * (hgt - 6));
    out.push(hover(s('rect', { class: 'st-bar', x: r1(i * bw + 0.5), y: r1(hgt - bh), width: r1(Math.max(1, bw - 1)), height: r1(bh) }),
      `${clockOf(start + i * per * a.step * 1000)}: ${v} handshake${v === 1 ? '' : 's'}${bad[i] ? `, ${bad[i]} refused` : ''}`));
    if (bad[i]) {
      const fh = Math.max(2, (bad[i] / max) * (hgt - 6));
      out.push(s('rect', { class: 'st-bad', x: r1(i * bw + 0.5), y: r1(hgt - bh), width: r1(Math.max(1, bw - 1)), height: r1(Math.min(fh, bh)) }));
    }
  });
  return s('svg', { class: 'strip', viewBox: `0 -4 ${w} ${hgt + 24}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Handshakes over time' }, out);
}

// --- beat ----------------------------------------------------------------------------------
// beat draws a host's connections on one line per destination. A steady
// beat shows as evenly spaced ticks; the gap between them is written
// under the line.
export function beat(beats, start, end) {
  const w = 1100;
  const left = 170;
  const t0 = ms(start);
  const span = Math.max(1, (ms(end) - t0) / 1000);
  const rows = new Map();
  for (const b of beats) {
    if (!rows.has(b.server)) rows.set(b.server, []);
    rows.get(b.server).push(b);
  }
  const keys = [...rows.keys()].sort((a, b) => rows.get(b).length - rows.get(a).length);
  const rowH = 34;
  const hgt = keys.length * rowH + 6;
  const x = (iso) => left + ((ms(iso) - t0) / 1000 / span) * (w - left - 10);
  const out = [axis(left, w - 10, t0, span, 0, hgt)];
  keys.forEach((k, i) => {
    const y = i * rowH + 18;
    const list = rows.get(k);
    out.push(s('text', { class: 'b-label', x: left - 12, y: y + 4, 'text-anchor': 'end' }, k));
    out.push(s('line', { class: 'b-line', x1: left, x2: w - 10, y1: y, y2: y }));
    list.forEach((b, j) => {
      const bx = x(b.at);
      out.push(hover(s('line', { class: b.ok ? 'b-tick' : 'b-tick fail', x1: r1(bx), x2: r1(bx), y1: y - 8, y2: y + 8 }), `${clockOf(ms(b.at))} ${b.ok ? 'connected' : 'refused'}\n${b.ja4}`));
      if (j > 0 && list.length <= 40) {
        const gap = (ms(b.at) - ms(list[j - 1].at)) / 1000;
        const px = x(list[j - 1].at);
        if (bx - px > 30) out.push(s('text', { class: 'b-gap', x: r1((bx + px) / 2), y: y + 15, 'text-anchor': 'middle' }, `${Math.round(gap)}s`));
      }
    });
  });
  return s('svg', { class: 'beat', viewBox: `0 0 ${w} ${hgt + 18}`, role: 'img', 'aria-label': 'When the host connected, by destination' }, out);
}

// --- versions --------------------------------------------------------------------------------
// versions draws how many sessions agreed to each TLS version as one bar
// split in parts.
export function versions(counts) {
  const order = ['TLS 1.3', 'TLS 1.2', 'TLS 1.1', 'TLS 1.0', 'SSL 3.0'];
  const keys = Object.keys(counts || {}).sort((a, b) => order.indexOf(a) - order.indexOf(b));
  const total = keys.reduce((n, k) => n + counts[k], 0);
  if (!total) return null;
  const w = 1000;
  let x = 0;
  const out = [];
  for (const k of keys) {
    const bw = (counts[k] / total) * w;
    const cls = k === 'TLS 1.3' ? 'v13' : k === 'TLS 1.2' ? 'v12' : 'vold';
    out.push(hover(s('rect', { class: `vbar ${cls}`, x: r1(x), y: 0, width: r1(Math.max(bw - 2, 1)), height: 10 }), `${k}: ${counts[k]} sessions`));
    x += bw;
  }
  return s('svg', { class: 'vbars', viewBox: `0 0 ${w} 10`, preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Agreed versions' }, out);
}

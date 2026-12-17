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


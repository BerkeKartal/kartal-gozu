// Words typed into a search, and the text they are looked for in: compared
// without regard to case, the Turkish letters i and ı included.

// fold is text as searches compare it. The dotted capital İ would become an
// i with a loose dot after it, which no typed i matches; the dotless ı and
// the dotted i, one letter's two forms where the case is not known, are one.
export function fold(text) {
  return String(text).toLowerCase().replace(/\u0307/g, '').replace(/\u0131/g, 'i');
}

// wordsOf are the words of a search.
export function wordsOf(text) {
  return fold(text).split(/\s+/).filter(Boolean);
}

// matches tells whether each of the words is in one of the parts.
export function matches(words, parts) {
  const text = fold(parts.filter(x => x != null).join(' '));
  return words.every(w => text.includes(w));
}

// labelsInput and parseLabelsInput are labels as people type them:
// code=500, method=GET. A value with a comma or a quote in it is in quotes:
// le="0,5".
export function labelsInput(labels) {
  const value = v => (/[,"]|^\s|\s$/.test(v) ? '"' + v.replace(/["\\]/g, '\\$&') + '"' : v);
  return Object.keys(labels || {}).sort().map(k => k + '=' + value(String(labels[k]))).join(', ');
}
export function parseLabelsInput(text) {
  const out = {};
  const label = /[\s,]*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^",][^,]*)?)\s*(?=,|$)/y;
  const all = text.replace(/[\s,]+$/, '');
  while (label.lastIndex < all.length) {
    const m = label.exec(all);
    if (!m) return null;
    out[m[1]] = m[2] !== undefined ? m[2].replace(/\\(["\\])/g, '$1') : (m[3] || '').trim();
  }
  return out;
}

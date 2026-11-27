/* Cyber Resilience Authority interface languages: English (source), Russian (ru) and Tajik (tg).
 *
 * The interface is written in English in index.html and app.js. i18n-data.js lists every text
 * as [English, Russian, Tajik]. This file switches the page between them:
 *  - text nodes and the placeholder, title, aria-label, alt and data-desc attributes are looked up
 *    by their English text (whitespace collapsed); the English original is kept, so switching back
 *    restores it exactly;
 *  - a MutationObserver translates everything app.js renders later (reports, the host monitor,
 *    map tooltips, toasts), so dynamic panels switch too;
 *  - texts that contain values go through tf('{n} of {total} GB', { n, total }) in app.js.
 *
 * Texts written by the detection engines (finding titles and details, check details, explanations,
 * provider messages) arrive from the server in English and are listed in i18n-engine.js. app.js
 * passes them through te(), which also understands templates: "Brand '{brand}' used outside its
 * official domains" matches that sentence with any brand, keeps the value as it is and translates
 * the rest. Placeholders named in NESTED or LISTS hold engine texts themselves (a finding title,
 * a list of check names) and are translated too; every other value (domains, file names, counts,
 * quotes) is copied unchanged. An explanation made of several sentences, or a list joined with "; ",
 * is split where that lets every part match. Evidence goes through tev(), which only applies
 * templates, so a quote from the user's input is never replaced by a dictionary text.
 */
(() => {
'use strict';
const norm = s => String(s).replace(/\s+/g, ' ').trim();
const ENGINE_ROWS = window.CS_I18N_ENGINE || [];
const DICT = { ru: new Map(), tg: new Map() };
for (const [en, ru, tg] of [...(window.CS_I18N_ENTRIES || []), ...ENGINE_ROWS]) {
  const key = norm(en);
  if (DICT.ru.has(key)) continue;   // the interface table wins over a duplicate engine row
  DICT.ru.set(key, ru);
  DICT.tg.set(key, tg);
}
const ATTRS = ['placeholder', 'title', 'aria-label', 'alt', 'data-desc'];
const SKIP = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT']);
const NO_TEXT = new Set(['TEXTAREA', 'CODE', 'PRE']);   // contents are the user's text or code; attributes still translate
const LETTERS = /[A-Za-z]/;
const textOrig = new WeakMap(), textShown = new WeakMap();
const attrOrig = new WeakMap(), attrShown = new WeakMap();
let lang = 'en';
let titleOrig = null;

function lookup(english) {
  return lang === 'en' ? null : DICT[lang].get(norm(english)) ?? null;
}
function t(english) {
  if (english == null || lang === 'en') return english;
  return lookup(english) ?? english;
}
function tf(template, vars = {}) {
  return t(template).replace(/\{(\w+)\}/g, (match, key) => (key in vars ? String(vars[key]) : match));
}

/* ─────────────── Engine texts (keep in step with the copy in tests/test_engine_translations.py) ─────────────── */
const HOLDER = /\{(\w+)\}/g;
// Placeholders whose values are engine texts themselves (translated again); all others are copied.
const NESTED = new Set(['title', 'detail', 'reason', 'severity', 'status', 'verdict', 'label', 'type', 'technique',
  'kind', 'note', 'mode', 'risk', 'cap', 'error', 'check', 'key', 'value', 'feature', 'scope', 'notes', 'compiled',
  'agreement', 'present', 'description', 'review', 'family']);
// Placeholders that hold a list of engine texts, with the separator the server joins them with.
const LISTS = { titles: '; ', parts: '; ', skipped: '; ', reasons: '; ', errors: '; ', problems: '; ',
  checks: ', ', scripts: ', ', hints: ', ', matched: ', ', categories: ', ', counts: ', ', tricks: ', ', procedures: ', ' };
// Lists of names joined with an English conjunction ("VirusTotal and URLhaus").
const CONJ = { providers: [' and ', { ru: ' и ', tg: ' ва ' }], vars: [' or ', { ru: ' или ', tg: ' ё ' }] };
// What some placeholders can contain, so two values next to each other split in the right place.
const NUMBER = '([0-9][0-9.,]*(?:, [0-9][0-9.,]*)*)';
const NUMERIC = new Set(['n', 'm', 'count', 'total', 'rows', 'high', 'medium', 'low', 'known', 'pct', 'score',
  'family_score', 'e', 'flagged', 'grounded', 'unverified', 'dlls', 'risky', 'encrypted', 'doubles', 'nested', 'urls',
  'bytes', 'threshold', 'windows', 'code', 'port', 'size', 'entropy', 'mean', 'p99']);
const VALUE_RE = { severity: '(high|medium|low|info)', risk: '(high|medium|low|unknown)', cap: '(high|medium|low)',
  verdict: '(malicious|suspicious|harmless|unknown)', label: '(URL|domain|IP address|file hash|indicator)',
  mime: '([A-Za-z0-9_.+-]+/[A-Za-z0-9_.+-]+)' };
const SENTENCE_END = /\. (?=[A-Z0-9'"“(\[{])/g;   // "e.g. a file" and "vs. detected" are not sentence ends
// Single words such as domains, hosts, extensions and hashes never contain a space.
const TOKEN = '(\\S+?)';
const TOKENS = new Set(['tld', 'suffix', 'ext', 'domain', 'registrable', 'host', 'ip', 'token', 'brand', 'part', 'address',
  'md5', 'sha1', 'sha256', 'url', 'rule', 'var', 'date', 'machine', 'subsystem', 'dir', 'reply', 'sender', 'detector',
  'container', 'format', 'flag', 'shown', 'real']);
// Values stop at the end of a sentence, except in the placeholders that hold whole sentences or quotes.
const PHRASE = '((?:(?!\\. [A-Z0-9\'"“(\\[{])[\\s\\S])+?)';
const SENTENCES = new Set(['evidence', 'name', 'observation', 'review', 'notes', 'reason', 'detail', 'description',
  'error', 'parts']);
const MAX_DEPTH = 5;
const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const TEMPLATES = ENGINE_ROWS.filter(([en]) => /\{\w+\}/.test(en)).map(([en, ru, tg]) => {
  const key = norm(en), names = [], literals = [];
  let source = '', last = 0;
  for (const m of key.matchAll(HOLDER)) {
    literals.push(key.slice(last, m.index));
    source += escapeRe(key.slice(last, m.index))
      + (VALUE_RE[m[1]] || (NUMERIC.has(m[1]) ? NUMBER : TOKENS.has(m[1]) ? TOKEN : SENTENCES.has(m[1]) ? '([\\s\\S]+?)' : PHRASE));
    names.push(m[1]);
    last = m.index + m[0].length;
  }
  literals.push(key.slice(last));
  source += escapeRe(key.slice(last));
  const literal = literals.join('');
  return {
    re: new RegExp(`^${source}$`), names, out: { ru, tg }, size: literal.length,
    longest: literals.reduce((a, b) => (b.length > a.length ? b : a), ''),
    // Templates with almost no words of their own ("{title} ({severity})") only apply inside another text.
    nestedOnly: (literal.match(/[A-Za-z]/g) || []).length < 6,
  };
}).sort((a, b) => b.size - a.size);   // the most specific template wins
const memo = { ru: new Map(), tg: new Map() };

// Every step returns { text, miss }: miss counts the characters that stayed untranslated, so a split of
// a text is judged by how much of it really reads in the chosen language.
function fill(name, raw, depth) {
  if (LISTS[name]) return segment(raw, LISTS[name], false, depth) ?? engine(raw, depth);
  if (NESTED.has(name)) return engine(raw, depth);
  if (CONJ[name]) return { text: raw.split(CONJ[name][0]).join(CONJ[name][1][lang]), miss: 0 };
  return { text: raw, miss: 0 };
}
function fromTemplate(text, depth) {
  for (const tpl of TEMPLATES) {
    if ((tpl.nestedOnly && !depth) || !text.includes(tpl.longest)) continue;
    const m = tpl.re.exec(text);
    if (!m) continue;
    const values = {};
    let miss = 0;
    tpl.names.forEach((name, i) => {
      if (name in values) return;
      const value = fill(name, m[i + 1], depth + 1);
      values[name] = value.text;
      miss += value.miss;
    });
    return { text: tpl.out[lang].replace(HOLDER, (all, name) => (name in values ? values[name] : all)), miss };
  }
  return null;
}
function matchPiece(piece, depth) {
  const key = norm(piece), hit = DICT[lang].get(key);
  return hit != null ? { text: hit, miss: 0 } : fromTemplate(key, depth);
}
// Split ``text`` at ``sep`` so that as much of it as possible reads translated (ties: more, smaller parts).
// keepDot: sentences ("A. B."), where the period stays with its sentence and parts rejoin with a space.
// The whole text is one of the candidates, matched like a text of its own.
function segment(text, sep, keepDot, depth) {
  const cuts = [];
  if (keepDot) for (const m of text.matchAll(SENTENCE_END)) cuts.push([m.index + 1, m.index + 2]);
  else for (let i = text.indexOf(sep); i >= 0; i = text.indexOf(sep, i + sep.length)) cuts.push([i, i + sep.length]);
  if (!cuts.length || cuts.length > 60) return null;
  const pieceDepth = keepDot ? depth : depth + 1;
  const starts = [0, ...cuts.map(c => c[1])];
  const best = new Map();
  for (let k = starts.length - 1; k >= 0; k--) {
    const s = starts[k];
    let choice = null;
    const consider = (end, next) => {
      const piece = text.slice(s, end);
      const done = matchPiece(piece, s === 0 && next === null ? depth : pieceDepth);
      const rest = next === null ? { score: 0, count: 0, parts: [], miss: 0 } : best.get(next);
      // A matched part also counts the separator after it, so splitting never scores lower than one long match.
      const gap = next === null ? 0 : next - end;
      const score = (done ? piece.length + gap - done.miss : 0) + rest.score, count = rest.count + 1;
      if (!choice || score > choice.score || (score === choice.score && count > choice.count)) {
        choice = { score, count, parts: [done ? done.text : piece, ...rest.parts], miss: (done ? done.miss : piece.length) + rest.miss };
      }
    };
    for (const [end, next] of cuts) if (end > s) consider(end, next);
    consider(text.length, null);
    best.set(s, choice);
  }
  const top = best.get(0);
  return top.score > 0 ? { text: top.parts.join(keepDot ? ' ' : sep), miss: top.miss } : null;
}
function engine(text, depth = 0) {
  const key = norm(text);
  if (!LETTERS.test(key)) return { text, miss: 0 };
  const id = depth ? `\u0001${key}` : key, cache = memo[lang];
  if (cache.has(id)) return cache.get(id);
  // Several sentences, or a list joined with "; ", are split first (the whole text is one of the
  // candidates), so a template that ends in a value ("... found: {parts}.") cannot swallow what follows.
  let out = DICT[lang].has(key) ? { text: DICT[lang].get(key), miss: 0 } : null;
  if (out == null && depth < MAX_DEPTH) out = segment(key, '. ', true, depth) ?? segment(key, '; ', false, depth);
  if (out == null) out = fromTemplate(key, depth);
  if (out == null && depth < MAX_DEPTH) out = segment(key, ', ', false, depth);
  out = out ?? { text, miss: key.length };
  cache.set(id, out);
  return out;
}
function te(text) {
  return text == null || lang === 'en' ? text : engine(String(text)).text;
}
function tev(text) {
  if (text == null || lang === 'en') return text;
  const key = norm(text), hit = LETTERS.test(key) ? fromTemplate(key, 0) : null;
  return hit ? hit.text : text;
}

/* ─────────────── Page translation ─────────────── */
function skipped(el) {
  return !el || SKIP.has(el.nodeName) || (el.closest && el.closest('[data-i18n-skip]'));
}
function translateText(node) {
  if (skipped(node.parentElement) || NO_TEXT.has(node.parentElement.nodeName)) return;
  let orig = textOrig.get(node);
  if (orig === undefined || node.nodeValue !== textShown.get(node)) {
    orig = node.nodeValue;            // first visit, or app.js wrote new text: that is the English source
    textOrig.set(node, orig);
  }
  let next = orig;
  if (LETTERS.test(orig)) {
    const value = lookup(orig);
    if (value != null) next = orig.match(/^\s*/)[0] + value + orig.match(/\s*$/)[0];
  }
  if (node.nodeValue !== next) node.nodeValue = next;
  textShown.set(node, next);
}
function translateAttr(el, name) {
  if (!el.hasAttribute(name)) return;
  const current = el.getAttribute(name);
  let origs = attrOrig.get(el), shown = attrShown.get(el);
  if (!origs) { origs = {}; attrOrig.set(el, origs); }
  if (!shown) { shown = {}; attrShown.set(el, shown); }
  if (origs[name] === undefined || current !== shown[name]) origs[name] = current;
  const value = LETTERS.test(origs[name]) ? lookup(origs[name]) : null;
  const next = value ?? origs[name];
  if (current !== next) el.setAttribute(name, next);
  shown[name] = next;
}
function translateAttrs(el) {
  for (const name of ATTRS) translateAttr(el, name);
}
function translateTree(root) {
  if (root.nodeType === Node.TEXT_NODE) { translateText(root); return; }
  if (root.nodeType !== Node.ELEMENT_NODE || skipped(root)) return;
  translateAttrs(root);
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
    acceptNode: n => {
      if (n.nodeType !== Node.ELEMENT_NODE) return NodeFilter.FILTER_ACCEPT;
      if (SKIP.has(n.nodeName) || n.hasAttribute('data-i18n-skip')) return NodeFilter.FILTER_REJECT;
      if (NO_TEXT.has(n.nodeName)) { translateAttrs(n); return NodeFilter.FILTER_REJECT; }
      return NodeFilter.FILTER_ACCEPT;
    },
  });
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (n.nodeType === Node.TEXT_NODE) translateText(n); else translateAttrs(n);
  }
}

const observer = new MutationObserver(records => {
  if (lang === 'en') return;          // English is the source text; nothing to do
  for (const r of records) {
    if (r.type === 'childList') r.addedNodes.forEach(translateTree);
    else if (r.type === 'characterData') translateText(r.target);
    else if (r.type === 'attributes' && !skipped(r.target)) translateAttr(r.target, r.attributeName);
  }
});
observer.observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ATTRS });

function setLang(next) {
  lang = next === 'ru' || next === 'tg' ? next : 'en';
  document.documentElement.lang = lang;
  if (titleOrig === null) titleOrig = document.title;
  document.title = t(titleOrig);
  translateTree(document.body);
  return lang;
}

window.CSI18N = { t, tf, te, tev, setLang, translateTree, current: () => lang, has: english => DICT.ru.has(norm(english)) };
})();

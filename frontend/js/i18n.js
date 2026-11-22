/* CyberShield interface languages: English (source), Russian (ru) and Tajik (tg).
 *
 * The interface is written in English in index.html and app.js. i18n-data.js lists every text
 * as [English, Russian, Tajik]. This file switches the page between them:
 *  - text nodes and the placeholder, title, aria-label, alt and data-desc attributes are looked up
 *    by their English text (whitespace collapsed); the English original is kept, so switching back
 *    restores it exactly;
 *  - a MutationObserver translates everything app.js renders later (reports, the host monitor,
 *    map tooltips, toasts), so dynamic panels switch too;
 *  - texts that contain values go through tf('{n} of {total} GB', { n, total }) in app.js.
 * Free text written by the detection engines (finding details, explanations, provider messages)
 * is not translated here.
 */
(() => {
'use strict';
const norm = s => String(s).replace(/\s+/g, ' ').trim();
const DICT = { ru: new Map(), tg: new Map() };
for (const [en, ru, tg] of window.CS_I18N_ENTRIES || []) {
  DICT.ru.set(norm(en), ru);
  DICT.tg.set(norm(en), tg);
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

window.CSI18N = { t, tf, setLang, translateTree, current: () => lang, has: english => DICT.ru.has(norm(english)) };
})();

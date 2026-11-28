/* Cyber Resilience Authority frontend.
 * Rules this file follows:
 *  - every value that came from the API or the user is rendered through esc();
 *  - no inline event handlers (the page runs under a strict CSP without 'unsafe-inline' scripts);
 *  - every number comes from an API response, except the attack simulation, which is labelled SIMULATED.
 */
'use strict';
(() => {
const API = '/api';
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
// Dates and numbers follow the interface language (Tajik uses the Russian formats: 24-hour clock, dd.mm.yyyy).
const locale = () => (document.documentElement.lang === 'ru' || document.documentElement.lang === 'tg' ? 'ru-RU' : undefined);
const fmtInt = n => Number(n || 0).toLocaleString(locale());
// Feature values: whole numbers as they are, others rounded (292.52960205078125 -> 292.53).
const fmtValue = v => (typeof v === 'number' && !Number.isInteger(v) ? String(Number(v.toFixed(Math.abs(v) >= 1 ? 2 : 4))) : v);
const pct = (n, total) => total ? `${Math.round((n / total) * 1000) / 10}%` : '-';
const fmtTime = iso => { if (!iso) return '-'; const d = new Date(iso); return isNaN(d) ? '-' : d.toLocaleString(locale()); };
const RISKS = ['high', 'medium', 'low', 'unknown'];
const RISK_LABEL = { high: 'High', medium: 'Medium', low: 'Low', unknown: 'Unclassified', info: 'Info' };
const MODULE_LABEL = { url: 'URL', text: 'Email / text', deepfake: 'Deepfake', ransomware: 'Ransomware text',
  ransomware_file: 'Static file', memory: 'Memory', ioc: 'IOC lookup' };
const MODULE_ICON = { url: 'i-link', text: 'i-mail', deepfake: 'i-face', ransomware: 'i-lock', ransomware_file: 'i-lock',
  memory: 'i-chip', ioc: 'i-radar' };
const icon = (id, cls = 'ico') => `<svg class="${cls}" aria-hidden="true"><use href="#${id}"/></svg>`;

const MB = 1024 * 1024;
// Accuracy-style figures: one decimal, but never round 99.98% up to 100.0%.
const pctMetric = v => { const p = v * 100; return `${p.toFixed(1) === '100.0' && v < 1 ? p.toFixed(2) : p.toFixed(1)}%`; };
const fmtMB = bytes => tf('{n} MB', { n: Number.isInteger(bytes / MB) ? bytes / MB : (bytes / MB).toFixed(1) });
const state = {
  // Upload limits: defaults match the server defaults and are replaced by /api/health (server .env).
  limits: { max_image_bytes: 25 * MB, max_video_bytes: 100 * MB, max_sample_bytes: 25 * MB },
  section: 'dashboard', lang: 'en', files: { deepfake: null, ransomware: null, memory: null },
  history: { type: 'all', risk: 'all', offset: 0, pageSize: 40 }, detailId: null,
  providers: [], geo: null, lastInputs: {}, reports: {}, healthLoaded: false, map: null, countryLayer: null,
  markerLayer: null, geoFeatures: null, selectedCountry: null, trendTable: false,
  feeds: null, countryStats: null, mlModels: null, layers: {}, hostTimer: null,
  sim: { running: true, timer: null, events: [], total: 0, startedAt: Date.now(), byType: {}, critical: 0, targets: [] },
};

/* ─────────────── Interface language (dictionary and translator: i18n.js, i18n-data.js, i18n-engine.js) ─────────────── */
// te(): texts written by the detection engines; tev(): evidence (quotes stay as they are).
const { t, tf, te, tev } = window.CSI18N;
function setLang(lang, initial = false) {
  state.lang = window.CSI18N.setLang(lang);
  $$('.lang-btn').forEach(btn => btn.classList.toggle('active', btn.dataset.lang === state.lang));
  try { localStorage.setItem('cs-lang', state.lang); } catch (_) { /* storage unavailable */ }
  fitModuleRail();
  if (!initial) rerenderForLanguage();
}
// Texts assembled with values (counts, dates, sizes) are drawn again in the new language.
function rerenderForLanguage() {
  if (state.selectedCountry) selectCountry(state.selectedCountry, false);
  if (state.map && state.countryLayer) renderMapLayers();
  if (state.feeds) renderFeeds();
  if (state.sim.events.length) renderSimPanels();
  if (state.section === 'dashboard') loadDashboard();
  if (state.hostTimer) pollHost();
  if (state.section === 'models') renderModelsSection();
  if (state.section === 'history') loadHistory(true);
  if (state.section === 'threat-intel') loadProviders();
  for (const [key, r] of Object.entries(state.reports)) {
    const box = $(`#${key}-result`);
    if (box && !box.hidden) box.innerHTML = renderReport(r.kind, r.data, { sourceText: r.sourceText });
  }
  const dialog = $('#detail-dialog');
  if (dialog && dialog.open && state.detailId) openDetail(state.detailId);
  renderLimits({});  // upload limits ("25 MB") from the values already known
  renderLocationStatus();
  if (state.healthLoaded) loadHealth();
}

/* ─────────────── API helper ─────────────── */
async function api(path, options = {}) {
  let response;
  try { response = await fetch(API + path, options); }
  catch (_) { throw new Error('Cannot reach the Cyber Resilience Authority backend. Is it running?'); }
  let body = null;
  try { body = await response.json(); } catch (_) { /* non-JSON */ }
  if (response.status === 401) { location.reload(); throw new Error('Sign in to continue.'); }  // session ended
  if (!response.ok) {
    const detail = body && body.detail;
    const message = typeof detail === 'string' ? detail
      : Array.isArray(detail) ? detail.map(d => d.msg || JSON.stringify(d)).join('; ') : `HTTP ${response.status}`;
    throw new Error(message);
  }
  return body;
}
const postJSON = (path, payload) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });

function toast(message, type = 'info') {
  const el = $('#toast');
  el.textContent = message;
  el.className = `toast ${type} show`;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => el.classList.remove('show'), 4200);
}

/* ─────────────── Navigation ─────────────── */
const SECTIONS = ['dashboard', 'url', 'text', 'deepfake', 'ransomware', 'memory', 'threat-intel', 'models', 'history'];
const motion = () => (matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth');
// Opening a module glides the page down until the module bar sits at the top of the window: the introduction
// (logo and name) leaves the screen and the module being worked on fills it.
function showWorkArea() {
  const rail = $('.module-rail');
  if (rail) window.scrollTo({ top: Math.max(0, rail.getBoundingClientRect().top + window.scrollY - 14), behavior: motion() });
}
// When the bar scrolls sideways (phones), bring the chosen module into view without moving the page.
function centerPill(pill) {
  const rail = pill.parentElement;
  if (rail.scrollWidth > rail.clientWidth) rail.scrollTo({ left: pill.offsetLeft - (rail.clientWidth - pill.offsetWidth) / 2, behavior: motion() });
}
// One line of modules: shrink every button evenly (they are sized in em) until the bar fits the window.
// Below a comfortable size the bar wraps into two rows of five and four instead; phones scroll it sideways.
const PILL_MAX = 14.5, PILL_MIN = 12;
function fitModuleRail() {
  const rail = $('.module-rail');
  if (!rail) return;
  rail.classList.remove('wrapped');
  rail.style.removeProperty('--pill-size');
  rail.style.removeProperty('max-width');
  if (matchMedia('(max-width: 760px)').matches) return;
  const pills = [...rail.children];
  const width = list => list.reduce((sum, pill) => sum + pill.offsetWidth, 0) + 5 * (list.length - 1) + 16;  // gaps and padding
  const room = rail.parentElement.clientWidth - 32 - 2;  // the bar's side margins and its border
  const full = width(pills);
  if (full <= room) return;
  const fixed = 5 * (pills.length - 1) + 16 + 2 * pills.length;  // gaps, padding and button borders do not shrink
  let size = Math.floor(PILL_MAX * (room - fixed) / (full - fixed) * 10) / 10;
  const apply = () => rail.style.setProperty('--pill-size', `${size}px`);
  if (size >= PILL_MIN) {
    apply();
    while (rail.scrollWidth > rail.clientWidth && size > PILL_MIN) { size = Math.round((size - .1) * 10) / 10; apply(); }
    if (rail.scrollWidth <= rail.clientWidth) return;
    rail.style.removeProperty('--pill-size');
  }
  rail.classList.add('wrapped');
  const firstRow = width(pills.slice(0, 5)) + 2 + 1;
  if (firstRow <= room + 2) rail.style.maxWidth = `${firstRow}px`;
}

function navigate(section, { updateHash = true, scroll = true } = {}) {
  if (!SECTIONS.includes(section)) section = 'dashboard';
  state.section = section;
  $$('.section').forEach(s => s.classList.toggle('active', s.id === section));
  $$('.module-pill').forEach(p => {
    const on = p.dataset.target === section;
    p.classList.toggle('active', on);
    if (on) { p.setAttribute('aria-current', 'page'); centerPill(p); }
    else p.removeAttribute('aria-current');
  });
  if (updateHash && location.hash !== `#${section}`) history.replaceState(null, '', `#${section}`);
  if (scroll) showWorkArea();
  if (section === 'dashboard') { loadDashboard(); setTimeout(() => state.map && state.map.invalidateSize(), 60); }
  if (section === 'history') loadHistory(true);
  if (section === 'threat-intel') loadProviders();
  if (section === 'models') renderModelsSection();
  if (section === 'memory') loadMemorySamples();
  setHostPolling(section === 'dashboard');
}

/* ─────────────── How each module checks: four steps, short labels, details on hover or tap ─────────────── */
const HOW = {
  url: { title: 'How a link is checked', steps: [
    ['i-link', 'Read the link', [['Clean-up', 'Browser-style parsing: defanged input, missing schemes, backslashes and IDNA.'],
      ['Real domain', 'The registered domain, from the offline Public Suffix List (handles co.uk, github.io, s3.amazonaws.com).'],
      ['Hidden IPs', 'IPv4 and IPv6 addresses, including decimal, hex and octal disguises.']]],
    ['i-eye', 'Spot disguises', [['Look-alike letters', 'Punycode, mixed alphabets and confusable characters compared with known brands.'],
      ['Typosquatting', 'Misspellings and digit swaps of brand names, such as g00gle or paypa1.'],
      ['Brand impersonation', 'Brand names outside their official domains, or official domains hidden in a subdomain.']]],
    ['i-radar', 'Check the context', [['Risky domains', 'Top-level domains and free hosting platforms that are often abused.'],
      ['Redirects & shorteners', 'Links hidden inside the address and known URL shorteners.'],
      ['Login & download paths', 'Login or verify pages, executable files and double extensions.']]],
    ['i-ai', 'Score it', [['PhishGuard model', 'XGBoost model (347 trees, 30 features) that explains each score.'],
      ['Deep scan', 'Reads the page once (no scripts) and checks domain age, DNS and redirects.', 'opt'],
      ['AI review', 'Local Gemma review; a claim only counts when it quotes the link.', 'opt']]],
  ] },
  text: { title: 'How a message is checked', steps: [
    ['i-mail', 'Read the message', [['Sender identity', 'Display-name spoofing, look-alike sender domains, Reply-To mismatch and failed SPF, DKIM or DMARC (paste the headers).'],
      ['Links inside', 'Every link in the message goes through the URL checks.']]],
    ['i-alert', 'Find pressure tactics', [['Urgency & threats', 'Deadlines and threats to close an account.'],
      ['Money & prizes', 'Gift cards, crypto, fees, refunds and winnings.'],
      ['Attachments & macros', 'Requests to open an attachment or enable content.']]],
    ['i-lock', 'Spot data theft', [['Password requests', 'Requests for passwords, one-time codes or card details.'],
      ['Business email fraud', 'Bank-detail changes, secrecy and unusual requests from managers.']]],
    ['i-ai', 'Score it', [['Evidence highlights', 'Every finding is tied to the exact words that triggered it.'],
      ['TextShield model', 'Multilingual spam model; it runs once its trained weights are installed.', 'opt'],
      ['AI review', 'Local Gemma review; claims without a quote are marked unverified.', 'opt']]],
  ] },
  deepfake: { title: 'How an image or video is checked', steps: [
    ['i-file', 'Check the file', [['Content check', 'Images are decoded, videos checked by their container, oversized images refused.'],
      ['Video frames', 'Up to 6 evenly spaced frames from a video.']]],
    ['i-search', 'Read its history', [['Provenance', 'C2PA manifests, IPTC AI-generation markers, Stable Diffusion or ComfyUI settings and generator software.']]],
    ['i-eye', 'Look for edits', [['Error Level Analysis', 'Shows areas that recompress differently from the rest of the image.']]],
    ['i-ai', 'Score it', [['DeepEye model', 'MobileNetV2 face classifier on the largest face in the picture.'],
      ['Vision review', 'Gemma 3 observations about the image, marked unverified.', 'opt']]],
  ] },
  ransomware: { title: 'How a ransom note or file is checked', steps: [
    ['i-alert', 'Read the note', [['Ransom language', 'Encryption claims, payment demands, leak threats and .onion contacts.'],
      ['Attack commands', 'Commands that delete backups or shadow copies.']]],
    ['i-file', 'Identify the file', [['Real file type', 'Magic-byte signature, extension mismatch and double extensions.'],
      ['Fingerprints', 'MD5, SHA-1 and SHA-256 hashes plus entropy.']]],
    ['i-search', 'Look inside', [['Windows programs', 'Sections, packers, signature and imports grouped by what they can do.'],
      ['Archives & Office', 'ZIP contents and Office macros, read without extracting anything.'],
      ['Strings', 'Ransom phrases, wallets, .onion addresses and PowerShell inside the file.'],
      ['YARA rules', 'Bundled Cyber Resilience Authority rules (needs the optional yara-python package).', 'opt']]],
    ['i-shield', 'Stay safe', [['Never executed', 'Files are read as data only; nothing is run or extracted.']]],
  ] },
  memory: { title: 'How a memory dump is checked', steps: [
    ['i-file', 'Read the features', [['VolMemLyzer CSV', '55 columns from Volatility plugins: processes, handles, DLLs, injections and services.']]],
    ['i-chip', 'Detect malware', [['Malware or benign', 'Binary XGBoost model (37 trees) for each dump.']]],
    ['i-target', 'Name the family', [['Ransomware, spyware or trojan', 'Four-class XGBoost model (952 trees).']]],
    ['i-ai', 'Explain', [['Feature explanations', 'Which memory features pushed the most suspicious dump towards malware.']]],
  ] },
  'threat-intel': { title: 'How an indicator is checked', steps: [
    ['i-search', 'Read the indicator', [['Indicator type', 'URL, domain, IPv4 or IPv6 address, or an MD5, SHA-1 or SHA-256 hash.'],
      ['Defanged input', 'Safe-to-share forms such as hxxp:// and example[.]com are restored first.'],
      ['Private addresses', 'Local, private and reserved addresses are never sent anywhere.']]],
    ['i-radar', 'Ask the providers', [['VirusTotal', 'Antivirus engine verdicts for URLs, domains, IP addresses and file hashes.', 'opt'],
      ['AbuseIPDB', 'Abuse confidence score and recent reports for IP addresses.', 'opt'],
      ['URLhaus & MalwareBazaar', 'abuse.ch lists of malware download links and malware samples.', 'opt']]],
    ['i-target', 'Compare the answers', [['Correlation', 'The answers of all providers are combined into one risk level.'],
      ['10-minute cache', 'A repeated lookup reuses the recent answers instead of asking again.']]],
    ['i-shield', 'Map and save', [['Country on the map', 'Countries reported by the providers appear on the Command Center map.'],
      ['Saved to history', 'Completed lookups are stored with every provider answer.']]],
  ] },
};
function renderCapabilities() {
  $$('.capabilities').forEach(host => {
    const how = HOW[host.dataset.module];
    if (!how) return;
    host.className = 'capabilities how';
    host.innerHTML = `<div class="how-head"><h2>${icon('i-shield')} ${esc(how.title)}</h2><span class="muted small">Point at a check for details</span></div>
      <ol class="how-steps">${how.steps.map(([ico, title, checks], i) => `<li class="how-step">
        <div class="how-top"><span class="how-num">${i + 1}</span>${icon(ico, 'ico how-ico')}<b>${esc(title)}</b></div>
        <ul class="how-chips">${checks.map(([label, desc, flag]) => `<li class="how-chip${flag === 'opt' ? ' opt' : ''}" tabindex="0" data-desc="${esc(desc)}">${esc(label)}${flag === 'opt' ? '<small>optional</small>' : ''}</li>`).join('')}</ul>
      </li>`).join('')}</ol>`;
  });
}

/* ─────────────── Report rendering (shared) ─────────────── */
const riskBadge = risk => { const r = RISKS.includes(risk) ? risk : 'unknown';
  return `<span class="risk-badge ${r}"><i class="sev-dot ${r}"></i>${esc(r === 'unknown' ? 'Unclassified' : `${RISK_LABEL[r]} risk`)}</span>`; };
const sevBadge = sev => `<span class="risk-badge ${esc(sev)}">${esc(RISK_LABEL[sev] || sev)}</span>`;
function sourceTag(f) {
  if (f.source === 'ai') return f.verified ? '<span class="tag ai">AI · verified quote</span>' : '<span class="tag ai unverified">AI · unverified</span>';
  if (f.source === 'provenance') return '<span class="tag provenance">Provenance</span>';
  if (f.source === 'threat_intel') return '<span class="tag">Threat intel</span>';
  if (f.source === 'yara') return '<span class="tag">YARA</span>';
  if (f.source === 'static') return '<span class="tag">Static</span>';
  if (f.source === 'ml') return '<span class="tag ml">ML model</span>';
  return '<span class="tag">Heuristic</span>';
}
function renderFindings(findings, legacyIndicators) {
  if (Array.isArray(findings) && findings.length) {
    const order = { high: 0, medium: 1, low: 2, info: 3 };
    const sorted = [...findings].sort((a, b) => (order[a.severity] ?? 4) - (order[b.severity] ?? 4));
    return `<ul class="findings">${sorted.map(f => `<li class="finding ${f.verified === false ? 'unverified' : ''}">
      <div>${sevBadge(f.severity)}</div>
      <div><div class="finding-title">${esc(te(f.title))} ${sourceTag(f)}${f.scored === false ? '<span class="tag">corroborating</span>' : ''}</div>
      ${f.evidence ? `<span class="finding-evidence" data-i18n-skip>${esc(tev(f.evidence))}</span>` : ''}
      ${f.detail ? `<div class="finding-detail">${esc(te(f.detail))}</div>` : ''}</div></li>`).join('')}</ul>`;
  }
  if (Array.isArray(legacyIndicators) && legacyIndicators.length) {
    return `<ul class="findings">${legacyIndicators.map(i => `<li class="finding"><div>${sevBadge('info')}</div><div class="finding-title">${esc(te(i))}</div></li>`).join('')}</ul>`;
  }
  return '<p class="muted">No indicators were found by the checks that ran.</p>';
}
function renderChecks(checks) {
  if (!Array.isArray(checks) || !checks.length) return '';
  const label = { pass: 'PASS', flag: 'FLAG', info: 'INFO', not_performed: 'N/A', error: 'ERROR' };
  return `<div class="report-section"><h3>Detection breakdown</h3><ul class="checks">${checks.map(c => `<li>
    <span class="st ${esc(c.status)}">${esc(label[c.status] || c.status)}</span>
    <div>${esc(te(c.name))}${c.detail ? `<small>${esc(te(c.detail))}</small>` : ''}</div></li>`).join('')}</ul></div>`;
}
function renderMeta(data, extra = []) {
  const ai = data.ai || {};
  const aiText = ai.used ? `${ai.model || data.model || 'model'} · ${t(ai.status)}` : ai.status === 'not_used' ? t('Not requested')
    : ai.status ? tf('Not used ({reason})', { reason: `${t(ai.status)}${ai.error ? `: ${ai.error}` : ''}` }) : (data.model || t('Not reported'));
  const confidence = { low: 'Low', medium: 'Medium', high: 'High' }[data.confidence] || data.confidence || '-';
  const items = [
    ['Analysis status', t(data.analysis_status || 'legacy')], ['Method', data.analysis_method || '-'], ['AI model', aiText],
    ['Qualitative confidence', `${t(confidence)}${data.confidence_basis ? ` (${t(data.confidence_basis)})` : ''}`], ...extra,
  ];
  return `<div class="report-section"><h3>Methodology</h3><div class="meta-grid">${items.map(([k, v]) =>
    `<div class="meta-item"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}</div></div>`;
}
// data: every value is the user's input or data read from it (URLs, names, addresses), never translated.
function kvTable(rows, data = false) {
  return `<table class="kv">${rows.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v, raw]) =>
    `<tr><th>${esc(k)}</th><td${data ? ' data-i18n-skip' : ''}>${raw ? v : esc(v)}</td></tr>`).join('')}</table>`;
}
// One value inside a mixed table that must stay as it is (a file name, an indicator).
const dataSpan = value => (value === undefined || value === null || value === '' ? null : `<span data-i18n-skip>${esc(value)}</span>`);
function genericTable(obj, depth = 0) {
  if (obj === null || obj === undefined) return '<span class="muted">-</span>';
  if (Array.isArray(obj)) {
    if (!obj.length) return '<span class="muted">none</span>';
    if (obj.every(x => x && typeof x === 'object' && !Array.isArray(x))) {
      const cols = [...new Set(obj.slice(0, 50).flatMap(o => Object.keys(o)))].slice(0, 8);
      return `<div class="table-wrap"><table class="data-table"><thead><tr>${cols.map(c => `<th>${esc(c.replace(/_/g, ' '))}</th>`).join('')}</tr></thead>
        <tbody>${obj.slice(0, 50).map(o => `<tr>${cols.map(c => `<td>${typeof o[c] === 'object' && o[c] !== null ? esc(JSON.stringify(o[c])) : esc(o[c] ?? '')}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
    }
    return esc(obj.slice(0, 60).map(x => typeof x === 'object' ? JSON.stringify(x) : x).join(', '));
  }
  if (typeof obj === 'object') {
    if (depth > 2) return esc(JSON.stringify(obj));
    return `<table class="kv">${Object.entries(obj).map(([k, v]) => `<tr><th>${esc(k.replace(/_/g, ' '))}</th><td>${
      typeof v === 'object' && v !== null ? genericTable(v, depth + 1) : esc(v)}</td></tr>`).join('')}</table>`;
  }
  return esc(obj);
}
const copyBtn = value => `<button type="button" class="copy" data-action="copy" data-value="${esc(value)}">copy</button>`;

function verdictFor(kind, d) {
  const r = d.risk_level;
  switch (kind) {
    case 'url': case 'text':
      return d.is_phishing ? ['Phishing indicators detected', 'Treat as malicious until verified through another channel.']
        : r === 'medium' ? ['Suspicious characteristics', 'Some indicators present; review the evidence.']
        : r === 'unknown' ? ['Unclassified', 'Insufficient evidence to classify.']
        : ['No strong phishing indicators', 'This is not a guarantee of safety.'];
    case 'deepfake': return ({
      synthetic_declared_in_metadata: ['Synthetic media declared in metadata', 'The file itself states it was AI-generated.'],
      possible_manipulation_model_observation: ['Possible manipulation (model observation)', 'Preliminary. Confirm with forensic tools.'],
      no_visible_indicators_model_observation: ['No visible manipulation indicators', 'Good deepfakes can still pass this check.'],
      some_frames_flagged_model_observation: ['Some frames flagged (model observation)', 'A minority of the sampled frames was flagged. Review those frames.'],
      possible_synthetic_face_ml_classifier: ['Possible GAN-generated face (DeepEye)', 'The face classifier scored this face as AI-generated.'],
      no_synthetic_face_indicators_ml_classifier: ['Unclassified: DeepEye found no GAN indicators', 'Not proof that the image is genuine.'],
      weak_synthetic_face_signal_ml_classifier: ['Weak synthetic-face signal (DeepEye)', 'Below the alert threshold. Inspect the image.'],
      unclassified: ['Unclassified', 'Not enough evidence either way.'],
    })[d.classification] || (d.is_deepfake ? ['Manipulation indicators reported', ''] : ['No manipulation indicators reported', '']);
    case 'ransomware':
      return d.is_ransomware ? [`${t('Ransomware indicators detected')}${d.ransomware_family && d.ransomware_family !== 'unknown' ? ` · ${d.ransomware_family}` : ''}`,
        'Based on the text only.'] : ['No strong ransomware indicators', 'No ransom-note patterns were found.'];
    case 'memory':
      return d.is_malware ? [tf('Malware detected in {n} of {total} memory dump(s)', { n: d.malware_rows, total: d.rows_analyzed }), 'MemGuard verdict on the memory features.']
        : ['No malware detected in the memory features', 'Every dump scored below the malware threshold.'];
    case 'ransomware_file':
      return d.is_ransomware ? ['Ransomware-associated static indicators', 'The file was inspected without running it.']
        : r === 'high' || r === 'medium' ? ['Suspicious static indicators', 'Review the findings below.']
        : ['No strong static indicators', 'The file was inspected without running it.'];
    case 'ioc': {
      const c = d.correlation || {};
      if (d.lookup_status === 'not_configured') return ['No provider configured', te(d.message || 'Add an API key to enable enrichment.')];
      if (d.lookup_status === 'not_applicable') return ['Not sent to any provider', te(d.reason || d.message || 'Local/private indicators are never sent externally.')];
      if (d.lookup_status === 'unsupported') return ['Not supported by the selected providers', te(d.message || '')];
      if (d.lookup_status === 'error') return ['Lookup failed', te(d.message || 'All providers failed.')];
      const v = c.verdict || 'unknown';
      return [{ malicious: 'Reported malicious by threat intelligence', suspicious: 'Reported suspicious by threat intelligence',
        harmless: 'No provider reports malicious activity', unknown: 'No conclusive provider verdict' }[v], te(c.summary || c.agreement || '')];
    }
    default: return ['Analysis result', ''];
  }
}

function renderReport(kind, d, opts = {}) {
  const [title, sub] = verdictFor(kind, d);
  const risk = RISKS.includes(d.risk_level) ? d.risk_level : 'unknown';
  const degraded = d.analysis_status === 'degraded' ? '<span class="tag degraded">Degraded · AI unavailable</span>'
    : d.analysis_status === 'partial' ? '<span class="tag degraded">Partial · a check failed</span>' : '';
  const scan = d.scan_id ? `<span class="tag">${esc(tf('Scan #{id}', { id: d.scan_id }))}</span>` : '';
  let html = `<div class="verdict ${risk}"><div><div class="verdict-title">${esc(title)}</div>
    ${sub ? `<div class="verdict-sub">${esc(sub)}</div>` : ''}</div><div class="badges">${riskBadge(risk)}${degraded}${scan}</div></div><div class="report-body">`;
  if (d.explanation) html += `<div class="report-section"><h3>Explanation</h3><p class="explanation">${esc(te(d.explanation))}</p></div>`;
  html += (EXTRAS[kind] ? EXTRAS[kind](d, opts) : '');
  if (kind !== 'ioc') html += `<div class="report-section"><h3>Findings &amp; evidence</h3>${renderFindings(d.findings, d.indicators)}</div>`;
  html += renderChecks(d.checks);
  if (kind !== 'ioc') html += renderMeta(d, METAEXTRA[kind] ? METAEXTRA[kind](d) : []);
  const actions = ACTIONS[kind] ? ACTIONS[kind](d) : '';
  if (actions) html += `<div class="report-actions">${actions}</div>`;
  return html + '</div>';
}

function highlightText(text, highlights) {
  if (!text || !Array.isArray(highlights) || !highlights.length) return null;
  // Backend spans are Unicode code-point offsets (Python); JS strings index UTF-16 units,
  // so operate on code points to stay aligned when the text contains emoji.
  const cps = Array.from(text);
  const slice = (a, b) => cps.slice(a, b).join('');
  const spans = [...highlights].filter(h => h.end > h.start && h.end <= cps.length).sort((a, b) => a.start - b.start);
  let out = '', cursor = 0;
  for (const h of spans) {
    if (h.start < cursor) continue; // skip overlaps
    out += esc(slice(cursor, h.start)) + `<mark class="${esc(h.severity)}" title="${esc(h.finding_id)}">${esc(slice(h.start, h.end))}</mark>`;
    cursor = h.end;
  }
  return out + esc(slice(cursor));
}

/* ─────────────── ML visual components ─────────────── */
function gauge(score, label, { invert = false } = {}) {
  // Circular glowing gauge for a 0..1 model score (colour from the score, always with a text label).
  const value = Math.max(0, Math.min(1, Number(score) || 0));
  const level = value >= 0.8 ? 'high' : value >= 0.5 ? 'medium' : 'low';
  const tone = invert ? { high: 'low', medium: 'medium', low: 'high' }[level] : level;
  const r = 44, c = 2 * Math.PI * r, dash = (value * c).toFixed(1);
  return `<div class="gauge ${tone}" role="img" aria-label="${esc(t(label))}: ${esc((value * 100).toFixed(1))}%">
    <svg viewBox="0 0 110 110" overflow="visible"><circle class="g-track" cx="55" cy="55" r="${r}"/><circle class="g-fill" cx="55" cy="55" r="${r}"
      stroke-dasharray="${dash} ${c.toFixed(1)}" transform="rotate(-90 55 55)"/></svg>
    <div class="g-text"><b>${esc((value * 100).toFixed(1))}%</b><span>${esc(label)}</span></div></div>`;
}
function contribBars(items, positiveLabel, negativeLabel) {
  if (!Array.isArray(items) || !items.length) return '';
  const max = Math.max(...items.map(i => Math.abs(i.contribution)), 1e-6);
  return `<div class="contrib">${items.map(i => {
    const pos = i.contribution > 0, w = (Math.abs(i.contribution) / max * 50).toFixed(1);
    return `<div class="contrib-row" title="${esc(i.feature)}: ${esc(i.contribution)}">
      <span class="contrib-name">${esc(i.feature)}${i.value !== null && i.value !== undefined ? ` <small class="muted">= ${esc(fmtValue(i.value))}</small>` : ' <small class="muted">· not measured</small>'}</span>
      <span class="contrib-track"><span class="contrib-bar ${pos ? 'pos' : 'neg'}" style="width:${w}%;${pos ? 'left:50%' : `right:50%`}"></span></span>
      <span class="contrib-dir ${pos ? 't-high' : 't-low'}">${esc(pos ? positiveLabel : negativeLabel)}</span></div>`;
  }).join('')}</div><p class="muted small">${items.some(i => i.value === null || i.value === undefined)
    ? 'Each bar shows how much a feature pushed this score up or down; "not measured" means the value was unknown.'
    : 'Each bar shows how much a feature pushed this score up or down.'}</p>`;
}
function reportedMetrics(m, source) {
  if (!m) return '';
  const box = (label, v) => v == null ? '' : `<div class="metric glow-metric"><span>${esc(label)}</span><b>${esc(pctMetric(v))}</b></div>`;
  return `<div class="report-section"><h3>Model accuracy (Colab test set)</h3><div class="metric-list">${box('Accuracy', m.accuracy)}${box('F1-score', m.f1)}${box('ROC-AUC', m.roc_auc)}</div>
    <p class="muted small">${esc(source || 'Measured in the Colab training notebook on a held-out test set.')}</p></div>`;
}

function urlML(d) {
  const ml = d.ml;
  if (!ml) return '';
  const groups = { url: 'URL', page: 'Page (deep scan)', registration: 'Registration (deep scan)', unavailable: 'No longer available' };
  const rows = (ml.features || []).map(f => `<tr class="${f.value == null ? 'unknown-row' : ''}"><td class="mono">${esc(f.feature)}</td><td>${esc(groups[f.group] || f.group)}</td>
    <td>${esc(te(f.meaning))}</td><td><span class="reading ${esc(f.reading)}">${esc(f.value == null ? t('unknown') : `${f.value} · ${t(f.reading)}`)}</span></td></tr>`).join('');
  return `<div class="report-section ml-section"><h3>${icon('i-ai')} PhishGuard ML model</h3>
    <div class="ml-head">${gauge(ml.probability, 'phishing score')}
      <div class="ml-facts">${kvTable([['Model', ml.model], ['Mode', ml.mode === 'deep_scan' ? 'Deep scan (URL, page and registration)' : 'URL only (turn on the deep scan for more)'],
        ['Features known', tf('{known} of {total}', { known: ml.features_known, total: ml.features_total })]])}</div></div>
    <h4>Why the model scored it this way</h4>${contribBars(ml.top_contributions, 'phishing', 'legitimate')}
    <details><summary>All 30 model features</summary><div class="table-wrap"><table class="data-table"><thead><tr><th>Feature</th><th>Source</th><th>Meaning of −1</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table></div></details>
    ${reportedMetrics(ml.reported_metrics, ml.card_source)}</div>`;
}
function urlDeepScan(d) {
  const s = d.deep_scan;
  if (!s) return '';
  const f = s.fetch || {}, r = s.rdap || {};
  return `<div class="report-section"><h3>${icon('i-radar')} Deep scan</h3><div class="grid-2 tight">
    <div>${kvTable([['Fetched', f.status_code ? `HTTP ${f.status_code}` : (te(f.error) || 'not fetched')], ['Final URL', dataSpan(f.final_url), true],
      ['Redirects', f.redirect_count], ['Resolved to', (f.resolved_addresses || []).join(', ')], ['Read', f.bytes_read != null ? tf(f.truncated ? '{n} bytes (truncated)' : '{n} bytes', { n: fmtInt(f.bytes_read) }) : null],
      ['Content type', f.content_type]])}</div>
    <div>${kvTable([['Registration (RDAP)', t(r.status)], ['Registered', r.registered ? fmtTime(r.registered) : null], ['Age', r.age_days != null ? tf('{n} days', { n: fmtInt(r.age_days) }) : null],
      ['Expires', r.expires ? fmtTime(r.expires) : null], ['Registrar', dataSpan(r.registrar), true], ['Note', te(r.error)]])}</div></div></div>`;
}
function mlScoreSection(ml, title, scoreKey, label, notes = []) {
  if (!ml || ml[scoreKey] == null) return '';
  return `<div class="report-section ml-section"><h3>${icon('i-ai')} ${esc(title)}</h3><div class="ml-head">${gauge(ml[scoreKey], label)}
    <div class="ml-facts">${kvTable(notes)}</div></div></div>`;
}
function memoryReport(d) {
  const counts = d.family_counts || {};
  const total = d.rows_analyzed || 0;
  const bars = Object.entries(counts).map(([k, v]) => ({ label: k, value: v, color: { Ransomware: 'var(--high)', Spyware: 'var(--medium)', Trojan: 'var(--violet)' }[k] || 'var(--primary)' }));
  const rows = (d.predictions || []).slice(0, 100).map(p => `<tr><td>#${esc(p.row)}</td><td>${p.is_malware ? `<span class="risk-badge high">${esc(p.label)}</span>` : '<span class="risk-badge low">Benign</span>'}</td>
    <td>${esc((p.malware_score * 100).toFixed(1))}%</td><td class="small">${Object.entries(p.class_scores || {}).map(([k, v]) => `${esc(t(k))} ${esc((v * 100).toFixed(0))}%`).join(' · ')}</td>
    <td>${p.models_agree ? 'yes' : '<b class="t-medium">no</b>'}</td></tr>`).join('');
  return `<div class="report-section ml-section"><h3>${icon('i-chip')} MemGuard results</h3>
    <div class="ml-head">${gauge(Math.max(...(d.predictions || [{ malware_score: 0 }]).map(p => p.malware_score)), 'highest malware score')}
      <div class="ml-facts">${kvTable([['File', dataSpan(d.filename), true], ['Dumps analysed', total], ['Malware dumps', d.malware_rows]])}
      <div class="hbar-chart compact" id="mem-family-bars">${bars.some(b => b.value) ? bars.map(b => `<div class="hbar"><span class="hbar-label">${esc(b.label)}</span>
        <span class="hbar-track"><span class="hbar-fill" style="width:${(100 * b.value / Math.max(1, total)).toFixed(1)}%;background:${b.color}"></span></span><span class="hbar-value">${esc(b.value)}</span></div>`).join('') : '<p class="muted small">No malware rows.</p>'}</div></div></div>
    <h4>${esc(tf('Why the most suspicious dump (row {row}) scored this way', { row: d.strongest_row }))}</h4>${contribBars(d.explanation_features, 'malware', 'benign')}
    <div class="table-wrap"><table class="data-table"><thead><tr><th>Row</th><th>Verdict</th><th>Malware score</th><th>Family scores</th><th>Models agree</th></tr></thead><tbody>${rows}</tbody></table></div>
    ${reportedMetrics(d.reported_metrics, d.card_source)}</div>`;
}

const METAEXTRA = {
  url: d => [['Heuristic score', d.combined_score != null ? tf('{score} (with AI: {combined})', { score: d.heuristic_score ?? '-', combined: d.combined_score }) : (d.heuristic_score ?? '-')]],
  text: d => [['Heuristic score', d.combined_score != null ? tf('{score} (with AI: {combined})', { score: d.heuristic_score ?? '-', combined: d.combined_score }) : (d.heuristic_score ?? '-')]],
};
const EXTRAS = {
  url(d) {
    const u = d.url || {};
    return `<div class="report-section"><h3>URL anatomy</h3>${kvTable([
      ['Submitted', u.submitted], ['Normalized', u.normalized], ['Hostname', u.hostname],
      ['Displayed as (Unicode)', u.hostname_unicode !== u.hostname ? u.hostname_unicode : null],
      ['Registered domain', u.registered_domain || d.registered_domain_approximation], ['Public suffix', u.public_suffix],
      ['Subdomain', u.subdomain], ['Port', u.port], ['Path', u.path],
      ['Query parameters', (u.query_parameters || []).join(', ')],
    ], true)}</div>` + urlDeepScan(d) + urlML(d);
  },
  text(d, opts) {
    let html = '';
    const marked = highlightText(opts.sourceText, d.highlights);
    if (marked) html += `<div class="report-section"><h3>Evidence in context</h3><div class="highlighted-text" data-i18n-skip>${marked}</div></div>`;
    else if (opts.fromHistory) html += '<p class="muted small">Inline highlighting is available on live results only (history stores a 200-character preview).</p>';
    if (d.sender) html += `<div class="report-section"><h3>Sender (from pasted headers)</h3>${kvTable([
      ['Display name', d.sender.from_display_name], ['Address', d.sender.from_address],
      ['Registered domain', d.sender.from_registered_domain], ['Reply-To domain', d.sender.reply_to_domain],
      ['Recorded authentication failures', (d.sender.authentication_results || []).join(', ')]], true)}</div>`;
    if (Array.isArray(d.links) && d.links.length) html += `<div class="report-section"><h3>Links in message (structural analysis)</h3>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>URL</th><th>Registered domain</th><th>Risk</th><th>Indicators</th></tr></thead><tbody>
      ${d.links.map(l => `<tr><td class="mono" data-i18n-skip>${esc(l.url)}</td><td data-i18n-skip>${esc(l.registered_domain)}</td><td>${riskBadge(l.risk_level)}</td><td>${esc((l.indicators || []).map(te).join('; ') || '-')}</td></tr>`).join('')}
      </tbody></table></div></div>`;
    if (d.ai_assessment) html += `<div class="report-section"><h3>Model review</h3><p class="explanation">${esc(te(d.ai_assessment.explanation))}</p>
      <p class="muted small">${esc(tf('{grounded} grounded / {unverified} unverified model indicator(s).', { grounded: d.ai_assessment.grounded_indicators, unverified: d.ai_assessment.ungrounded_indicators ?? 0 }))}</p></div>`;
    html += mlScoreSection(d.ml, 'TextShield ML model', 'spam_score', 'spam score', [['Model', d.ml?.model]]);
    return html;
  },
  deepfake(d) {
    const m = d.media || {};
    const rows = d.media_type === 'video'
      ? [['Container', m.container], ['Resolution', m.width && `${m.width}×${m.height}`], ['Duration', m.duration_seconds && tf('{n} s', { n: m.duration_seconds })],
        ['Frames', m.frame_count], ['Frames reviewed by model', tf('{n} (flagged: {flagged})', { n: d.frames_analyzed ?? 0, flagged: d.deepfake_frames ?? 0 })]]
      : [['Format', m.format], ['Dimensions', m.width && `${m.width}×${m.height}`],
        ['EXIF camera', [m.metadata?.exif?.Make, m.metadata?.exif?.Model].filter(Boolean).join(' ') || 'none'],
        ['EXIF software', m.metadata?.exif?.Software || 'none'], ['C2PA manifest', m.metadata?.c2pa_manifest_present ? 'present (signature not validated)' : 'not found']];
    let html = `<div class="report-section"><h3>Media</h3>${kvTable([['File', dataSpan(d.filename), true], ['Size', m.size_bytes && tf('{n} bytes', { n: fmtInt(m.size_bytes) })], ...rows])}</div>`;
    if (d.ela) {
      const img = d.ela.ela_image_png_base64 ? `<img alt="Error Level Analysis visualisation" src="data:image/png;base64,${esc(d.ela.ela_image_png_base64)}" />` : '<span class="muted small">ELA image is not stored in history.</span>';
      html += `<div class="report-section"><h3>Error Level Analysis</h3><div class="ela-figure">${img}
        ${kvTable([['Re-save quality', d.ela.quality], ['Mean error', d.ela.mean_error], ['99th-percentile error', d.ela.p99_error], ['Max error', d.ela.max_error]])}</div>
        <p class="muted small">Bright areas recompressed differently from the rest of the image.</p></div>`;
    }
    if (d.ml && d.ml.fake_score != null) {
      html += mlScoreSection(d.ml, 'DeepEye face classifier', 'fake_score', 'synthetic-face score', [['Model', d.ml.model],
        ['Scored', te(d.ml.scope) || (d.ml.frames ? tf('{n} frame(s) with a face', { n: d.ml.frames.length }) : null)],
        ['Face detector', d.ml.face?.detector ? tf('{detector} ({n} face(s))', { detector: d.ml.face.detector, n: d.ml.face.faces }) : null],
      ]);
    }
    return html;
  },
  memory: d => memoryReport(d),
  ransomware(d) {
    return d.ransomware_family && d.ransomware_family !== 'unknown'
      ? `<p class="muted small">Family named in the text: <b>${esc(d.ransomware_family)}</b></p>` : '';
  },
  ransomware_file(d) {
    const f = d.file || {};
    let html = `<div class="report-section"><h3>File</h3>${kvTable([
      ['Filename', dataSpan(f.filename), true], ['Size', f.size_bytes != null ? tf('{n} bytes', { n: fmtInt(f.size_bytes) }) : null],
      ['Detected type', te(f.detected_type)], ['MIME (guess)', f.mime_guess], ['Extension', f.extension],
      ['Entropy', f.entropy_bits_per_byte != null ? tf('{n} bits/byte', { n: f.entropy_bits_per_byte }) : null],
      ['MD5', f.md5 ? `<span class="mono">${esc(f.md5)}</span>${copyBtn(f.md5)}` : null, true],
      ['SHA-1', f.sha1 ? `<span class="mono">${esc(f.sha1)}</span>${copyBtn(f.sha1)}` : null, true],
      ['SHA-256', f.sha256 ? `<span class="mono">${esc(f.sha256)}</span>${copyBtn(f.sha256)}` : null, true],
    ])}</div>`;
    for (const [key, label] of [['pe', 'Portable Executable'], ['archive', 'Archive contents (not extracted)'], ['office', 'Office document'], ['yara', 'YARA']]) {
      if (d[key] && typeof d[key] === 'object' && Object.keys(d[key]).length) {
        html += `<details class="report-section" ${key === 'pe' ? 'open' : ''}><summary><h3 style="display:inline">${esc(label)}</h3></summary>${genericTable(d[key])}</details>`;
      }
    }
    return html;
  },
  ioc(d) {
    const c = d.correlation || {};
    let html = `<div class="report-section"><h3>Indicator</h3>${kvTable([
      ['Indicator', dataSpan(d.indicator), true], ['Type', [d.indicator_type, d.indicator_subtype].filter(Boolean).map(t).join(' · ')],
      ['Defanged input', d.defanged_input ? 'yes (re-fanged for lookup)' : null], ['Providers contacted', (d.providers_contacted || []).join(', ') || 'none'],
      ['Agreement', te(c.agreement)], ['Provider-reported countries', (c.countries || []).join(', ') || null], ['Looked up', fmtTime(d.looked_up_at)],
    ])}</div>`;
    const providers = Array.isArray(d.providers) ? d.providers : [];
    if (providers.length) {
      html += `<div class="report-section"><h3>Provider results</h3><div class="provider-results">${providers.map(p => {
        const v = { malicious: 'high', suspicious: 'medium', harmless: 'low' }[p.verdict] || 'unknown';
        const counts = ['malicious_count', 'suspicious_count', 'harmless_count', 'undetected_count'].filter(k => p[k] != null)
          .map(k => `${t(k.replace('_count', ''))}: ${p[k]}`).join(' · ');
        return `<div class="provider-card"><div class="provider-name"><span>${esc(p.display_name || p.provider)}</span>
          <span class="risk-badge ${v}">${esc(t(p.status === 'completed' ? p.verdict : p.status.replace('_', ' ')))}</span></div>
          ${counts ? `<div class="muted small">${esc(counts)}</div>` : ''}
          ${p.score != null ? `<div class="small">${esc(t(p.score_label || 'Score'))}: <b>${esc(p.score)}</b></div>` : ''}
          ${p.country_code ? `<div class="small">Country (provider-reported): <b>${esc(p.country_code)}</b></div>` : ''}
          ${p.tags && p.tags.length ? `<div class="small">${esc(tf('Tags: {tags}', { tags: p.tags.join(', ') }))}</div>` : ''}
          ${p.first_seen || p.last_seen ? `<div class="muted small">${esc(tf('Seen: {first} → {last}', { first: fmtTime(p.first_seen), last: fmtTime(p.last_seen) }))}</div>` : ''}
          ${p.error ? `<div class="muted small">${esc(te(p.error))}</div>` : ''}
          ${p.cached ? '<span class="tag">cached</span>' : ''}
          ${p.reference_url && /^https:\/\//.test(p.reference_url) ? `<a class="small" href="${esc(p.reference_url)}" target="_blank" rel="noopener noreferrer">${esc(tf('Open in {provider} ↗', { provider: p.display_name || p.provider }))}</a>` : ''}
        </div>`;
      }).join('')}</div></div>`;
    }
    if (Array.isArray(c.findings) && c.findings.length) html += `<div class="report-section"><h3>Findings</h3>${renderFindings(c.findings)}</div>`;
    if (d.note) html += `<p class="muted small">${esc(te(d.note))}</p>`;
    return html;
  },
};
const ACTIONS = {
  url: d => d.url?.registered_domain ? `<button type="button" class="btn btn-ghost btn-sm" data-action="to-ti" data-value="${esc(d.url.normalized)}">Prepare URL for threat-intel lookup</button>
    <button type="button" class="btn btn-ghost btn-sm" data-action="to-ti" data-value="${esc(d.url.registered_domain)}">Prepare domain lookup</button>` : '',
  ransomware_file: d => d.file?.sha256 ? `<button type="button" class="btn btn-ghost btn-sm" data-action="to-ti" data-value="${esc(d.file.sha256)}">Prepare SHA-256 threat-intel lookup</button>` : '',
};
const KIND_BY_SCAN = { url: 'url', text: 'text', deepfake: 'deepfake', ransomware: 'ransomware', ransomware_file: 'ransomware_file', memory: 'memory', ioc: 'ioc' };

/* ─────────────── Module actions ─────────────── */
async function runAnalysis(key, kind, request, sourceText) {
  const btn = $(`#${key}-btn`), loading = $(`#${key}-loading`), box = $(`#${key}-result`);
  btn.disabled = true; loading.hidden = false; box.hidden = true;
  try {
    const data = await request();
    box.innerHTML = renderReport(kind, data, { sourceText });
    state.reports[key] = { kind, data, sourceText };
    box.hidden = false;
    box.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (err) {
    toast(te(err.message), 'error');
  } finally {
    btn.disabled = false; loading.hidden = true;
  }
}
const ACTION_HANDLERS = {
  'run-url': () => {
    const url = $('#url-input').value.trim();
    if (!url) return toast('Enter a URL to analyze.', 'error');
    runAnalysis('url', 'url', () => postJSON('/url/check', { url, use_ai: $('#url-ai').checked, deep_scan: $('#url-deep').checked }));
  },
  'run-memory': () => {
    const file = state.files.memory;
    if (!file) return toast('Choose a VolMemLyzer CSV first.', 'error');
    if (file.size > state.limits.max_sample_bytes) return toast(tf('File exceeds the {limit} limit.', { limit: fmtMB(state.limits.max_sample_bytes) }), 'error');
    const form = new FormData(); form.append('file', file);
    runAnalysis('memory', 'memory', () => api('/memory/check', { method: 'POST', body: form }));
  },
  'run-memory-sample': async el => {
    try {
      const response = await fetch(el.dataset.url);
      if (!response.ok) throw new Error(tf('Sample unavailable (HTTP {status})', { status: response.status }));
      state.choosers.memory(new File([await response.blob()], el.dataset.name, { type: 'text/csv' }));
      ACTION_HANDLERS['run-memory']();
    } catch (err) { toast(te(err.message), 'error'); }
  },
  'refresh-feeds': async el => {
    el.disabled = true; const label = el.innerHTML; el.innerHTML = `${icon('i-refresh', 'ico spin')} Updating…`;
    try {
      state.feeds = await api('/threat-intel/feeds/refresh', { method: 'POST' });
      const failed = Object.entries(state.feeds.refresh || {}).filter(([, r]) => r.status !== 'completed').map(([k]) => k);
      toast(failed.length ? tf('Updated with errors: {sources}', { sources: failed.join(', ') }) : 'Live feeds updated.', failed.length ? 'error' : 'success');
      renderFeeds(); renderMapLayers();
    } catch (err) { toast(te(err.message), 'error'); } finally { el.disabled = false; el.innerHTML = label; }
  },
  'sim-toggle': el => {
    state.sim.running = !state.sim.running;
    el.setAttribute('aria-pressed', String(!state.sim.running));
    el.innerHTML = state.sim.running ? `${icon('i-pause')} Pause` : `${icon('i-play')} Resume`;
    if (state.sim.running) startSimulation(); else stopSimulation();
  },
  'run-text': () => {
    const text = $('#text-input').value;
    if (text.trim().length < 10) return toast('Enter at least 10 characters.', 'error');
    runAnalysis('text', 'text', () => postJSON('/text/check', { text, use_ai: $('#text-ai').checked }), text);
  },
  'run-ransomware': () => {
    const text = $('#ransomware-input').value;
    if (text.trim().length < 10) return toast('Enter at least 10 characters.', 'error');
    runAnalysis('ransomware', 'ransomware', () => postJSON('/ransomware/check', { text }), text);
  },
  'run-deepfake': () => {
    const file = state.files.deepfake;
    if (!file) return toast('Choose an image or video first.', 'error');
    const isVideo = /^video\//.test(file.type) || /\.(mp4|avi|mov|mkv|webm)$/i.test(file.name);
    const limit = isVideo ? state.limits.max_video_bytes : state.limits.max_image_bytes;
    if (file.size > limit) return toast(tf('File exceeds the {limit} limit.', { limit: fmtMB(limit) }), 'error');
    const form = new FormData(); form.append('file', file);
    runAnalysis('deepfake', 'deepfake', () => api('/deepfake/check', { method: 'POST', body: form }));
  },
  'run-ransomware-file': () => {
    const file = state.files.ransomware;
    if (!file) return toast('Choose a file first.', 'error');
    if (file.size > state.limits.max_sample_bytes) return toast(tf('File exceeds the {limit} limit.', { limit: fmtMB(state.limits.max_sample_bytes) }), 'error');
    const form = new FormData(); form.append('file', file);
    runAnalysis('ransomware-file', 'ransomware_file', () => api('/ransomware/file-check', { method: 'POST', body: form }));
  },
  'run-ioc': () => {
    const indicator = $('#ioc-input').value.trim();
    if (!indicator) return toast('Enter an indicator first.', 'error');
    const picks = $$('#provider-picks input:checked').map(i => i.value);
    const payload = { indicator };
    if ($$('#provider-picks input').length) {
      if (!picks.length) return toast('Select at least one provider.', 'error');
      payload.providers = picks;
    }
    runAnalysis('ioc', 'ioc', async () => { const d = await postJSON('/threat-intel/lookup', payload); state.geo = null; return d; });
  },
  'sign-out': async () => {
    try { await postJSON('/auth/logout', {}); } finally { location.reload(); }
  },
  'to-ti': el => {
    navigate('threat-intel');
    $('#ioc-input').value = el.dataset.value || '';
    $('#ioc-input').focus({ preventScroll: true });
    toast('Indicator prepared. Nothing is sent until you press "Look up".');
  },
  copy: el => {
    navigator.clipboard?.writeText(el.dataset.value || '').then(() => toast('Copied to clipboard.', 'success'), () => toast('Copy failed.', 'error'));
  },
  'map-reset': () => resetMap(),
  'toggle-trend-table': el => {
    state.trendTable = !state.trendTable;
    el.setAttribute('aria-pressed', String(state.trendTable));
    el.textContent = state.trendTable ? 'Chart view' : 'Table view';
    $('#chart-trend').hidden = state.trendTable; $('#trend-table').hidden = !state.trendTable;
  },
  'history-more': () => loadHistory(false),
  'open-scan': el => openDetail(Number(el.dataset.id)),
  'delete-scan': async el => {
    if (!confirm(t('Delete this scan record permanently?'))) return;
    await deleteScan(Number(el.dataset.id));
  },
  'detail-close': () => $('#detail-dialog').close(),
  'detail-delete': async () => {
    if (!state.detailId || !confirm(t('Delete this scan record permanently?'))) return;
    await deleteScan(state.detailId);
    $('#detail-dialog').close();
  },
};

function bindFilePicker(dropId, inputId, bodyId, labelId, key, preview) {
  const zone = $(dropId), input = $(inputId);
  const choose = file => {
    if (!file) return;
    state.files[key] = file;
    $(labelId).textContent = `${file.name} · ${(file.size / 1048576).toFixed(2)} MB`;
    const body = $(bodyId);
    if (preview && file.type.startsWith('image/')) {
      const url = URL.createObjectURL(file);
      body.innerHTML = `<img alt="Selected image preview" src="${esc(url)}" /><span class="muted small">${esc(tf('{name} (click to change)', { name: file.name }))}</span>`;
    } else {
      body.innerHTML = `<strong>${esc(file.name)}</strong><span class="muted small">${esc(tf('{size} MB (click to change)', { size: (file.size / 1048576).toFixed(2) }))}</span>`;
    }
  };
  (state.choosers ||= {})[key] = choose;
  zone.addEventListener('click', () => input.click());
  zone.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } });
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('dragover'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
  zone.addEventListener('drop', e => { e.preventDefault(); zone.classList.remove('dragover'); choose(e.dataTransfer.files[0]); });
  input.addEventListener('change', () => choose(input.files[0]));
}

/* ─────────────── Dashboard ─────────────── */
async function loadDashboard() {
  const jobs = [
    api('/history/stats').then(renderStats),
    api('/history/timeline?days=30').then(renderTrend),
    api('/history/?limit=8&include_result=false').then(renderRecent),
    loadMLModels().then(renderMLOverview),
    loadCountryStats().then(() => initMap()).then(() => Promise.all([loadGeo(), loadFeeds()])).then(() => {
      renderFeeds(); renderMapLayers(); startSimulation();
      if (layerOn('location')) startLocation();
    }),
  ];
  const results = await Promise.allSettled(jobs);
  const failed = results.find(r => r.status === 'rejected');
  if (failed) toast(failed.reason?.message || 'Some dashboard data could not be loaded.', 'error');
}

function renderStats(s) {
  const total = s.total_scans || 0;
  $('#kpi-total').textContent = fmtInt(total);
  $('#kpi-range').textContent = total ? tf('since {date}', { date: new Date(s.first_scan_at).toLocaleDateString(locale()) }) : t('no scans recorded yet');
  for (const [key, value] of [['high', s.high_risk], ['medium', s.medium_risk], ['low', s.low_risk], ['unknown', s.unclassified]]) {
    $(`#kpi-${key}`).textContent = fmtInt(value);
    $(`#kpi-${key}-pct`).textContent = total ? tf('{pct} of scans', { pct: pct(value, total) }) : '-';
  }
  hbars('#chart-risk', [
    { label: 'High', value: s.high_risk, color: 'var(--high)', dot: 'high' }, { label: 'Medium', value: s.medium_risk, color: 'var(--medium)', dot: 'medium' },
    { label: 'Low', value: s.low_risk, color: 'var(--low)', dot: 'low' }, { label: 'Unclassified', value: s.unclassified, color: 'var(--unknown)', dot: 'unknown' },
  ], total, 'No scans recorded yet. Run an analysis to populate this chart.');
  hbars('#chart-modules', Object.entries(s.by_type || {}).map(([k, v]) => ({ label: MODULE_LABEL[k] || k, value: v, color: 'var(--primary)' })),
    total, 'No scans recorded yet.');
}

function hbars(sel, items, total, emptyText) {
  const host = $(sel);
  if (!total) { host.innerHTML = `<div class="chart-empty">${esc(emptyText)}</div>`; return; }
  const max = Math.max(1, ...items.map(i => i.value || 0));
  host.innerHTML = items.map(i => `<div class="hbar" title="${esc(t(i.label))}: ${esc(i.value)} (${esc(pct(i.value, total))})">
    <span class="hbar-label">${i.dot ? `<i class="sev-dot ${i.dot}"></i>` : ''}${esc(i.label)}</span>
    <span class="hbar-track"><span class="hbar-fill" style="width:${(100 * (i.value || 0) / max).toFixed(2)}%;background:${i.color}"></span></span>
    <span class="hbar-value">${esc(fmtInt(i.value))} <small>${esc(pct(i.value, total))}</small></span></div>`).join('');
  host.setAttribute('aria-label', items.map(i => `${t(i.label)}: ${i.value}`).join(', '));
}

function renderTrend(t) {
  const host = $('#chart-trend'), series = t.series || [];
  const order = ['high', 'medium', 'low', 'unknown'];
  const colors = { high: 'var(--high)', medium: 'var(--medium)', low: 'var(--low)', unknown: 'var(--unknown)' };
  $('#trend-legend').innerHTML = order.map(k => `<span><i class="sev-dot ${k}"></i>${RISK_LABEL[k]}</span>`).join('');
  const active = series.filter(d => d.total > 0);
  $('#trend-table').innerHTML = active.length ? `<table class="data-table"><thead><tr><th>Date (UTC)</th><th>High</th><th>Medium</th><th>Low</th><th>Unclassified</th><th>Total</th></tr></thead>
    <tbody>${active.map(d => `<tr><td>${esc(d.date)}</td><td>${d.high}</td><td>${d.medium}</td><td>${d.low}</td><td>${d.unknown}</td><td><b>${d.total}</b></td></tr>`).join('')}</tbody></table>
    <p class="muted small">Days with no scans are omitted.</p>` : '<div class="chart-empty">No scans in this period.</div>';
  if (!active.length) { host.innerHTML = '<div class="chart-empty">No scans recorded in the last 30 days.</div>'; return; }
  const W = Math.max(320, host.clientWidth || 800), H = 220, left = 34, right = 8, top = 10, bottom = 26;
  const max = Math.max(1, ...series.map(d => d.total));
  const niceMax = max <= 4 ? max : Math.ceil(max / 4) * 4;
  const plotW = W - left - right, plotH = H - top - bottom, slot = plotW / series.length, barW = Math.max(3, slot - 2);
  const y = v => top + plotH - (v / niceMax) * plotH;
  let svg = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${esc(tf('Daily scans by risk level, last {n} days', { n: series.length }))}">`;
  const ticks = niceMax <= 4 ? Array.from({ length: niceMax + 1 }, (_, i) => i) : [0, niceMax / 4, niceMax / 2, (3 * niceMax) / 4, niceMax];
  for (const tick of ticks) svg += `<line class="gridline" x1="${left}" x2="${W - right}" y1="${y(tick)}" y2="${y(tick)}"/><text class="axis-label" x="${left - 6}" y="${y(tick) + 3}" text-anchor="end">${tick}</text>`;
  series.forEach((d, i) => {
    const x = left + i * slot + 1;
    let base = top + plotH, firstDrawn = true;
    order.forEach(k => {
      if (!d[k]) return;
      const h = (d[k] / niceMax) * plotH, segTop = base - h;
      const gap = firstDrawn ? 0 : 1; // 1px surface gap between stacked segments
      svg += `<rect x="${x}" y="${segTop}" width="${barW}" height="${Math.max(0, h - gap)}" fill="${colors[k]}" rx="${segTop <= y(d.total) + 0.5 ? 2 : 0}"/>`;
      base = segTop; firstDrawn = false;
    });
    if (i % Math.ceil(series.length / 6) === 0 || i === series.length - 1) svg += `<text class="axis-label" x="${x + barW / 2}" y="${H - 8}" text-anchor="middle">${esc(d.date.slice(5))}</text>`;
    svg += `<rect class="hit" data-i="${i}" x="${left + i * slot}" y="${top}" width="${slot}" height="${plotH}" fill="transparent"/>`;
  });
  host.innerHTML = svg + '</svg><div class="chart-tip" hidden></div>';
  const tip = $('.chart-tip', host);
  host.querySelectorAll('rect.hit').forEach(rect => {
    rect.addEventListener('mousemove', e => {
      const d = series[Number(rect.dataset.i)];
      tip.innerHTML = `<b>${esc(d.date)}</b> · ${esc(tf('{n} scan(s)', { n: d.total }))}` + order.filter(k => d[k]).map(k => `<div><i class="sev-dot ${k}"></i>${esc(t(RISK_LABEL[k]))}: ${d[k]}</div>`).join('');
      tip.hidden = false;
      const box = host.getBoundingClientRect();
      tip.style.left = `${Math.min(e.clientX - box.left + 12, box.width - 170)}px`;
      tip.style.top = `${e.clientY - box.top - 10}px`;
    });
    rect.addEventListener('mouseleave', () => { tip.hidden = true; });
  });
}

function renderRecent(items) {
  const host = $('#recent-events');
  if (!items.length) { host.innerHTML = '<li class="chart-empty">No analyses recorded yet.</li>'; return; }
  host.innerHTML = items.map(i => `<li class="event" data-action="open-scan" data-id="${esc(i.id)}" tabindex="0" role="button">
    <span class="type-tag">${icon(MODULE_ICON[i.scan_type] || 'i-shield')} ${esc(MODULE_LABEL[i.scan_type] || i.scan_type)}</span>
    <span class="event-main"><b data-i18n-skip>${esc(i.input_data || '-')}</b><span>${esc(te(i.headline) || t(i.analysis_status === 'degraded' ? 'degraded analysis' : 'no indicators'))} · ${esc(fmtTime(i.created_at))}</span></span>
    ${riskBadge(i.risk_level)}</li>`).join('');
}

function confusionMatrix(cm) {
  const cell = (label, value, cls) => `<div class="cell ${cm ? cls : 'empty'}"><b>${label}</b><strong>${cm ? esc(fmtInt(value)) : '-'}</strong></div>`;
  return `<div class="cm" role="table" aria-label="Confusion matrix">
    <div></div><div class="axis">Predicted malicious</div><div class="axis">Predicted benign</div>
    <div class="axis">Actual malicious</div>${cell('TP', cm?.tp, 'good')}${cell('FN', cm?.fn, 'bad')}
    <div class="axis">Actual benign</div>${cell('FP', cm?.fp, 'bad')}${cell('TN', cm?.tn, 'good')}</div>`;
}
/* ─────────────── Map: real layers + labelled simulation ─────────────── */
const VERDICT_COLOR = { malicious: '#ff4d5e', suspicious: '#ffb020', harmless: '#2fe08a' };
// Simulation only: attack types and relative frequency (synthetic, not measured). The whole simulation is drawn
// in one muted ivory, the colour of the authority's name; the labels tell the types apart.
const SIM_COLOR = '#d8cfb9';
const ATTACK_TYPES = [
  { key: 'Phishing', weight: 26, sev: ['medium', 'high'] },
  { key: 'Malware delivery', weight: 17, sev: ['high', 'critical'] },
  { key: 'Ransomware', weight: 6, sev: ['critical'] },
  { key: 'Brute force', weight: 16, sev: ['low', 'medium'] },
  { key: 'DDoS', weight: 10, sev: ['medium', 'high'] },
  { key: 'Botnet C2', weight: 9, sev: ['high'] },
  { key: 'Exploit attempt', weight: 10, sev: ['high', 'critical'] },
  { key: 'Port scan', weight: 6, sev: ['low'] },
];
const SEV_CLASS = { low: 'low', medium: 'medium', high: 'high', critical: 'high' };
const reducedMotion = () => window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

async function loadCountryStats() {
  if (!state.countryStats) {
    try { state.countryStats = await (await fetch('/static/assets/geo/country_stats.json')).json(); }
    catch (_) { state.countryStats = { countries: {}, sources: {} }; }
  }
  return state.countryStats;
}
async function loadFeeds() { if (!state.feeds) state.feeds = await api('/threat-intel/feeds'); return state.feeds; }
const statsFor = code => state.countryStats?.countries?.[code] || null;
const feedFor = code => state.feeds?.countries?.[code] || null;
const featureFor = code => state.featureByCode?.[code] || null;
function geoFor(code) { return (state.geo?.countries || []).find(c => c.country_code === code); }
function countryName(p) { return (state.lang !== 'en' && p.name_ru) || p.name; }  // Tajik uses the Russian names
const nameOf = code => { const f = featureFor(code); return f ? countryName(f.properties) : code; };
// Compact English names for charts and tables (tooltips and the country panel keep the full name).
const SHORT_NAMES = { US: 'United States', CN: 'China', KR: 'South Korea', KP: 'North Korea', CD: 'DR Congo', CG: 'Congo',
  AE: 'UAE', BA: 'Bosnia & Herzegovina', CF: 'Central African Rep.', DO: 'Dominican Rep.', TW: 'Taiwan' };
const shortName = code => (state.lang === 'en' && SHORT_NAMES[code]) || nameOf(code);

async function initMap() {
  if (state.map || !window.L) { if (!window.L) $('#map-side').innerHTML = '<div class="map-side-empty"><strong>Map library failed to load</strong></div>'; return; }
  const map = L.map('threat-map', { minZoom: 1.4, maxZoom: 7, zoomSnap: 0.25, worldCopyJump: false, scrollWheelZoom: false,
    maxBounds: [[-75, -220], [88, 220]], maxBoundsViscosity: 0.8, attributionControl: true, preferCanvas: false });
  map.attributionControl.setPrefix('<a href="https://leafletjs.com" target="_blank" rel="noopener noreferrer">Leaflet</a>');
  map.attributionControl.addAttribution('Boundaries: <a href="https://www.naturalearthdata.com/" target="_blank" rel="noopener noreferrer">Natural Earth</a> · Population: <a href="https://data.worldbank.org/" target="_blank" rel="noopener noreferrer">World Bank</a> · IP geolocation by <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">DB-IP</a>');
  map.on('click', () => map.scrollWheelZoom.enable());
  map.on('mouseout', () => map.scrollWheelZoom.disable());
  state.map = map;
  resetMap(false);
  try {
    const geo = await (await fetch('/static/assets/geo/countries-50m.geojson')).json();
    state.geoFeatures = geo.features;
    state.featureByCode = {};
    for (const f of geo.features) if (f.properties.iso_a2 && !state.featureByCode[f.properties.iso_a2]) state.featureByCode[f.properties.iso_a2] = f;
    state.countryLayer = L.geoJSON(geo, {
      renderer: L.canvas({ padding: 0.3 }),
      style: feature => countryStyle(feature),
      onEachFeature: (feature, layer) => {
        layer.on('mouseover', () => { layer.setStyle({ weight: 1.6, color: '#5ef2c2', fillOpacity: Math.max(0.55, countryStyle(feature).fillOpacity) }); });
        layer.on('mouseout', () => state.countryLayer.resetStyle(layer));
        layer.on('click', () => { map.fitBounds(layer.getBounds(), { padding: [30, 30], maxZoom: 5, animate: true }); selectCountry(feature.properties.iso_a2 || feature.properties.name); });
        layer.bindTooltip(() => tooltipFor(feature), { sticky: true, className: 'map-tip', direction: 'top' });
      },
    }).addTo(map);
    state.layers = { dshield: L.layerGroup().addTo(map), lookups: L.layerGroup().addTo(map), simulation: L.layerGroup().addTo(map) };
  } catch (_) {
    $('#map-side').innerHTML = '<div class="map-side-empty"><strong>Country boundaries could not be loaded</strong><span>The bundled file frontend/assets/geo/countries-50m.geojson is missing or unreadable.</span></div>';
  }
  setTimeout(() => map.invalidateSize(), 120);
  window.addEventListener('resize', () => map.invalidateSize());
}
function resetMap(animate = true) { if (state.map) state.map.setView([28, 20], 1.7, { animate }); }
const layerOn = name => { const box = $(`.layer-bar input[data-layer="${name}"]`); return !box || box.checked; };

function countryStyle(feature) {
  const code = feature.properties.iso_a2;
  const f = feedFor(code), g = geoFor(code);
  const style = { color: '#1f3346', weight: 0.6, fillColor: '#0d1a27', fillOpacity: 0.92 };
  if (layerOn('spamhaus') && f?.criminal_asns) {
    // Graded from the base land colour towards magenta (log scale), so a single listed network is a tint, not a block.
    const t = 0.18 + 0.82 * Math.min(1, Math.log10(1 + f.criminal_asns) / Math.log10(60));
    const mix = (a, b) => Math.round(a + (b - a) * t);
    Object.assign(style, { fillColor: `rgb(${mix(13, 178)}, ${mix(26, 36)}, ${mix(39, 118)})`, color: '#5a2448' });
  }
  if (layerOn('lookups') && g && VERDICT_COLOR[g.max_verdict]) Object.assign(style, { color: VERDICT_COLOR[g.max_verdict], weight: 1.4 });
  return style;
}
function tooltipFor(feature) {
  const p = feature.properties, s = statsFor(p.iso_a2), f = feedFor(p.iso_a2), g = geoFor(p.iso_a2);
  const lines = [`<b>${esc(countryName(p))}</b>`];
  if (s?.population) lines.push(esc(tf('Population {n} ({year})', { n: fmtInt(s.population), year: s.population_year })));
  if (f?.attacks) lines.push(`<span class="t-high">${esc(tf('DShield: {sources} attack source(s), {attacks} attacks', { sources: fmtInt(f.attack_sources), attacks: fmtInt(f.attacks) }))}</span>`);
  if (f?.criminal_asns) lines.push(`<span class="t-violet">${esc(tf('Spamhaus: {n} criminal network(s)', { n: f.criminal_asns }))}</span>`);
  if (g) lines.push(esc(tf('Your lookups: {n} · max {verdict}', { n: g.observations, verdict: t(g.max_verdict) })));
  return lines.join('<br>');
}
async function loadGeo() {
  if (!state.map || !state.countryLayer) return;
  if (!state.geo) state.geo = await api('/threat-intel/geo');
}
function renderMapLayers() {
  if (!state.map || !state.countryLayer) return;
  state.countryLayer.setStyle(countryStyle);
  const { dshield, lookups } = state.layers;
  dshield.clearLayers(); lookups.clearLayers();
  const feedCountries = Object.entries(state.feeds?.countries || {});
  const maxAttacks = Math.max(1, ...feedCountries.map(([, v]) => v.attacks || 0));
  if (layerOn('dshield')) {
    for (const [code, v] of feedCountries) {
      const feature = featureFor(code);
      if (!feature || !v.attacks) continue;
      const radius = 5 + 22 * Math.sqrt(v.attacks / maxAttacks);
      L.circleMarker(feature.properties.label, { radius: radius + 7, color: '#ff4d5e', weight: 1.2, fillOpacity: 0, className: 'pulse', interactive: false }).addTo(dshield);
      L.circleMarker(feature.properties.label, { radius, color: '#ff8a95', weight: 1.5, fillColor: '#ff2e3f', fillOpacity: 0.55, className: 'src-marker' })
        .bindTooltip(`<b>${esc(countryName(feature.properties))}</b><br>${esc(tf('{n} DShield attack source(s)', { n: fmtInt(v.attack_sources) }))}<br>${esc(tf('{n} attacks reported', { n: fmtInt(v.attacks) }))}`, { className: 'map-tip' })
        .on('click', () => selectCountry(code)).addTo(dshield);
    }
  }
  if (layerOn('lookups')) {
    const countries = state.geo?.countries || [];
    const maxObs = Math.max(1, ...countries.map(c => c.observations));
    for (const c of countries) {
      const feature = featureFor(c.country_code);
      if (!feature) continue;
      L.circleMarker(feature.properties.label, { radius: 4 + 10 * Math.sqrt(c.observations / maxObs), color: '#e6fff6', weight: 2,
        fillColor: VERDICT_COLOR[c.max_verdict] || '#8b98a8', fillOpacity: 0.95 })
        .bindTooltip(`<b>${esc(countryName(feature.properties))}</b><br>${esc(tf('Your lookups: {n} observation(s), max {verdict}', { n: c.observations, verdict: t(c.max_verdict) }))}`, { className: 'map-tip' })
        .on('click', () => selectCountry(c.country_code)).addTo(lookups);
    }
  }
  const located = feedCountries.filter(([, v]) => v.attacks || v.criminal_asns).length;
  $('#map-empty').hidden = located > 0;
  $('#map-basis').textContent = located ? tf('REAL FEEDS · {n} COUNTRIES', { n: located }) : t('GEOGRAPHY');
  $('#sim-watermark').hidden = !layerOn('simulation');
  computeSimWeights();
}

/* Country profile */
async function selectCountry(codeOrName, fetchObs = true) {
  state.selectedCountry = codeOrName;
  const feature = featureFor(codeOrName) || state.geoFeatures?.find(f => f.properties.name === codeOrName);
  if (!feature) return;
  const p = feature.properties, code = p.iso_a2, s = statsFor(code), f = feedFor(code), g = code ? geoFor(code) : null;
  const src = state.countryStats?.sources || {};
  const asns = ((state.feeds?.sources?.spamhaus_asndrop?.summary?.entries) || []).filter(e => e.country === code).slice(0, 6);
  const simFrom = state.sim.events.filter(e => e.origin === code).length, simTo = state.sim.events.filter(e => e.target === code).length;
  const here = myLoc.feature === feature && layerOn('location') ? `<span class="me-badge">${esc(t('You are here'))}</span>` : '';
  $('#map-side').innerHTML = `<div class="country-name">${esc(countryName(p))}${here}</div><div class="country-codes">${esc([code, p.iso_a3].filter(Boolean).join(' · ') || 'no ISO code')}</div>
    <div class="side-section"><h3>Country</h3>${s ? kvTable([['Capital', s.capital], ['Region', t(s.region_wb || p.subregion)], ['Income level', t(s.income_level)],
      ['Population', s.population ? `${fmtInt(s.population)} (${s.population_year})` : null],
      ['Internet users', s.internet_users_pct != null ? tf('{pct}% of population ({year})', { pct: s.internet_users_pct, year: s.internet_users_year }) : null]])
      + `<p class="muted small">${esc(tf('Source: {provider} ({indicator}; updated {date}).', { provider: src.population?.provider || 'World Bank', indicator: src.population?.indicator || 'SP.POP.TOTL', date: src.population?.last_updated || '-' }))}</p>`
      : `${kvTable([['Continent', t(p.continent)], ['Subregion', t(p.subregion)]])}<p class="muted small">No World Bank figures for this territory.</p>`}</div>
    <div class="side-section"><h3>Threat feeds <span class="real-badge">REAL</span></h3>${f ? kvTable([['DShield attack sources', f.attack_sources], ['Attacks reported by DShield', f.attacks != null ? fmtInt(f.attacks) : null],
      ['Spamhaus criminal networks', f.criminal_asns]]) : '<p class="muted small">This country does not appear in the current DShield top-500 or Spamhaus ASN-DROP lists.</p>'}
      ${asns.length ? `<ul class="asn-list">${asns.map(a => `<li><b class="mono">AS${esc(a.asn)}</b> ${esc(a.name)}</li>`).join('')}</ul>` : ''}</div>
    <div class="side-section"><h3>Simulation <span class="sim-badge">SIMULATED</span></h3><p class="small">${esc(tf('{from} simulated event(s) from here · {to} towards here since the page opened.', { from: simFrom, to: simTo }))}</p></div>
    <div class="side-section"><h3>Your intelligence observations</h3>${g ? `${kvTable([['Observations', g.observations], ['Distinct indicators', g.indicators],
      ['Malicious / suspicious / harmless', `${g.malicious} / ${g.suspicious} / ${g.harmless}`], ['Providers', (g.providers || []).join(', ')], ['Last seen', fmtTime(g.last_seen)]])}
      <ul class="obs-list" id="obs-list"><li class="muted">Loading…</li></ul>`
      : '<p class="muted small">No provider has attributed any indicator you looked up to this country.</p>'}</div>`;
  if (g && fetchObs && code) {
    try {
      const obs = await api(`/threat-intel/observations?country=${encodeURIComponent(code)}&limit=20`);
      const list = $('#obs-list');
      if (list) list.innerHTML = obs.map(o => `<li data-action="open-scan" data-id="${esc(o.scan_id)}" tabindex="0" role="button">
        <b class="mono">${esc(o.indicator)}</b><br><span class="muted">${esc(o.provider)} · ${esc(t(o.verdict))}${o.malicious_count != null ? ` · ${esc(tf('{n} malicious', { n: o.malicious_count }))}` : ''} · ${esc(fmtTime(o.created_at))}</span></li>`).join('') || '<li class="muted">None</li>';
    } catch (err) { toast(te(err.message), 'error'); }
  }
}

/* ─────────────── Attack simulation (synthetic, always labelled) ─────────────── */
// Every country with at least a million internet users (World Bank) can be a source and a target,
// so the stream is as random as possible and no country is singled out as the one under attack.
const SIM_MIN_ONLINE = 1e6;
function onlineUsers(code) {
  const s = statsFor(code);
  return s?.population && s?.internet_users_pct ? s.population * s.internet_users_pct / 100 : 0;
}
function computeSimWeights() {
  const pool = Object.keys(state.featureByCode || {}).filter(code => onlineUsers(code) >= SIM_MIN_ONLINE);
  // Origins: the same base share for every country, plus a small square-root-damped extra for the
  // sources in the real DShield feed, so they appear a little more often without dominating.
  const maxAttacks = Math.max(1, ...pool.map(code => feedFor(code)?.attacks || 0));
  state.sim.weights = pool.map(code => [code, 0.5 + 3 * Math.sqrt((feedFor(code)?.attacks || 0) / maxAttacks)]);
  state.sim.weightTotal = state.sim.weights.reduce((t, [, w]) => t + w, 0);
  // Targets: any country in the pool, drawn uniformly at random for every attack.
  state.sim.targets = pool;
  const note = $('#sim-targets');
  if (note) note.title = tf('Each simulated attack picks its target at random from the {n} countries with at least 1 million internet users (World Bank).', { n: pool.length });
}
function pickWeighted(list, total) {
  let r = Math.random() * total;
  for (const item of list) { r -= item[1]; if (r <= 0) return item[0]; }
  return list[list.length - 1]?.[0];
}
function arcPoints(a, b, steps = 28) {
  const [lat1, lng1] = a, [lat2, lng2] = b;
  const mid = [(lat1 + lat2) / 2, (lng1 + lng2) / 2];
  const dx = lng2 - lng1, dy = lat2 - lat1, dist = Math.sqrt(dx * dx + dy * dy) || 1;
  const bend = Math.min(28, dist * 0.32);
  const ctrl = [mid[0] + (dx / dist) * bend, mid[1] - (dy / dist) * bend];
  const pts = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps, u = 1 - t;
    pts.push([u * u * lat1 + 2 * u * t * ctrl[0] + t * t * lat2, u * u * lng1 + 2 * u * t * ctrl[1] + t * t * lng2]);
  }
  return pts;
}
function simTick() {
  if (!state.sim.running || state.section !== 'dashboard' || document.hidden || !state.map || !state.sim.weights?.length) return;
  const origin = pickWeighted(state.sim.weights, state.sim.weightTotal);
  const pool = (state.sim.targets || []).filter(code => code !== origin);
  const target = pool[Math.floor(Math.random() * pool.length)];
  const fo = featureFor(origin), ft = featureFor(target);
  if (!fo || !ft || origin === target) return;
  const type = pickWeighted(ATTACK_TYPES.map(t => [t, t.weight]), ATTACK_TYPES.reduce((s, t) => s + t.weight, 0));
  const severity = type.sev[Math.floor(Math.random() * type.sev.length)];
  const cve = type.key === 'Exploit attempt' ? (state.feeds?.sources?.cisa_kev?.summary?.latest || [])[Math.floor(Math.random() * 12)]?.cve : null;
  const event = { at: new Date(), origin, target, type: type.key, severity, cve };
  state.sim.events.unshift(event);
  state.sim.events.length = Math.min(state.sim.events.length, 400);
  state.sim.total += 1;
  state.sim.byType[type.key] = (state.sim.byType[type.key] || 0) + 1;
  if (severity === 'critical') state.sim.critical += 1;
  if (layerOn('simulation')) drawArc(fo.properties.label, ft.properties.label, SIM_COLOR, severity);
  renderSimPanels();
}
function drawArc(from, to, color, severity) {
  const group = state.layers.simulation, still = reducedMotion(), points = arcPoints(from, to);
  const glow = L.polyline(points, { color, weight: severity === 'critical' ? 8 : 6, opacity: 0.2, interactive: false,
    className: still ? 'sim-glow still' : 'sim-glow' }).addTo(group);
  const line = L.polyline(points, { color, weight: severity === 'critical' ? 2.6 : 1.8, opacity: 0.95, interactive: false,
    className: still ? 'sim-arc still' : 'sim-arc' }).addTo(group);
  const hit = L.circleMarker(to, { radius: 4, color, weight: 2, fillColor: color, fillOpacity: 0.9, interactive: false, className: 'sim-hit' }).addTo(group);
  const src = L.circleMarker(from, { radius: 2.5, color, weight: 1, fillColor: color, fillOpacity: 0.8, interactive: false }).addTo(group);
  setTimeout(() => { for (const layer of [glow, line, hit, src]) group.removeLayer(layer); }, still ? 1800 : 2600);
}
function renderSimPanels() {
  const minutes = Math.max(1 / 60, (Date.now() - state.sim.startedAt) / 60000);
  $('#sim-total').textContent = fmtInt(state.sim.total);
  $('#sim-rate').textContent = fmtInt(Math.round(state.sim.total / minutes));
  $('#sim-critical').textContent = fmtInt(state.sim.critical);
  const types = ATTACK_TYPES.map(t => ({ label: t.key, value: state.sim.byType[t.key] || 0, color: 'var(--sim-bar)' }));
  hbars('#sim-types', types, state.sim.total, 'Waiting for simulated events…');
  $('#sim-feed').innerHTML = state.sim.events.slice(0, 9).map((e, i) => `<tr class="feed-row${i ? '' : ' new'}">
    <td class="mono muted">${esc(e.at.toLocaleTimeString(locale()))}</td><td>${esc(shortName(e.origin))}</td><td>${esc(shortName(e.target))}</td>
    <td>${esc(e.type)}${e.cve ? ` <small class="mono muted">${esc(e.cve)}</small>` : ''}</td>
    <td><span class="risk-badge ${SEV_CLASS[e.severity]}">${esc(e.severity)}</span></td></tr>`).join('');
}
function startSimulation() {
  if (state.sim.timer || !state.sim.running) return;
  state.sim.timer = setInterval(simTick, reducedMotion() ? 2500 : 1000);
}
function stopSimulation() { clearInterval(state.sim.timer); state.sim.timer = null; }

/* ─────────────── Your location (browser geolocation, live; it never leaves this browser) ─────────────── */
const LOCATION_PREF = 'cs-location';
const myLoc = { watchId: null, group: null, feature: null, fix: null, status: 'off' };
function locationPreferred() { try { return localStorage.getItem(LOCATION_PREF) !== 'off'; } catch (_) { return true; } }
function rememberLocation(on) { try { localStorage.setItem(LOCATION_PREF, on ? 'on' : 'off'); } catch (_) { /* storage unavailable */ } }
function ringContains(ring, x, y) {
  let inside = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const [xi, yi] = ring[i], [xj, yj] = ring[j];
    if ((yi > y) !== (yj > y) && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}
const featureBoxes = new WeakMap();
function featureBox(f) {
  let box = featureBoxes.get(f);
  if (!box) {
    box = [180, 90, -180, -90];
    const polys = f.geometry.type === 'Polygon' ? [f.geometry.coordinates] : f.geometry.coordinates;
    for (const poly of polys) for (const [x, y] of poly[0]) {
      box = [Math.min(box[0], x), Math.min(box[1], y), Math.max(box[2], x), Math.max(box[3], y)];
    }
    featureBoxes.set(f, box);
  }
  return box;
}
// The country that contains a point (lat, lng), from the bundled Natural Earth borders.
function countryAt(lat, lng) {
  for (const f of state.geoFeatures || []) {
    const g = f.geometry;
    if (!g || (g.type !== 'Polygon' && g.type !== 'MultiPolygon')) continue;
    const [minX, minY, maxX, maxY] = featureBox(f);
    if (lng < minX || lng > maxX || lat < minY || lat > maxY) continue;
    const polys = g.type === 'Polygon' ? [g.coordinates] : g.coordinates;
    if (polys.some(poly => ringContains(poly[0], lng, lat) && !poly.slice(1).some(hole => ringContains(hole, lng, lat)))) return f;
  }
  return null;
}
const fmtAccuracy = m => (m < 1000 ? tf('±{n} m', { n: Math.round(m) }) : tf('±{n} km', { n: (m / 1000).toFixed(m < 10000 ? 1 : 0) }));
const myPlace = () => (myLoc.feature ? countryName(myLoc.feature.properties) : t('outside any country border'));
const LOCATION_MESSAGES = {
  waiting: 'Finding your location… allow access if the browser asks.',
  denied: 'Location access is blocked for this site. Allow it in the browser address bar, then switch My location off and on.',
  unavailable: 'Your location is unavailable. Turn on location services in Windows settings.',
  unsupported: 'This browser cannot share its location.',
};
function renderLocationStatus() {
  const pill = $('#me-status');
  if (!pill) return;
  pill.hidden = !layerOn('location');
  if (pill.hidden) return;
  const live = myLoc.status === 'live' && myLoc.fix;
  pill.className = `me-status ${live ? 'live' : myLoc.status}`;
  const text = live ? tf('You are in {place} · live · {accuracy}', { place: myPlace(), accuracy: fmtAccuracy(myLoc.fix.accuracy) })
    : t(LOCATION_MESSAGES[myLoc.status] || LOCATION_MESSAGES.waiting);
  pill.innerHTML = `<i class="me-beat"></i><span>${esc(text)}</span>`;
  pill.title = live ? tf('Updated {time}. Your location is shown only in this browser; Cyber Resilience Authority does not store or send it.', { time: myLoc.fix.time.toLocaleTimeString(locale()) })
    : t('Your location is shown only in this browser; Cyber Resilience Authority does not store or send it.');
}
function drawMyLocation() {
  if (!state.map) return;
  if (!myLoc.group) myLoc.group = L.layerGroup().addTo(state.map);
  myLoc.group.clearLayers();
  if (!layerOn('location') || !myLoc.fix) return;
  const { lat, lng, accuracy } = myLoc.fix;
  if (myLoc.feature) {
    L.geoJSON(myLoc.feature, { interactive: false, style: { color: '#5ef2c2', weight: 2.2, opacity: 0.95, fillColor: '#5ef2c2', fillOpacity: 0.16, className: 'me-country' } }).addTo(myLoc.group);
  }
  if (accuracy && accuracy < 200000) {
    L.circle([lat, lng], { radius: accuracy, color: '#5ef2c2', weight: 1, opacity: 0.45, fillColor: '#5ef2c2', fillOpacity: 0.06, interactive: false }).addTo(myLoc.group);
  }
  L.circleMarker([lat, lng], { radius: 16, color: '#5ef2c2', weight: 2, fillOpacity: 0, interactive: false, className: 'me-pulse' }).addTo(myLoc.group);
  L.circleMarker([lat, lng], { radius: 6, color: '#e6fff6', weight: 2.5, fillColor: '#5ef2c2', fillOpacity: 1, className: 'me-dot' })
    .bindTooltip(() => `<b>${esc(t('You are here'))}</b><br>${esc(myPlace())}<br>${esc(tf('Accuracy {accuracy} · updated {time}', {
      accuracy: fmtAccuracy(myLoc.fix.accuracy), time: myLoc.fix.time.toLocaleTimeString(locale()) }))}`, { className: 'map-tip', direction: 'top' })
    .on('click', showMyLocation).addTo(myLoc.group);
}
function showMyLocation() {
  if (!state.map || !myLoc.fix) return;
  state.map.setView([myLoc.fix.lat, myLoc.fix.lng], Math.max(state.map.getZoom(), 4.5), { animate: true });
  if (myLoc.feature) selectCountry(myLoc.feature.properties.iso_a2 || myLoc.feature.properties.name);
}
function onPosition(position) {
  const { latitude: lat, longitude: lng, accuracy } = position.coords;
  const moved = !myLoc.fix || Math.abs(myLoc.fix.lat - lat) + Math.abs(myLoc.fix.lng - lng) > 0.0005;
  myLoc.fix = { lat, lng, accuracy, time: new Date(position.timestamp || Date.now()) };
  if (moved || !myLoc.feature) myLoc.feature = countryAt(lat, lng);
  myLoc.status = 'live';
  drawMyLocation();
  renderLocationStatus();
  if (state.selectedCountry && myLoc.feature && state.selectedCountry === myLoc.feature.properties.iso_a2) selectCountry(state.selectedCountry, false);
}
function onPositionError(error) {
  // 1 = permission denied, 2 = position unavailable, 3 = timeout (the watch keeps trying).
  myLoc.status = error.code === 1 ? 'denied' : error.code === 2 ? 'unavailable' : (myLoc.fix ? 'live' : 'waiting');
  if (error.code === 1) stopLocation(false);
  renderLocationStatus();
}
function startLocation() {
  if (!state.map || myLoc.watchId !== null) return;
  if (!navigator.geolocation) { myLoc.status = 'unsupported'; renderLocationStatus(); return; }
  myLoc.status = myLoc.fix ? 'live' : 'waiting';
  renderLocationStatus();
  myLoc.watchId = navigator.geolocation.watchPosition(onPosition, onPositionError, { enableHighAccuracy: true, maximumAge: 30000, timeout: 30000 });
}
function stopLocation(clear = true) {
  if (myLoc.watchId !== null) navigator.geolocation.clearWatch(myLoc.watchId);
  myLoc.watchId = null;
  if (clear) { myLoc.status = 'off'; if (myLoc.group) myLoc.group.clearLayers(); }
}

/* ─────────────── Real feeds (DShield, Spamhaus, CISA KEV) ─────────────── */
function feedDate(source) {
  if (!source || source.status !== 'completed') return t('not loaded');
  return tf(source.origin === 'bundled snapshot' ? 'snapshot {date}' : 'updated {date}', { date: new Date(source.fetched_at).toLocaleDateString(locale()) });
}
function renderFeeds() {
  const f = state.feeds;
  if (!f) return;
  const ds = f.sources?.dshield, sp = f.sources?.spamhaus_asndrop, kev = f.sources?.cisa_kev;
  $('#dshield-date').textContent = `DShield · ${feedDate(ds)}`;
  $('#spamhaus-date').textContent = `Spamhaus · ${feedDate(sp)}`;
  $('#kev-date').textContent = `CISA KEV · ${feedDate(kev)}`;
  const dsum = ds?.summary;
  if (dsum) {
    const rows = Object.entries(dsum.countries || {}).map(([code, v]) => ({ label: shortName(code), value: v.attacks, color: 'var(--high)' }))
      .sort((a, b) => b.value - a.value).slice(0, 7);
    hbars('#dshield-countries', rows, dsum.total_attacks || 1, 'No data');
    $('#dshield-ips').innerHTML = (dsum.top || []).slice(0, 8).map(r => `<tr><td class="mono">${esc(r.ip)}</td><td>${esc(r.country ? shortName(r.country) : '-')}</td>
      <td>${esc(fmtInt(r.attacks))}</td><td class="muted nowrap">${esc(r.last_seen || '-')}</td></tr>`).join('');
    $('#dshield-basis').textContent = `${t(dsum.basis)} ${t(dsum.geolocation)}.`;
  }
  const ssum = sp?.summary;
  if (ssum) {
    const rows = Object.entries(ssum.countries || {}).map(([code, v]) => ({ label: shortName(code), value: v.asns, color: 'var(--violet)' }))
      .sort((a, b) => b.value - a.value).slice(0, 8);
    hbars('#spamhaus-countries', rows, ssum.records || 1, 'No data');
    $('#spamhaus-basis').textContent = `${tf('{n} listed networks.', { n: ssum.records })} ${t(ssum.basis)}`;
  }
  const ksum = kev?.summary;
  if (ksum) {
    $('#kev-stats').innerHTML = `<div class="sim-stat"><span>Catalogued</span><strong>${esc(fmtInt(ksum.records))}</strong></div>
      <div class="sim-stat"><span>Added (30 days)</span><strong class="t-medium">${esc(fmtInt(ksum.added_last_30_days))}</strong></div>
      <div class="sim-stat"><span>Used by ransomware</span><strong class="t-high">${esc(fmtInt(ksum.ransomware_known))}</strong></div>`;
    $('#kev-list').innerHTML = (ksum.latest || []).slice(0, 7).map(v => `<li><div><b class="mono">${esc(v.cve)}</b> ${String(v.ransomware).toLowerCase() === 'known' ? '<span class="risk-badge high">ransomware</span>' : ''}</div>
      <span>${esc(v.vendor)} ${esc(v.product)}</span><small class="muted">${esc(tf('added {date}', { date: v.added }))} · ${esc(v.name)}</small></li>`).join('');
  }
}

/* ─────────────── Live host monitor (real, psutil) ─────────────── */
const fmtGB = bytes => `${(bytes / 1073741824).toFixed(1)} GB`;
function fmtUptime(seconds) {
  const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600), m = Math.floor((seconds % 3600) / 60);
  return d ? tf('{d}d {h}h', { d, h }) : h ? tf('{h}h {m}m', { h, m }) : tf('{m}m', { m });
}
async function pollHost() {
  try {
    const h = await api('/system/live');
    const chip = $('#chip-host');
    chip.className = `status-chip ${h.resource_pressure === 'high' ? 'off' : h.resource_pressure === 'elevated' ? 'warn' : 'ok'}`;
    $('span', chip).textContent = tf('Host · CPU {cpu}% · RAM {ram}% · up {uptime}', { cpu: Math.round(h.cpu_percent), ram: Math.round(h.memory.percent), uptime: fmtUptime(h.uptime_seconds) });
    const panel = $('#host-panel');
    if (!panel) return;
    const net = h.network ? tf('{sent} sent · {received} received', { sent: fmtGB(h.network.bytes_sent), received: fmtGB(h.network.bytes_recv) }) : null;
    panel.innerHTML = `<div class="host-layout">
      <div class="host-gauges">${gauge(h.cpu_percent / 100, 'CPU')}${gauge(h.memory.percent / 100, 'Memory')}${h.disk ? gauge(h.disk.percent / 100, 'Disk') : ''}</div>
      <div class="host-stats">${kvTable([['Memory in use', tf('{used} of {total} GB', { used: h.memory.used_gb, total: h.memory.total_gb })], ['CPU cores', h.cpu_count],
        ['Running processes', fmtInt(h.process_count)], ['Uptime', fmtUptime(h.uptime_seconds)], ['Network since start-up', net],
        ['Resource pressure', t({ normal: 'Normal', elevated: 'Elevated', high: 'High' }[h.resource_pressure] || h.resource_pressure)]])}</div>
      <div class="host-procs"><h3>Largest programs in memory</h3><div class="table-wrap"><table class="data-table"><thead><tr><th>Program</th>
        <th title="Process ID: the number the operating system gives each running program">Process ID</th><th>Memory</th></tr></thead><tbody>
      ${(h.top_processes || []).slice(0, 6).map(p => `<tr><td>${esc(p.name)}</td><td class="mono muted">${esc(p.pid)}</td><td>${esc(p.rss_mb)} MB</td></tr>`).join('')}</tbody></table></div></div>
      </div>
      <p class="muted small">${esc(h.data_basis)}</p>`;
  } catch (err) {
    const panel = $('#host-panel');
    if (panel) panel.innerHTML = `<p class="muted small">${esc(te(err.message))}</p>`;
    $('span', $('#chip-host')).textContent = 'Host monitor unavailable';
    setHostPolling(false);
    state.hostUnavailable = true;
  }
}
function setHostPolling(on) {
  clearInterval(state.hostTimer); state.hostTimer = null;
  if (on && !state.hostUnavailable) { pollHost(); state.hostTimer = setInterval(() => { if (!document.hidden) pollHost(); }, 5000); }
}

/* ─────────────── AI model statistics ─────────────── */
async function loadMLModels() { if (!state.mlModels) state.mlModels = await api('/ml/models'); return state.mlModels; }
function renderMLOverview(data) {
  const host = $('#ml-overview');
  if (!host) return;
  host.innerHTML = (data.models || []).map(m => {
    const r = m.reported_metrics || {};
    const ok = m.status?.available;
    return `<div class="ml-card ${ok ? '' : 'off'}" data-nav="models" role="button" tabindex="0">
      <div class="ml-card-head">${icon({ phishguard: 'i-link', textshield: 'i-mail', deepeye: 'i-face', memguard: 'i-chip' }[m.id] || 'i-ai')}<b>${esc(m.name)}</b>
        <span class="cap-tag ${ok ? 'on' : 'off'}">${ok ? 'active' : 'not active'}</span></div>
      <strong class="ml-acc">${r.accuracy != null ? esc(pctMetric(r.accuracy)) : '-'}</strong><span class="muted small">${esc(tf('Colab test accuracy · F1 {f1}', { f1: r.f1 != null ? r.f1.toFixed(2) : '-' }))}</span></div>`;
  }).join('');
}
function cmFromCard(r) {
  return r?.confusion_matrix && ['tp', 'fp', 'fn', 'tn'].every(k => Number.isInteger(r.confusion_matrix[k])) ? r.confusion_matrix : null;
}
function colabButton(url, caption) {
  return `<a class="btn btn-colab" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="Open the Google Colab notebook (new tab)">${icon('i-notebook')}
    <span class="colab-text"><b>${esc(t('Open in Colab'))}</b><small>${esc(t(caption))}</small></span>${icon('i-external', 'ico ext')}</a>`;
}
function inactiveNotice(m, st) {
  const why = m.id === 'textshield'
    ? 'TextShield needs three optional extras that are not part of this build: PyTorch, sentence-transformers and its trained weights file (NLP.pth). Email analysis still works; it just runs without this one model.'
    : 'This model cannot run on this computer right now; the module it belongs to says what was skipped.';
  return `<div class="model-inactive"><b>Not active in this build.</b> ${esc(why)}<small>${esc(tf('Technical detail: {reason}', { reason: te(st.reason) || t('unavailable') }))}</small></div>`;
}
async function renderModelsSection() {
  const host = $('#models-list');
  let data;
  try { data = await loadMLModels(); } catch (err) { host.innerHTML = `<p class="muted">${esc(te(err.message))}</p>`; return; }
  host.innerHTML = (data.models || []).map(m => {
    const r = m.reported_metrics || {}, st = m.status || {}, cm = cmFromCard(r);
    const perClass = Object.entries(r.per_class || {}).map(([cls, v]) => `<tr><td>${esc(t(cls))}</td><td>${esc(v.precision)}</td><td>${esc(v.recall)}</td><td>${esc(v.f1)}</td><td>${esc(fmtInt(v.support))}</td></tr>`).join('');
    const imp = m.feature_importance || [];
    const maxImp = Math.max(...imp.map(i => i.share), 1e-6);
    return `<article class="panel model-card glow-panel">
      <div class="model-head">${icon({ phishguard: 'i-link', textshield: 'i-mail', deepeye: 'i-face', memguard: 'i-chip' }[m.id] || 'i-ai', 'ico big')}
        <div><h2>${esc(m.name)} <span class="cap-tag ${st.available ? 'on' : 'off'}">${st.available ? 'active' : 'not active'}</span></h2>
        <p class="muted">${esc(t(m.task))} · ${esc(t(m.architecture))}</p></div></div>
      ${st.available ? '' : inactiveNotice(m, st)}
      <div class="model-body">
        <div>
          <div class="metric-list big">${['accuracy', 'f1', 'roc_auc'].filter(k => r[k] != null).map(k => `<div class="metric glow-metric"><span>${esc({ accuracy: 'Accuracy', f1: 'F1-score', roc_auc: 'ROC-AUC' }[k])}</span><b>${esc(pctMetric(r[k]))}</b></div>`).join('')}
            ${r.multiclass_accuracy != null ? `<div class="metric glow-metric"><span>Four-class accuracy</span><b>${esc(pctMetric(r.multiclass_accuracy))}</b></div>` : ''}</div>
          ${cm ? `<h3>${esc(tf('Confusion matrix (test split, n={n})', { n: fmtInt(r.support) }))}</h3>${confusionMatrix(cm)}` : ''}
          ${perClass ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Class</th><th>Precision</th><th>Recall</th><th>F1</th><th>Support</th></tr></thead><tbody>${perClass}</tbody></table></div>` : ''}
          <p class="muted small">${esc(m.source)}</p>
        </div>
        <div>
          ${imp.length ? `<h3>What the model relies on (split gain)</h3><div class="hbar-chart compact">${imp.map(i => `<div class="hbar"><span class="hbar-label mono">${esc(i.feature)}</span>
            <span class="hbar-track"><span class="hbar-fill glow-fill" style="width:${(100 * i.share / maxImp).toFixed(1)}%"></span></span><span class="hbar-value">${esc((i.share * 100).toFixed(1))}%</span></div>`).join('')}</div>
            <p class="muted small">Computed by Cyber Resilience Authority from the model's own trees (share of total split gain).</p>` : ''}
          ${kvTable([['Dataset', m.dataset?.name], ['Size', m.dataset?.size ? fmtInt(m.dataset.size) : null], ['Collected', m.dataset?.collected], ['Licence', m.dataset?.license],
            ['Runtime', st.runtime], ['Origin', m.origin]])}
          ${m.training_notebook ? colabButton(m.training_notebook, `${m.name} training notebook`) : ''}
        </div>
      </div>
    </article>`;
  }).join('');
}

/* ─────────────── Memory samples ─────────────── */
async function loadMemorySamples() {
  const host = $('#mem-samples');
  if (!host || host.dataset.loaded) return;
  try {
    const data = await api('/memory/samples');
    host.innerHTML = `<span class="muted small">Try a sample:</span> ${(data.samples || []).map(s => `<button type="button" class="btn btn-ghost btn-sm" data-action="run-memory-sample"
        data-url="${esc(s.url)}" data-name="${esc(s.name)}">${icon('i-play')} ${esc(s.label)}</button>`).join('')}
      <p class="muted small">${esc(t(data.note))} ${esc(t('Download:'))} ${(data.samples || []).map(s => `<a href="${esc(s.url)}" download>${esc(s.name)}</a>`).join(' · ')}</p>`;
    host.dataset.loaded = '1';
  } catch (err) { host.innerHTML = `<span class="muted small">${esc(te(err.message))}</span>`; }
}

/* ─────────────── Threat intel providers ─────────────── */
async function loadProviders() {
  try {
    const status = await api('/threat-intel/status');
    state.providers = status.providers || [];
    $('#provider-grid').innerHTML = state.providers.map(p => `<div class="provider"><div class="provider-name"><span>${esc(p.display_name || p.name)}</span>
      <span class="risk-badge ${p.configured ? 'low' : 'unknown'}">${p.configured ? 'configured' : 'not configured'}</span></div>
      <span class="muted small">${esc(tf('Indicators: {types}', { types: (p.supported_types || []).join(', ') }))}${p.supported_hash_types ? ` (${esc(p.supported_hash_types.join(', '))})` : ''}</span>
      ${p.configured ? '' : `<span class="muted small">Set <code>${esc(p.key_env_var)}</code> in .env to enable.</span>`}</div>`).join('');
    const configured = state.providers.filter(p => p.configured);
    $('#provider-picks').innerHTML = configured.length
      ? configured.map(p => `<label class="toggle"><input type="checkbox" value="${esc(p.name)}" checked /> <span>${esc(p.display_name || p.name)}</span></label>`).join('')
      : '<span class="muted small">No provider is configured, so a lookup will only classify and validate the indicator. Nothing is sent externally.</span>';
  } catch (err) { toast(te(err.message), 'error'); }
}

/* ─────────────── History ─────────────── */
async function loadHistory(reset) {
  const h = state.history, host = $('#history-list');
  if (reset) { h.offset = 0; host.innerHTML = '<p class="muted">Loading…</p>'; }
  try {
    const items = await api(`/history/?limit=${h.pageSize}&offset=${h.offset}&scan_type=${h.type}&risk_level=${h.risk}&include_result=false`);
    const rows = items.map(i => `<div class="history-row" role="listitem" data-action="open-scan" data-id="${esc(i.id)}" tabindex="0">
      <span><span class="type-tag">${esc(MODULE_LABEL[i.scan_type] || i.scan_type)}</span></span>
      <span class="history-input" data-i18n-skip title="${esc(i.input_data)}">${esc(i.input_data || '-')}</span>
      <span class="muted small hide-md hide-sm">${esc(te(i.headline) || '-')}</span>
      <span>${riskBadge(i.risk_level)}</span>
      <span class="muted small hide-sm">${esc(fmtTime(i.created_at))}${i.analysis_status === 'degraded' ? ` · ${esc(t('degraded'))}` : ''}</span>
      <button type="button" class="btn btn-ghost btn-sm btn-danger-ghost hide-sm" data-action="delete-scan" data-id="${esc(i.id)}">Delete</button></div>`).join('');
    if (reset) host.innerHTML = rows || '<div class="chart-empty">No scans match these filters.</div>';
    else host.insertAdjacentHTML('beforeend', rows);
    h.offset += items.length;
    $('#history-more').hidden = items.length < h.pageSize;
  } catch (err) { host.innerHTML = `<p class="muted">${esc(te(err.message))}</p>`; }
}
async function openDetail(id) {
  if (!id) return;
  try {
    const scan = await api(`/history/${id}`);
    state.detailId = id;
    $('#detail-title').textContent = tf('{module} · scan #{id}', { module: t(MODULE_LABEL[scan.scan_type] || scan.scan_type), id: scan.id });
    $('#detail-meta').textContent = tf('{time} · input: {input}', { time: fmtTime(scan.created_at), input: (scan.input_data || '').slice(0, 120) });
    const kind = KIND_BY_SCAN[scan.scan_type] || 'url';
    $('#detail-body').innerHTML = `<div class="report">${renderReport(kind, { ...scan.result, scan_id: scan.id }, { fromHistory: true })}</div>`;
    const dialog = $('#detail-dialog');
    if (!dialog.open) dialog.showModal();
  } catch (err) { toast(te(err.message), 'error'); }
}
async function deleteScan(id) {
  try {
    await api(`/history/${id}`, { method: 'DELETE' });
    toast('Scan deleted.', 'success');
    state.geo = null;
    if (state.section === 'history') loadHistory(true); else loadDashboard();
  } catch (err) { toast(te(err.message), 'error'); }
}

/* ─────────────── Health chips ─────────────── */
async function loadHealth() {
  try {
    const h = await api('/health');
    const ai = h.ai || {}, chipAi = $('#chip-ai');
    chipAi.className = `status-chip ${ai.available && ai.model_available ? 'ok' : ai.available ? 'warn' : 'off'}`;
    $('span', chipAi).textContent = ai.available && ai.model_available ? tf('AI · {model}', { model: ai.configured_model })
      : ai.available ? tf('AI · {model} not installed', { model: ai.configured_model }) : t('AI offline · heuristics only');
    chipAi.title = ai.available ? tf('Ollama at {url}', { url: ai.base_url }) : t('Ollama is not reachable; analyses run in degraded heuristic mode.');
    state.healthLoaded = true;
    renderNativeStatus(h.capabilities?.native || {});
    renderLimits(h.limits);
  } catch (_) {
    $('#chip-ai').className = 'status-chip off'; $('span', $('#chip-ai')).textContent = 'Backend unreachable';
  }
}

/* Upload limits configured on the server (CYBERSHIELD_MAX_*); older servers send none. */
function renderLimits(limits) {
  if (!limits || typeof limits !== 'object') return;
  for (const key of Object.keys(state.limits)) {
    if (Number.isFinite(limits[key]) && limits[key] > 0) state.limits[key] = limits[key];
  }
  $$('[data-limit]').forEach(el => { const v = state.limits[el.dataset.limit]; if (v) el.textContent = fmtMB(v); });
}

/* Optional native components (blocked or missing libraries disable one feature, never the app). */
function renderNativeStatus(native) {
  state.native = native;
  const down = Object.values(native).filter(c => c && c.available === false);
  const chip = $('#chip-native');
  chip.hidden = !down.length;
  if (down.length) {
    const blocked = down.some(c => c.blocked_by_policy);
    $('span', chip).textContent = tf(down.length > 1 ? '{n} features unavailable' : '{n} feature unavailable', { n: down.length });
    chip.title = down.map(c => `${t(c.feature)}: ${c.failed_modules.join(', ')}${c.blocked_by_policy ? ` (${t('blocked by Windows Application Control')})` : ''}`).join('\n')
      + (blocked ? `\n${t('See README: "Windows: blocked native libraries".')}` : '');
  }
  const media = down.filter(c => c.name === 'media_image' || c.name === 'media_video');
  const notice = $('#df-native');
  notice.hidden = !media.length;
  notice.innerHTML = media.map(c => `<div><strong>${esc(tf('{feature} is unavailable.', { feature: t(c.feature) }))}</strong> ${esc(c.blocked_by_policy
    ? tf('Windows Application Control blocked {modules}. Other modules are unaffected; see README "Windows: blocked native libraries".', { modules: c.failed_modules.join(', ') })
    : tf('Could not load {modules}: {error}', { modules: c.failed_modules.join(', '), error: c.error || t('unknown error') }))}</div>`).join('');
}

/* ─────────────── Wiring ─────────────── */
function bindSegmented(id, key) {
  $(id).addEventListener('click', e => {
    const btn = e.target.closest('.seg'); if (!btn) return;
    $$('.seg', $(id)).forEach(b => b.classList.toggle('active', b === btn));
    state.history[key] = btn.dataset.value;
    loadHistory(true);
  });
}
function on(selector, type, handler) {
  const el = $(selector);
  if (el) el.addEventListener(type, handler);
}
document.addEventListener('DOMContentLoaded', () => {
  loadHealth();  // first, so the status chips fill in even if a later step fails
  let lang = 'en';
  try { lang = localStorage.getItem('cs-lang') || 'en'; } catch (_) { /* ignore */ }
  setLang(lang, true);
  renderCapabilities();
  document.addEventListener('click', e => {
    const nav = e.target.closest('[data-target], [data-nav]');
    if (nav && (nav.classList.contains('module-pill') || nav.dataset.nav)) { navigate(nav.dataset.target || nav.dataset.nav); return; }
    const langBtn = e.target.closest('.lang-btn'); if (langBtn) { setLang(langBtn.dataset.lang); return; }
    const el = e.target.closest('[data-action]');
    if (el && ACTION_HANDLERS[el.dataset.action]) {
      if (el.dataset.action === 'delete-scan') e.stopPropagation();
      ACTION_HANDLERS[el.dataset.action](el);
    }
  });
  document.addEventListener('keydown', e => {
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('[data-action="open-scan"]')) { e.preventDefault(); openDetail(Number(e.target.dataset.id)); }
  });
  on('#url-input', 'keydown', e => { if (e.key === 'Enter') ACTION_HANDLERS['run-url'](); });
  on('#ioc-input', 'keydown', e => { if (e.key === 'Enter') ACTION_HANDLERS['run-ioc'](); });
  on('#text-input', 'input', e => { const count = $('#text-count'); if (count) count.textContent = fmtInt(e.target.value.length); });
  $$('.tab').forEach(tab => tab.addEventListener('click', () => {
    $$('.tab').forEach(t => { const on = t === tab; t.classList.toggle('active', on); t.setAttribute('aria-selected', String(on)); $(`#${t.dataset.tab}`).hidden = !on; });
  }));
  bindFilePicker('#df-drop', '#df-file', '#df-drop-body', '#df-selected', 'deepfake', true);
  bindFilePicker('#rw-drop', '#rw-file-input', '#rw-drop-body', '#rw-selected', 'ransomware', false);
  bindFilePicker('#mem-drop', '#mem-file-input', '#mem-drop-body', '#mem-selected', 'memory', false);
  on('#url-deep', 'change', e => { const note = $('#url-deep-note'); if (note) note.hidden = !e.target.checked; });
  const locationBox = $('.layer-bar input[data-layer="location"]');
  if (locationBox) locationBox.checked = locationPreferred();
  on('#me-status', 'click', showMyLocation);
  $$('.layer-bar input[data-layer]').forEach(box => box.addEventListener('change', () => {
    if (box.dataset.layer === 'simulation' && !box.checked && state.layers.simulation) state.layers.simulation.clearLayers();
    if (box.dataset.layer === 'location') {
      rememberLocation(box.checked);
      if (box.checked) startLocation(); else stopLocation();
      drawMyLocation();
      renderLocationStatus();
      return;
    }
    renderMapLayers();
  }));
  document.addEventListener('keydown', e => {
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('.ml-card[data-nav]')) { e.preventDefault(); navigate(e.target.dataset.nav); }
  });
  bindSegmented('#hist-type', 'type'); bindSegmented('#hist-risk', 'risk');
  on('#detail-dialog', 'click', e => { if (e.target === e.currentTarget) e.currentTarget.close(); });
  let resizeTimer;
  let fitFrame;
  window.addEventListener('resize', () => { cancelAnimationFrame(fitFrame); fitFrame = requestAnimationFrame(fitModuleRail); });
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(fitModuleRail);
  window.addEventListener('resize', () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => { if (state.section === 'dashboard') api('/history/timeline?days=30').then(renderTrend).catch(() => {}); }, 250); });
  window.addEventListener('hashchange', () => navigate(location.hash.slice(1), { updateHash: false }));
  // The first view is the introduction at the top of the page; only a chosen module scrolls down to its work area.
  navigate(location.hash.slice(1) || 'dashboard', { updateHash: false, scroll: false });
});
})();

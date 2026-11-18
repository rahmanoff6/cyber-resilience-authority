/* CyberShield frontend.
 * Rules this file follows:
 *  - every value that came from the API or the user is rendered through esc();
 *  - no inline event handlers (the page runs under a strict CSP without 'unsafe-inline' scripts);
 *  - every number displayed comes from an API response — nothing is simulated.
 */
'use strict';
(() => {
const API = '/api';
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
const fmtInt = n => Number(n || 0).toLocaleString();
const pct = (n, total) => total ? `${Math.round((n / total) * 1000) / 10}%` : '—';
const fmtTime = iso => { if (!iso) return '—'; const d = new Date(iso); return isNaN(d) ? '—' : d.toLocaleString(); };
const RISKS = ['high', 'medium', 'low', 'unknown'];
const RISK_LABEL = { high: 'High', medium: 'Medium', low: 'Low', unknown: 'Unclassified', info: 'Info' };
const MODULE_LABEL = { url: 'URL', text: 'Email / text', deepfake: 'Deepfake', ransomware: 'Ransomware text',
  ransomware_file: 'Static file', ioc: 'IOC lookup' };

const MB = 1024 * 1024;
const fmtMB = bytes => `${Number.isInteger(bytes / MB) ? bytes / MB : (bytes / MB).toFixed(1)} MB`;
const state = {
  // Upload limits: defaults match the server defaults and are replaced by /api/health (server .env).
  limits: { max_image_bytes: 25 * MB, max_video_bytes: 100 * MB, max_sample_bytes: 25 * MB },
  section: 'dashboard', lang: 'en', files: { deepfake: null, ransomware: null },
  history: { type: 'all', risk: 'all', offset: 0, pageSize: 40 }, detailId: null,
  providers: [], evaluations: null, geo: null, lastInputs: {}, map: null, countryLayer: null,
  markerLayer: null, geoFeatures: null, selectedCountry: null, trendTable: false,
};

/* ─────────────── i18n (static labels; analysis output is English) ─────────────── */
const I18N = {
  ru: {
    brand_tag: 'Платформа анализа угроз', nav_dashboard: 'Обзор', nav_url: 'Проверка URL', nav_text: 'Анализ писем',
    nav_deepfake: 'Дипфейки', nav_ransomware: 'Вымогатели', nav_ti: 'Разведка угроз', nav_history: 'История',
    dash_title: 'Обзор безопасности', dash_sub: 'Все показатели рассчитаны по анализам, сохранённым в этой установке.',
    kpi_total: 'Всего проверок', kpi_high: 'Высокий риск', kpi_medium: 'Средний риск', kpi_low: 'Низкий риск', kpi_unknown: 'Не классифицировано',
    map_title: 'Глобальная карта безопасности', map_sub: 'Интерактивная география и данные разведки из ваших собственных запросов. Это не телеметрия атак в реальном времени.',
    chart_risk: 'Распределение рисков', chart_modules: 'Проверки по модулям', chart_trend: 'Активность обнаружения',
    recent_title: 'Последние события', eval_title: 'Статус оценки детекторов',
    url_title: 'Анализ URL', url_sub: 'Структурный анализ фишинговых и вредоносных URL с локальной проверкой ИИ. URL не открывается.',
    text_title: 'Анализ писем и сообщений', text_sub: 'Социальная инженерия, BEC и кража учётных данных с подсветкой доказательств.',
    df_title: 'Дипфейки и синтетические медиа', df_sub: 'Метаданные происхождения, ELA и предварительный анализ моделью. Не является валидированным криминалистическим детектором.',
    rw_title: 'Вымогатели и статический анализ файлов', rw_sub: 'Анализ записок о выкупе и статический анализ файлов без запуска.',
    ti_title: 'Разведка угроз', ti_sub: 'Явное обогащение индикаторов компрометации из нескольких источников.',
    hist_title: 'История проверок', hist_sub: 'Все сохранённые анализы с полными отчётами.',
  },
};
const I18N_EN = {};
function setLang(lang) {
  state.lang = lang;
  document.documentElement.lang = lang;
  $$('[data-i18n]').forEach(el => {
    const key = el.dataset.i18n;
    if (!(key in I18N_EN)) I18N_EN[key] = el.textContent;
    el.textContent = (lang !== 'en' && I18N[lang] && I18N[lang][key]) || I18N_EN[key];
  });
  $$('.lang-btn').forEach(btn => btn.classList.toggle('active', btn.dataset.lang === lang));
  try { localStorage.setItem('cs-lang', lang); } catch (_) { /* storage unavailable */ }
  if (state.selectedCountry) selectCountry(state.selectedCountry, false);
}

/* ─────────────── API helper ─────────────── */
async function api(path, options = {}) {
  let response;
  try { response = await fetch(API + path, options); }
  catch (_) { throw new Error('Cannot reach the CyberShield backend. Is it running?'); }
  let body = null;
  try { body = await response.json(); } catch (_) { /* non-JSON */ }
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
const SECTIONS = ['dashboard', 'url', 'text', 'deepfake', 'ransomware', 'threat-intel', 'history'];
function navigate(section, { updateHash = true } = {}) {
  if (!SECTIONS.includes(section)) section = 'dashboard';
  state.section = section;
  $$('.section').forEach(s => s.classList.toggle('active', s.id === section));
  $$('.module-pill').forEach(p => {
    const on = p.dataset.target === section;
    p.classList.toggle('active', on);
    if (on) { p.setAttribute('aria-current', 'page'); p.scrollIntoView({ block: 'nearest', inline: 'center', behavior: 'smooth' }); }
    else p.removeAttribute('aria-current');
  });
  if (updateHash && location.hash !== `#${section}`) history.replaceState(null, '', `#${section}`);
  window.scrollTo({ top: 0, behavior: 'smooth' });
  if (section === 'dashboard') { loadDashboard(); setTimeout(() => state.map && state.map.invalidateSize(), 60); }
  if (section === 'history') loadHistory(true);
  if (section === 'threat-intel') loadProviders();
}

/* ─────────────── Capability panels (implemented vs planned) ─────────────── */
const CAPS = {
  url: {
    on: [
      ['URL normalization', 'Browser-style parsing: defanged input, missing schemes, backslashes, IDNA.'],
      ['Registered-domain extraction', 'Public Suffix List (offline) — handles co.uk, github.io, s3.amazonaws.com.'],
      ['IP & obfuscated IP hosts', 'IPv4/IPv6 literals plus decimal, hex and octal encodings.'],
      ['Homograph detection', 'Punycode decoding, mixed-script labels and confusable skeletons vs. brands.'],
      ['Typosquatting', 'Edit distance and digit/letter substitution against a brand catalogue.'],
      ['Brand impersonation', 'Brand tokens outside official domains; official domains embedded in subdomains.'],
      ['Suspicious TLDs & hosting', 'Abuse-weighted TLD watchlist; shared-hosting suffixes.'],
      ['Redirect & shortener cues', 'URLs embedded in query parameters; known shorteners (not expanded).'],
      ['Credential & payload paths', 'Login/verify terms, executables and double extensions.'],
      ['Grounded AI review', 'Optional local Gemma review; claims must quote the URL to count.', 'opt'],
    ],
    planned: [
      ['Domain age (WHOIS/RDAP)', 'Not implemented.'], ['DNS resolution', 'Not implemented.'],
      ['Redirect-chain following', 'Requires a sandboxed fetcher; not implemented.'], ['TLS certificate inspection', 'Not implemented.'],
      ['Live reputation', 'Available only as an explicit Threat Intelligence lookup.'],
    ],
  },
  text: {
    on: [
      ['Urgency & threats', 'Time pressure and account-loss threats (EN/RU).'],
      ['Credential harvesting', 'Requests to enter passwords, OTP/SMS codes, card data.'],
      ['Business email compromise', 'Bank-detail changes, secrecy requests, unusual executive asks.'],
      ['Financial & prize lures', 'Gift cards, crypto, fees, refunds and winnings.'],
      ['Attachment & macro lures', 'Instructions to open attachments or enable content.'],
      ['Sender identity', 'Display-name spoofing, look-alike sender domains, Reply-To mismatch, recorded SPF/DKIM/DMARC failures (needs pasted headers).'],
      ['Embedded link analysis', 'Every link present is analysed by the URL engine.'],
      ['Evidence highlighting', 'Each indicator is tied to the exact text that triggered it.'],
      ['Grounded AI review', 'Optional local Gemma review; unquoted claims are flagged unverified.', 'opt'],
    ],
    planned: [['Full multilingual rules', 'Rules cover English and Russian only.'], ['.eml/MIME parsing', 'Paste text and headers for now.'],
      ['HTML link-text mismatch', 'Requires HTML email parsing.']],
  },
  deepfake: {
    on: [
      ['Content validation', 'Images decoded and checked; videos checked by container signature; decompression-bomb guard.'],
      ['Provenance metadata', 'C2PA manifest presence, IPTC trainedAlgorithmicMedia, Stable Diffusion / ComfyUI parameters, generator software.'],
      ['Error Level Analysis', 'JPEG ELA statistics and visualisation as an investigative aid (not scored).'],
      ['Frame sampling', 'Up to 6 evenly spaced video frames.'],
      ['Vision-model review', 'Gemma 3 observations, labelled unverified and capped at MEDIUM risk.', 'opt'],
    ],
    planned: [['Dedicated deepfake classifier', 'No validated forensic model is installed.'], ['C2PA signature validation', 'Presence only.'],
      ['Temporal consistency', 'Not implemented.'], ['Audio-visual sync', 'Not implemented.']],
  },
  ransomware: {
    on: [
      ['Ransom-note & command patterns', 'Encryption claims, shadow-copy deletion, payment demands, leak threats.'],
      ['File identification', 'Magic-byte signatures, extension mismatch, double extensions.'],
      ['Hashes & entropy', 'MD5/SHA-1/SHA-256; whole-file and windowed entropy (a triage signal only).'],
      ['PE inspection', 'Sections, packer hints, imphash, Authenticode presence, imports grouped by capability.'],
      ['Archive & Office inspection', 'ZIP listing without extraction, VBA macro and auto-exec indicators.'],
      ['Suspicious strings', 'ASCII/UTF-16 strings: ransom phrases, .onion, wallets, PowerShell.'],
      ['YARA rules', 'Bundled CyberShield rules when yara-python is installed.', 'opt'],
      ['Execution safety', 'Samples are parsed in memory and never executed or extracted.'],
    ],
    planned: [['Sandbox / behavioural analysis', 'Not implemented; requires an isolated malware-analysis VM.'],
      ['File-system & process monitoring', 'Not implemented.']],
  },
};
function renderCapabilities() {
  $$('.capabilities').forEach(host => {
    const caps = CAPS[host.dataset.module];
    if (!caps) return;
    const card = ([title, desc, flag], planned) => `<div class="cap ${planned ? 'planned' : ''}"><b>${esc(title)}
      <span class="cap-tag ${planned ? 'off' : flag === 'opt' ? 'opt' : 'on'}">${planned ? 'not implemented' : flag === 'opt' ? 'optional' : 'implemented'}</span></b><p>${esc(desc)}</p></div>`;
    host.innerHTML = `<div class="cap-head"><span>Detection capabilities</span><small class="muted">what this module actually examines</small></div>
      <div class="cap-grid">${caps.on.map(c => card(c, false)).join('')}</div>
      <details class="cap-planned"><summary>Not implemented / planned (${caps.planned.length})</summary>
      <div class="cap-grid">${caps.planned.map(c => card(c, true)).join('')}</div></details>`;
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
  return '<span class="tag">Heuristic</span>';
}
function renderFindings(findings, legacyIndicators) {
  if (Array.isArray(findings) && findings.length) {
    const order = { high: 0, medium: 1, low: 2, info: 3 };
    const sorted = [...findings].sort((a, b) => (order[a.severity] ?? 4) - (order[b.severity] ?? 4));
    return `<ul class="findings">${sorted.map(f => `<li class="finding ${f.verified === false ? 'unverified' : ''}">
      <div>${sevBadge(f.severity)}</div>
      <div><div class="finding-title">${esc(f.title)} ${sourceTag(f)}${f.scored === false ? '<span class="tag">corroborating</span>' : ''}</div>
      ${f.evidence ? `<span class="finding-evidence">${esc(f.evidence)}</span>` : ''}
      ${f.detail ? `<div class="finding-detail">${esc(f.detail)}</div>` : ''}</div></li>`).join('')}</ul>`;
  }
  if (Array.isArray(legacyIndicators) && legacyIndicators.length) {
    return `<ul class="findings">${legacyIndicators.map(i => `<li class="finding"><div>${sevBadge('info')}</div><div class="finding-title">${esc(i)}</div></li>`).join('')}</ul>`;
  }
  return '<p class="muted">No indicators were found by the checks that ran.</p>';
}
function renderChecks(checks) {
  if (!Array.isArray(checks) || !checks.length) return '';
  const label = { pass: 'PASS', flag: 'FLAG', info: 'INFO', not_performed: 'N/A', error: 'ERROR' };
  return `<div class="report-section"><h3>Detection breakdown</h3><ul class="checks">${checks.map(c => `<li>
    <span class="st ${esc(c.status)}">${esc(label[c.status] || c.status)}</span>
    <div>${esc(c.name)}${c.detail ? `<small>${esc(c.detail)}</small>` : ''}</div></li>`).join('')}</ul></div>`;
}
function renderMeta(data, extra = []) {
  const ai = data.ai || {};
  const aiText = ai.used ? `${ai.model || data.model || 'model'} · ${ai.status}` : ai.status === 'not_used' ? 'Not requested'
    : ai.status ? `Not used (${ai.status}${ai.error ? `: ${ai.error}` : ''})` : (data.model || 'Not reported');
  const items = [
    ['Analysis status', data.analysis_status || 'legacy'], ['Method', data.analysis_method || '—'], ['AI model', aiText],
    ['Qualitative confidence', `${data.confidence || '—'}${data.confidence_basis ? ` — ${data.confidence_basis}` : ''}`], ...extra,
  ];
  return `<div class="report-section"><h3>Methodology</h3><div class="meta-grid">${items.map(([k, v]) =>
    `<div class="meta-item"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}</div>
    <p class="muted small" style="margin-top:8px">${esc(data.confidence_note || 'Confidence is qualitative, not a calibrated probability.')} ${esc(data.disclaimer || '')}</p></div>`;
}
function renderLimitations(list) {
  if (!Array.isArray(list) || !list.length) return '';
  return `<div class="report-section"><h3>Limitations</h3><ul class="limitations">${list.map(l => `<li>${esc(l)}</li>`).join('')}</ul></div>`;
}
function kvTable(rows) {
  return `<table class="kv">${rows.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v, raw]) =>
    `<tr><th>${esc(k)}</th><td>${raw ? v : esc(v)}</td></tr>`).join('')}</table>`;
}
function genericTable(obj, depth = 0) {
  if (obj === null || obj === undefined) return '<span class="muted">—</span>';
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
        : ['No strong phishing indicators', 'Not proof of safety — only that the implemented checks found nothing strong.'];
    case 'deepfake': return ({
      synthetic_declared_in_metadata: ['Synthetic media declared in metadata', 'The file itself states it was AI-generated.'],
      possible_manipulation_model_observation: ['Possible manipulation (model observation)', 'Preliminary — confirm with forensic tools.'],
      no_visible_indicators_model_observation: ['No visible manipulation indicators', 'Model observation only; good deepfakes often show none.'],
      some_frames_flagged_model_observation: ['Some frames flagged (model observation)', 'Not a majority of the sampled frames — review the flagged frames; this is neither a manipulation verdict nor proof the video is genuine.'],
      unclassified: ['Unclassified', 'The vision model was unavailable and no provenance evidence exists. This is not a "genuine" verdict.'],
    })[d.classification] || (d.is_deepfake ? ['Manipulation indicators reported', ''] : ['No manipulation indicators reported', '']);
    case 'ransomware':
      return d.is_ransomware ? [`Ransomware indicators detected${d.ransomware_family && d.ransomware_family !== 'unknown' ? ` · ${d.ransomware_family}` : ''}`,
        'Text triage — not confirmation that a host is compromised.'] : ['No strong ransomware indicators', 'A family-name mention alone is not evidence of infection.'];
    case 'ransomware_file':
      return d.is_ransomware ? ['Ransomware-associated static indicators', 'Static triage only — the sample was not executed.']
        : r === 'high' || r === 'medium' ? ['Suspicious static indicators', 'Review the findings; static analysis cannot observe behaviour.']
        : ['No strong static indicators', 'Static triage cannot rule out malicious behaviour.'];
    case 'ioc': {
      const c = d.correlation || {};
      if (d.lookup_status === 'not_configured') return ['No provider configured', d.message || 'Add an API key to enable enrichment.'];
      if (d.lookup_status === 'not_applicable') return ['Not sent to any provider', d.reason || d.message || 'Local/private indicators are never sent externally.'];
      if (d.lookup_status === 'unsupported') return ['Not supported by the selected providers', d.message || ''];
      if (d.lookup_status === 'error') return ['Lookup failed', d.message || 'All providers failed.'];
      const v = c.verdict || 'unknown';
      return [{ malicious: 'Reported malicious by threat intelligence', suspicious: 'Reported suspicious by threat intelligence',
        harmless: 'No provider reports malicious activity', unknown: 'No conclusive provider verdict' }[v], c.summary || c.agreement || ''];
    }
    default: return ['Analysis result', ''];
  }
}

function renderReport(kind, d, opts = {}) {
  const [title, sub] = verdictFor(kind, d);
  const risk = RISKS.includes(d.risk_level) ? d.risk_level : 'unknown';
  const degraded = d.analysis_status === 'degraded' ? '<span class="tag degraded">Degraded · AI unavailable</span>'
    : d.analysis_status === 'partial' ? '<span class="tag degraded">Partial · a check failed</span>' : '';
  const scan = d.scan_id ? `<span class="tag">Scan #${esc(d.scan_id)}</span>` : '';
  let html = `<div class="verdict ${risk}"><div><div class="verdict-title">${esc(title)}</div>
    ${sub ? `<div class="verdict-sub">${esc(sub)}</div>` : ''}</div><div class="badges">${riskBadge(risk)}${degraded}${scan}</div></div><div class="report-body">`;
  if (d.explanation) html += `<div class="report-section"><h3>Explanation</h3><p class="explanation">${esc(d.explanation)}</p></div>`;
  html += (EXTRAS[kind] ? EXTRAS[kind](d, opts) : '');
  if (kind !== 'ioc') html += `<div class="report-section"><h3>Findings &amp; evidence</h3>${renderFindings(d.findings, d.indicators)}</div>`;
  html += renderChecks(d.checks);
  if (kind !== 'ioc') html += renderMeta(d, METAEXTRA[kind] ? METAEXTRA[kind](d) : []);
  html += renderLimitations(d.limitations);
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

const METAEXTRA = {
  url: d => [['Heuristic score', `${d.heuristic_score ?? '—'}${d.combined_score != null ? ` (with AI: ${d.combined_score})` : ''}`]],
  text: d => [['Heuristic score', `${d.heuristic_score ?? '—'}${d.combined_score != null ? ` (with AI: ${d.combined_score})` : ''}`]],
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
    ])}</div>`;
  },
  text(d, opts) {
    let html = '';
    const marked = highlightText(opts.sourceText, d.highlights);
    if (marked) html += `<div class="report-section"><h3>Evidence in context</h3><div class="highlighted-text">${marked}</div></div>`;
    else if (opts.fromHistory) html += '<p class="muted small">Inline highlighting is available on live results only (history stores a 200-character preview).</p>';
    if (d.sender) html += `<div class="report-section"><h3>Sender (from pasted headers)</h3>${kvTable([
      ['Display name', d.sender.from_display_name], ['Address', d.sender.from_address],
      ['Registered domain', d.sender.from_registered_domain], ['Reply-To domain', d.sender.reply_to_domain],
      ['Recorded authentication failures', (d.sender.authentication_results || []).join(', ')]])}</div>`;
    if (Array.isArray(d.links) && d.links.length) html += `<div class="report-section"><h3>Links in message (structural analysis)</h3>
      <div class="table-wrap"><table class="data-table"><thead><tr><th>URL</th><th>Registered domain</th><th>Risk</th><th>Indicators</th></tr></thead><tbody>
      ${d.links.map(l => `<tr><td class="mono">${esc(l.url)}</td><td>${esc(l.registered_domain)}</td><td>${riskBadge(l.risk_level)}</td><td>${esc((l.indicators || []).join('; ') || '—')}</td></tr>`).join('')}
      </tbody></table></div></div>`;
    if (d.ai_assessment) html += `<div class="report-section"><h3>Model review</h3><p class="explanation">${esc(d.ai_assessment.explanation)}</p>
      <p class="muted small">${esc(d.ai_assessment.grounded_indicators)} grounded / ${esc(d.ai_assessment.ungrounded_indicators ?? 0)} unverified model indicator(s).</p></div>`;
    return html;
  },
  deepfake(d) {
    const m = d.media || {};
    const rows = d.media_type === 'video'
      ? [['Container', m.container], ['Resolution', m.width && `${m.width}×${m.height}`], ['Duration', m.duration_seconds && `${m.duration_seconds}s`],
        ['Frames', m.frame_count], ['Frames reviewed by model', `${d.frames_analyzed ?? 0} (flagged: ${d.deepfake_frames ?? 0})`]]
      : [['Format', m.format], ['Dimensions', m.width && `${m.width}×${m.height}`],
        ['EXIF camera', [m.metadata?.exif?.Make, m.metadata?.exif?.Model].filter(Boolean).join(' ') || 'none'],
        ['EXIF software', m.metadata?.exif?.Software || 'none'], ['C2PA manifest', m.metadata?.c2pa_manifest_present ? 'present (signature not validated)' : 'not found']];
    let html = `<div class="report-section"><h3>Media</h3>${kvTable([['File', d.filename], ['Size', m.size_bytes && `${fmtInt(m.size_bytes)} bytes`], ...rows])}</div>`;
    if (d.ela) {
      const img = d.ela.ela_image_png_base64 ? `<img alt="Error Level Analysis visualisation" src="data:image/png;base64,${esc(d.ela.ela_image_png_base64)}" />` : '<span class="muted small">ELA image is not stored in history.</span>';
      html += `<div class="report-section"><h3>Error Level Analysis · heuristic aid</h3><div class="ela-figure">${img}
        ${kvTable([['Re-save quality', d.ela.quality], ['Mean error', d.ela.mean_error], ['99th-percentile error', d.ela.p99_error], ['Max error', d.ela.max_error]])}</div>
        <p class="muted small">Bright regions recompress differently from their surroundings. Editing can cause this, but so can resaving, resizing and overlays. Not used for scoring.</p></div>`;
    }
    if (d.model_assessment) html += `<p class="muted small">Model raw risk: ${esc(d.model_assessment.risk_level)} → shown as ${esc(d.model_assessment.capped_risk)} (cap for an unvalidated detector).</p>`;
    return html;
  },
  ransomware(d) {
    return d.ransomware_family && d.ransomware_family !== 'unknown'
      ? `<p class="muted small">Family reference: <b>${esc(d.ransomware_family)}</b> — a name alone does not establish infection.</p>` : '';
  },
  ransomware_file(d) {
    const f = d.file || {};
    let html = `<div class="report-section"><h3>File</h3>${kvTable([
      ['Filename', f.filename], ['Size', f.size_bytes != null ? `${fmtInt(f.size_bytes)} bytes` : null],
      ['Detected type', f.detected_type], ['MIME (guess)', f.mime_guess], ['Extension', f.extension],
      ['Entropy', f.entropy_bits_per_byte != null ? `${f.entropy_bits_per_byte} bits/byte` : null],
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
      ['Indicator', d.indicator], ['Type', [d.indicator_type, d.indicator_subtype].filter(Boolean).join(' · ')],
      ['Defanged input', d.defanged_input ? 'yes (re-fanged for lookup)' : null], ['Providers contacted', (d.providers_contacted || []).join(', ') || 'none'],
      ['Agreement', c.agreement], ['Provider-reported countries', (c.countries || []).join(', ') || null], ['Looked up', fmtTime(d.looked_up_at)],
    ])}</div>`;
    const providers = Array.isArray(d.providers) ? d.providers : [];
    if (providers.length) {
      html += `<div class="report-section"><h3>Provider results</h3><div class="provider-results">${providers.map(p => {
        const v = { malicious: 'high', suspicious: 'medium', harmless: 'low' }[p.verdict] || 'unknown';
        const counts = ['malicious_count', 'suspicious_count', 'harmless_count', 'undetected_count'].filter(k => p[k] != null)
          .map(k => `${k.replace('_count', '')}: ${p[k]}`).join(' · ');
        return `<div class="provider-card"><div class="provider-name"><span>${esc(p.display_name || p.provider)}</span>
          <span class="risk-badge ${v}">${esc(p.status === 'completed' ? p.verdict : p.status.replace('_', ' '))}</span></div>
          ${counts ? `<div class="muted small">${esc(counts)}</div>` : ''}
          ${p.score != null ? `<div class="small">${esc(p.score_label || 'Score')}: <b>${esc(p.score)}</b></div>` : ''}
          ${p.country_code ? `<div class="small">Country (provider-reported): <b>${esc(p.country_code)}</b></div>` : ''}
          ${p.tags && p.tags.length ? `<div class="small">Tags: ${esc(p.tags.join(', '))}</div>` : ''}
          ${p.first_seen || p.last_seen ? `<div class="muted small">Seen: ${esc(fmtTime(p.first_seen))} → ${esc(fmtTime(p.last_seen))}</div>` : ''}
          ${p.error ? `<div class="muted small">${esc(p.error)}</div>` : ''}
          ${p.cached ? '<span class="tag">cached</span>' : ''}
          ${p.reference_url && /^https:\/\//.test(p.reference_url) ? `<a class="small" href="${esc(p.reference_url)}" target="_blank" rel="noopener noreferrer">Open in ${esc(p.display_name || p.provider)} ↗</a>` : ''}
        </div>`;
      }).join('')}</div></div>`;
    }
    if (Array.isArray(c.findings) && c.findings.length) html += `<div class="report-section"><h3>Findings</h3>${renderFindings(c.findings)}</div>`;
    if (d.note) html += `<p class="muted small">${esc(d.note)}</p>`;
    return html;
  },
};
const ACTIONS = {
  url: d => d.url?.registered_domain ? `<button type="button" class="btn btn-ghost btn-sm" data-action="to-ti" data-value="${esc(d.url.normalized)}">Prepare URL for threat-intel lookup</button>
    <button type="button" class="btn btn-ghost btn-sm" data-action="to-ti" data-value="${esc(d.url.registered_domain)}">Prepare domain lookup</button>` : '',
  ransomware_file: d => d.file?.sha256 ? `<button type="button" class="btn btn-ghost btn-sm" data-action="to-ti" data-value="${esc(d.file.sha256)}">Prepare SHA-256 threat-intel lookup</button>` : '',
};
const KIND_BY_SCAN = { url: 'url', text: 'text', deepfake: 'deepfake', ransomware: 'ransomware', ransomware_file: 'ransomware_file', ioc: 'ioc' };

/* ─────────────── Module actions ─────────────── */
async function runAnalysis(key, kind, request, sourceText) {
  const btn = $(`#${key}-btn`), loading = $(`#${key}-loading`), box = $(`#${key}-result`);
  btn.disabled = true; loading.hidden = false; box.hidden = true;
  try {
    const data = await request();
    box.innerHTML = renderReport(kind, data, { sourceText });
    box.hidden = false;
    box.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    btn.disabled = false; loading.hidden = true;
  }
}
const ACTION_HANDLERS = {
  'run-url': () => {
    const url = $('#url-input').value.trim();
    if (!url) return toast('Enter a URL to analyze.', 'error');
    runAnalysis('url', 'url', () => postJSON('/url/check', { url, use_ai: $('#url-ai').checked }));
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
    if (file.size > limit) return toast(`File exceeds the ${fmtMB(limit)} limit.`, 'error');
    const form = new FormData(); form.append('file', file);
    runAnalysis('deepfake', 'deepfake', () => api('/deepfake/check', { method: 'POST', body: form }));
  },
  'run-ransomware-file': () => {
    const file = state.files.ransomware;
    if (!file) return toast('Choose a file first.', 'error');
    if (file.size > state.limits.max_sample_bytes) return toast(`File exceeds the ${fmtMB(state.limits.max_sample_bytes)} limit.`, 'error');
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
  'to-ti': el => {
    navigate('threat-intel');
    $('#ioc-input').value = el.dataset.value || '';
    $('#ioc-input').focus();
    toast('Indicator prepared. Nothing is sent until you press "Look up".');
  },
  copy: el => {
    navigator.clipboard?.writeText(el.dataset.value || '').then(() => toast('Copied to clipboard.', 'success'), () => toast('Copy failed.', 'error'));
  },
  'refresh-dashboard': () => { state.geo = null; state.evaluations = null; loadDashboard(); },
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
    if (!confirm('Delete this scan record permanently?')) return;
    await deleteScan(Number(el.dataset.id));
  },
  'detail-close': () => $('#detail-dialog').close(),
  'detail-delete': async () => {
    if (!state.detailId || !confirm('Delete this scan record permanently?')) return;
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
      body.innerHTML = `<img alt="Selected image preview" src="${esc(url)}" /><span class="muted small">${esc(file.name)} — click to change</span>`;
    } else {
      body.innerHTML = `<strong>${esc(file.name)}</strong><span class="muted small">${esc((file.size / 1048576).toFixed(2))} MB — click to change</span>`;
    }
  };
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
    loadEvaluations().then(renderEvalOverview),
    initMap().then(loadGeo),
  ];
  const results = await Promise.allSettled(jobs);
  const failed = results.find(r => r.status === 'rejected');
  if (failed) toast(failed.reason?.message || 'Some dashboard data could not be loaded.', 'error');
}

function renderStats(s) {
  const total = s.total_scans || 0;
  $('#kpi-total').textContent = fmtInt(total);
  $('#kpi-range').textContent = total ? `since ${new Date(s.first_scan_at).toLocaleDateString()}` : 'no scans recorded yet';
  for (const [key, value] of [['high', s.high_risk], ['medium', s.medium_risk], ['low', s.low_risk], ['unknown', s.unclassified]]) {
    $(`#kpi-${key}`).textContent = fmtInt(value);
    $(`#kpi-${key}-pct`).textContent = total ? `${pct(value, total)} of scans` : '—';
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
  host.innerHTML = items.map(i => `<div class="hbar" title="${esc(i.label)}: ${esc(i.value)} (${esc(pct(i.value, total))})">
    <span class="hbar-label">${i.dot ? `<i class="sev-dot ${i.dot}"></i>` : ''}${esc(i.label)}</span>
    <span class="hbar-track"><span class="hbar-fill" style="width:${(100 * (i.value || 0) / max).toFixed(2)}%;background:${i.color}"></span></span>
    <span class="hbar-value">${esc(fmtInt(i.value))} <small>${esc(pct(i.value, total))}</small></span></div>`).join('');
  host.setAttribute('aria-label', items.map(i => `${i.label}: ${i.value}`).join(', '));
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
  let svg = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Daily scans by risk level, last ${series.length} days">`;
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
      tip.innerHTML = `<b>${esc(d.date)}</b> · ${d.total} scan(s)` + order.filter(k => d[k]).map(k => `<div><i class="sev-dot ${k}"></i>${RISK_LABEL[k]}: ${d[k]}</div>`).join('');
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
    <span class="type-tag">${esc(MODULE_LABEL[i.scan_type] || i.scan_type)}</span>
    <span class="event-main"><b>${esc(i.input_data || '—')}</b><span>${esc(i.headline || (i.analysis_status === 'degraded' ? 'degraded analysis' : 'no indicators'))} · ${esc(fmtTime(i.created_at))}</span></span>
    ${riskBadge(i.risk_level)}</li>`).join('');
}

/* ─────────────── Evaluation panels ─────────────── */
async function loadEvaluations() {
  if (!state.evaluations) state.evaluations = await api('/evaluation/');
  return state.evaluations;
}
const EVAL_GROUPS = { url: ['url'], text: ['text'], deepfake: ['deepfake'], ransomware: ['ransomware', 'ransomware_file'] };
const DETECTOR_LABEL = { url: 'URL detector', text: 'Email/text detector', deepfake: 'Deepfake detector', ransomware: 'Ransomware text detector', ransomware_file: 'Static file triage' };
function evalStatus(r) {
  if (!r) return ['none', 'Not yet measured'];
  if (!r.valid) return ['none', 'Invalid run'];
  return r.dataset?.independent_of_development ? ['measured', 'Benchmark measured'] : ['caveat', 'Measured · not independent'];
}
function renderEvalOverview(ev) {
  const rows = Object.entries(DETECTOR_LABEL).map(([key, label]) => {
    const reports = ev.detectors?.[key] || [];
    const best = reports.find(r => r.valid) || reports[0];
    const [cls, text] = evalStatus(best);
    const f1 = best?.valid && best.metrics?.f1 != null ? ` · F1 ${best.metrics.f1}` : '';
    return `<div class="eval-row"><span>${esc(label)}${best ? ` <span class="muted small">(${esc(best.mode)})</span>` : ''}</span><span class="eval-status ${cls}">${esc(text + f1)}</span></div>`;
  });
  $('#eval-overview').innerHTML = rows.join('');
}
function confusionMatrix(cm) {
  const cell = (label, value, cls) => `<div class="cell ${cm ? cls : 'empty'}"><b>${label}</b><strong>${cm ? esc(fmtInt(value)) : '—'}</strong></div>`;
  return `<div class="cm" role="table" aria-label="Confusion matrix">
    <div></div><div class="axis">Predicted malicious</div><div class="axis">Predicted benign</div>
    <div class="axis">Actual malicious</div>${cell('TP', cm?.tp, 'good')}${cell('FN', cm?.fn, 'bad')}
    <div class="axis">Actual benign</div>${cell('FP', cm?.fp, 'bad')}${cell('TN', cm?.tn, 'good')}</div>`;
}
const metricBox = (label, value, ci) => `<div class="metric"><span>${esc(label)}</span><b>${value == null ? '—' : esc((value * 100).toFixed(1)) + '%'}</b>${ci ? `<small>95% CI ${esc((ci[0] * 100).toFixed(1))}–${esc((ci[1] * 100).toFixed(1))}%</small>` : ''}</div>`;
async function renderEvaluationPanels() {
  let ev;
  try { ev = await loadEvaluations(); } catch (_) { return; }
  $$('.evaluation[data-detector]').forEach(host => {
    const keys = EVAL_GROUPS[host.dataset.detector] || [];
    const reports = keys.flatMap(k => ev.detectors?.[k] || []);
    if (!reports.length) {
      host.innerHTML = `<div class="eval-card"><div class="eval-head"><h2>Model evaluation · Confusion matrix</h2><span class="eval-status none">Not yet measured</span></div>
        <p class="muted small">No labelled hold-out benchmark has been run for this detector, so TP/FP/FN/TN and precision, recall and F1 are not reported. A single live scan cannot produce them.</p>
        <div class="eval-body">${confusionMatrix(null)}<div class="muted small">Run: <code>python -m backend.evaluation --detector ${esc(keys[0])} --dataset &lt;labelled.csv&gt; --split test</code><br/>See <code>evaluation/README.md</code> for dataset format and the independence requirements.</div></div></div>`;
      return;
    }
    host.innerHTML = reports.map(r => {
      const [cls, text] = evalStatus(r);
      const m = r.metrics || {}, ds = r.dataset || {};
      return `<div class="eval-card" style="margin-bottom:12px"><div class="eval-head"><h2>${esc(DETECTOR_LABEL[r.detector] || r.detector)} · ${esc(r.mode === 'ai' ? 'heuristics + AI' : 'heuristic engine')}</h2>
        <span class="eval-status ${cls}">${esc(text)}</span></div>
        ${r.invalid_reason ? `<p class="small" style="color:var(--medium-ink)">${esc(r.invalid_reason)}</p>` : ''}
        <div class="eval-body">${confusionMatrix(r.confusion_matrix)}<div>
          <div class="metric-list">${metricBox('Accuracy', m.accuracy, m.accuracy_ci95)}${metricBox('Precision', m.precision, m.precision_ci95)}
          ${metricBox('Recall', m.recall, m.recall_ci95)}${metricBox('F1-score', m.f1)}${metricBox('False-positive rate', m.false_positive_rate)}${metricBox('Specificity', m.specificity)}</div>
          ${kvTable([['Dataset', `${ds.name || ds.file}${ds.source ? ` — ${ds.source}` : ''}`], ['License', ds.license], ['Split / samples', `${ds.split} · n=${ds.samples_evaluated} (${ds.positives} malicious, ${ds.negatives} benign)`],
            ['Independent of development', ds.independent_of_development ? 'yes' : 'no — rules may have been tuned on this data'],
            ['Coverage', r.coverage ? `${r.coverage.decided} decided, ${r.coverage.abstained} abstained, ${r.coverage.errors} errors` : null],
            ['Dataset SHA-256', ds.sha256 ? ds.sha256.slice(0, 16) + '…' : null], ['Run', `${fmtTime(r.created_at)}${r.model ? ` · ${r.model}` : ''}`]])}
        </div></div></div>`;
    }).join('');
  });
}

/* ─────────────── Map ─────────────── */
async function initMap() {
  if (state.map || !window.L) { if (!window.L) $('#map-side').innerHTML = '<div class="map-side-empty"><strong>Map library failed to load</strong></div>'; return; }
  const map = L.map('threat-map', { minZoom: 1.4, maxZoom: 7, zoomSnap: 0.25, worldCopyJump: false, scrollWheelZoom: false,
    maxBounds: [[-75, -220], [88, 220]], maxBoundsViscosity: 0.8, attributionControl: true });
  map.attributionControl.setPrefix('<a href="https://leafletjs.com" target="_blank" rel="noopener noreferrer">Leaflet</a>');
  map.attributionControl.addAttribution('Boundaries: <a href="https://www.naturalearthdata.com/" target="_blank" rel="noopener noreferrer">Natural Earth</a> (public domain)');
  map.on('click', () => map.scrollWheelZoom.enable());
  map.on('mouseout', () => map.scrollWheelZoom.disable());
  state.map = map;
  resetMap(false);
  try {
    const geo = await (await fetch('/static/assets/geo/countries-50m.geojson')).json();
    state.geoFeatures = geo.features;
    state.countryLayer = L.geoJSON(geo, {
      style: feature => countryStyle(feature),
      onEachFeature: (feature, layer) => {
        layer.on('mouseover', () => { layer.setStyle({ weight: 1.6, color: '#33e39b', fillOpacity: Math.max(0.5, countryStyle(feature).fillOpacity) }); layer.bringToFront(); });
        layer.on('mouseout', () => state.countryLayer.resetStyle(layer));
        layer.on('click', () => { map.fitBounds(layer.getBounds(), { padding: [30, 30], maxZoom: 5, animate: true }); selectCountry(feature.properties.iso_a2 || feature.properties.name); });
        layer.bindTooltip(() => tooltipFor(feature), { sticky: true, className: 'map-tip', direction: 'top' });
      },
    }).addTo(map);
    state.markerLayer = L.layerGroup().addTo(map);
  } catch (_) {
    $('#map-side').innerHTML = '<div class="map-side-empty"><strong>Country boundaries could not be loaded</strong><span>The bundled file frontend/assets/geo/countries-50m.geojson is missing or unreadable.</span></div>';
  }
  setTimeout(() => map.invalidateSize(), 120);
  window.addEventListener('resize', () => map.invalidateSize());
}
function resetMap(animate = true) { if (state.map) state.map.setView([24, 12], 1.6, { animate }); }
const VERDICT_COLOR = { malicious: '#e5484d', suspicious: '#f5a524', harmless: '#2fbf71' };
function geoFor(code) { return (state.geo?.countries || []).find(c => c.country_code === code); }
function countryStyle(feature) {
  const g = geoFor(feature.properties.iso_a2);
  if (g && VERDICT_COLOR[g.max_verdict]) return { color: '#3a4c60', weight: 0.8, fillColor: VERDICT_COLOR[g.max_verdict], fillOpacity: 0.32 };
  return { color: '#2a3a4c', weight: 0.6, fillColor: '#132130', fillOpacity: 0.9 };
}
function countryName(p) { return (state.lang === 'ru' && p.name_ru) || p.name; }
function tooltipFor(feature) {
  const p = feature.properties, g = geoFor(p.iso_a2);
  return `<b>${esc(countryName(p))}</b>${g ? `<br>${esc(g.observations)} observation(s) · max verdict ${esc(g.max_verdict)}` : ''}`;
}
async function loadGeo() {
  if (!state.map || !state.countryLayer) return;
  if (!state.geo) state.geo = await api('/threat-intel/geo');
  const countries = state.geo.countries || [];
  state.countryLayer.setStyle(countryStyle);
  state.markerLayer.clearLayers();
  const maxObs = Math.max(1, ...countries.map(c => c.observations));
  for (const c of countries) {
    const feature = state.geoFeatures.find(f => f.properties.iso_a2 === c.country_code);
    if (!feature) continue;
    const radius = 5 + 15 * Math.sqrt(c.observations / maxObs);
    const color = VERDICT_COLOR[c.max_verdict] || '#8b98a8';
    if (c.max_verdict === 'malicious') L.circleMarker(feature.properties.label, { radius: radius + 6, color, weight: 1, fillOpacity: 0, className: 'pulse', interactive: false }).addTo(state.markerLayer);
    L.circleMarker(feature.properties.label, { radius, color: '#0a0e13', weight: 2, fillColor: color, fillOpacity: 0.9 })
      .bindTooltip(`<b>${esc(countryName(feature.properties))}</b><br>${esc(c.observations)} observation(s), ${esc(c.indicators)} indicator(s)<br>malicious ${esc(c.malicious)} · suspicious ${esc(c.suspicious)}`, { className: 'map-tip' })
      .on('click', () => selectCountry(c.country_code)).addTo(state.markerLayer);
  }
  const has = countries.length > 0;
  $('#map-empty').hidden = has; $('#map-legend').hidden = !has;
  $('#map-basis').textContent = has ? `${state.geo.geolocated_observations} GEOLOCATED OBSERVATIONS` : 'GEOGRAPHY ONLY';
}
async function selectCountry(codeOrName, fetchObs = true) {
  state.selectedCountry = codeOrName;
  const feature = state.geoFeatures?.find(f => f.properties.iso_a2 === codeOrName || f.properties.name === codeOrName);
  if (!feature) return;
  const p = feature.properties, g = p.iso_a2 ? geoFor(p.iso_a2) : null;
  const side = $('#map-side');
  side.innerHTML = `<div class="country-name">${esc(countryName(p))}</div><div class="country-codes">${esc([p.iso_a2, p.iso_a3].filter(Boolean).join(' · ') || 'no ISO code')}</div>
    <div class="side-section"><h3>Geography</h3>${kvTable([['Continent', p.continent], ['Subregion', p.subregion],
      ['Population (est.)', p.pop_est ? `${fmtInt(p.pop_est)} (${p.pop_year})` : null]])}<p class="muted small">Source: Natural Earth.</p></div>
    <div class="side-section"><h3>Your intelligence observations</h3>${g ? `${kvTable([['Observations', g.observations], ['Distinct indicators', g.indicators],
      ['Malicious / suspicious / harmless', `${g.malicious} / ${g.suspicious} / ${g.harmless}`], ['Providers', (g.providers || []).join(', ')], ['Last seen', fmtTime(g.last_seen)]])}
      <ul class="obs-list" id="obs-list"><li class="muted">Loading…</li></ul>`
      : '<p class="muted small">No provider has attributed any indicator you looked up to this country. CyberShield does not show attack activity it has not observed.</p>'}</div>`;
  if (g && fetchObs && p.iso_a2) {
    try {
      const obs = await api(`/threat-intel/observations?country=${encodeURIComponent(p.iso_a2)}&limit=20`);
      const list = $('#obs-list');
      if (list) list.innerHTML = obs.map(o => `<li data-action="open-scan" data-id="${esc(o.scan_id)}" tabindex="0" role="button">
        <b class="mono">${esc(o.indicator)}</b><br><span class="muted">${esc(o.provider)} · ${esc(o.verdict)}${o.malicious_count != null ? ` · ${esc(o.malicious_count)} malicious` : ''} · ${esc(fmtTime(o.created_at))}</span></li>`).join('') || '<li class="muted">None</li>';
    } catch (err) { toast(err.message, 'error'); }
  }
}

/* ─────────────── Threat intel providers ─────────────── */
async function loadProviders() {
  try {
    const status = await api('/threat-intel/status');
    state.providers = status.providers || [];
    $('#provider-grid').innerHTML = state.providers.map(p => `<div class="provider"><div class="provider-name"><span>${esc(p.display_name || p.name)}</span>
      <span class="risk-badge ${p.configured ? 'low' : 'unknown'}">${p.configured ? 'configured' : 'not configured'}</span></div>
      <span class="muted small">Indicators: ${esc((p.supported_types || []).join(', '))}${p.supported_hash_types ? ` (${esc(p.supported_hash_types.join(', '))})` : ''}</span>
      ${p.configured ? '' : `<span class="muted small">Set <code>${esc(p.key_env_var)}</code> in .env to enable.</span>`}</div>`).join('');
    const configured = state.providers.filter(p => p.configured);
    $('#provider-picks').innerHTML = configured.length
      ? configured.map(p => `<label class="toggle"><input type="checkbox" value="${esc(p.name)}" checked /> <span>${esc(p.display_name || p.name)}</span></label>`).join('')
      : '<span class="muted small">No provider is configured, so a lookup will only classify and validate the indicator — nothing is sent externally.</span>';
  } catch (err) { toast(err.message, 'error'); }
}

/* ─────────────── History ─────────────── */
async function loadHistory(reset) {
  const h = state.history, host = $('#history-list');
  if (reset) { h.offset = 0; host.innerHTML = '<p class="muted">Loading…</p>'; }
  try {
    const items = await api(`/history/?limit=${h.pageSize}&offset=${h.offset}&scan_type=${h.type}&risk_level=${h.risk}&include_result=false`);
    const rows = items.map(i => `<div class="history-row" role="listitem" data-action="open-scan" data-id="${esc(i.id)}" tabindex="0">
      <span><span class="type-tag">${esc(MODULE_LABEL[i.scan_type] || i.scan_type)}</span></span>
      <span class="history-input" title="${esc(i.input_data)}">${esc(i.input_data || '—')}</span>
      <span class="muted small hide-md hide-sm">${esc(i.headline || '—')}</span>
      <span>${riskBadge(i.risk_level)}</span>
      <span class="muted small hide-sm">${esc(fmtTime(i.created_at))}${i.analysis_status === 'degraded' ? ' · degraded' : ''}</span>
      <button type="button" class="btn btn-ghost btn-sm btn-danger-ghost hide-sm" data-action="delete-scan" data-id="${esc(i.id)}">Delete</button></div>`).join('');
    if (reset) host.innerHTML = rows || '<div class="chart-empty">No scans match these filters.</div>';
    else host.insertAdjacentHTML('beforeend', rows);
    h.offset += items.length;
    $('#history-more').hidden = items.length < h.pageSize;
  } catch (err) { host.innerHTML = `<p class="muted">${esc(err.message)}</p>`; }
}
async function openDetail(id) {
  if (!id) return;
  try {
    const scan = await api(`/history/${id}`);
    state.detailId = id;
    $('#detail-title').textContent = `${MODULE_LABEL[scan.scan_type] || scan.scan_type} · scan #${scan.id}`;
    $('#detail-meta').textContent = `${fmtTime(scan.created_at)} · input: ${(scan.input_data || '').slice(0, 120)}`;
    const kind = KIND_BY_SCAN[scan.scan_type] || 'url';
    $('#detail-body').innerHTML = `<div class="report">${renderReport(kind, { ...scan.result, scan_id: scan.id }, { fromHistory: true })}</div>`;
    const dialog = $('#detail-dialog');
    if (!dialog.open) dialog.showModal();
  } catch (err) { toast(err.message, 'error'); }
}
async function deleteScan(id) {
  try {
    await api(`/history/${id}`, { method: 'DELETE' });
    toast('Scan deleted.', 'success');
    state.geo = null;
    if (state.section === 'history') loadHistory(true); else loadDashboard();
  } catch (err) { toast(err.message, 'error'); }
}

/* ─────────────── Health chips ─────────────── */
async function loadHealth() {
  try {
    const h = await api('/health');
    const ai = h.ai || {}, chipAi = $('#chip-ai');
    chipAi.className = `status-chip ${ai.available && ai.model_available ? 'ok' : ai.available ? 'warn' : 'off'}`;
    $('span', chipAi).textContent = ai.available && ai.model_available ? `AI · ${ai.configured_model}`
      : ai.available ? `AI · ${ai.configured_model} not installed` : 'AI offline · heuristics only';
    chipAi.title = ai.available ? `Ollama at ${ai.base_url}` : 'Ollama is not reachable; analyses run in degraded heuristic mode.';
    renderNativeStatus(h.capabilities?.native || {});
    renderLimits(h.limits);
    const providers = h.threat_intelligence?.providers || [], configured = providers.filter(p => p.configured).length;
    const chipTi = $('#chip-ti');
    chipTi.className = `status-chip ${configured ? 'ok' : ''}`;
    $('span', chipTi).textContent = configured ? `Intel · ${configured}/${providers.length} providers` : 'Intel · not configured';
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
    $('span', chip).textContent = `${down.length} feature${down.length > 1 ? 's' : ''} unavailable`;
    chip.title = down.map(c => `${c.feature}: ${c.failed_modules.join(', ')}${c.blocked_by_policy ? ' (blocked by Windows Application Control)' : ''}`).join('\n')
      + (blocked ? '\nSee README: "Windows: blocked native libraries".' : '');
  }
  const media = down.filter(c => c.name === 'media_image' || c.name === 'media_video');
  const notice = $('#df-native');
  notice.hidden = !media.length;
  notice.innerHTML = media.map(c => `<div><strong>${esc(c.feature)} is unavailable.</strong> ${esc(c.blocked_by_policy
    ? `Windows Application Control blocked ${c.failed_modules.join(', ')}. Other modules are unaffected; see README "Windows: blocked native libraries".`
    : `Could not load ${c.failed_modules.join(', ')}: ${c.error || 'unknown error'}`)}</div>`).join('');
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
document.addEventListener('DOMContentLoaded', () => {
  let lang = 'en';
  try { lang = localStorage.getItem('cs-lang') || 'en'; } catch (_) { /* ignore */ }
  setLang(lang);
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
  $('#url-input').addEventListener('keydown', e => { if (e.key === 'Enter') ACTION_HANDLERS['run-url'](); });
  $('#ioc-input').addEventListener('keydown', e => { if (e.key === 'Enter') ACTION_HANDLERS['run-ioc'](); });
  $('#text-input').addEventListener('input', e => { $('#text-count').textContent = fmtInt(e.target.value.length); });
  $$('.tab').forEach(tab => tab.addEventListener('click', () => {
    $$('.tab').forEach(t => { const on = t === tab; t.classList.toggle('active', on); t.setAttribute('aria-selected', String(on)); $(`#${t.dataset.tab}`).hidden = !on; });
  }));
  bindFilePicker('#df-drop', '#df-file', '#df-drop-body', '#df-selected', 'deepfake', true);
  bindFilePicker('#rw-drop', '#rw-file-input', '#rw-drop-body', '#rw-selected', 'ransomware', false);
  bindSegmented('#hist-type', 'type'); bindSegmented('#hist-risk', 'risk');
  $('#detail-dialog').addEventListener('click', e => { if (e.target === e.currentTarget) e.currentTarget.close(); });
  let resizeTimer;
  window.addEventListener('resize', () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => { if (state.section === 'dashboard') api('/history/timeline?days=30').then(renderTrend).catch(() => {}); }, 250); });
  window.addEventListener('hashchange', () => navigate(location.hash.slice(1), { updateHash: false }));
  navigate(location.hash.slice(1) || 'dashboard', { updateHash: false });
  loadHealth();
  renderEvaluationPanels();
});
})();

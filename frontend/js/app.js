const API = '/api';

// ── Language ──────────────────────────────────────────────
const LANG = {
  en: {
    nav_dashboard: 'Dashboard',
    nav_url: 'URL Check',
    nav_text: 'Email Analysis',
    nav_deepfake: 'Deepfake Detection',
    nav_ransomware: 'Ransomware Detection',
    nav_history: 'History',
    dash_title: 'Overview',
    dash_subtitle: 'AI-powered threat detection dashboard',
    dash_total: 'Total Scans',
    dash_high: 'High Risk',
    dash_medium: 'Medium Risk',
    dash_low: 'Low Risk',
    url_title: 'URL Phishing Check',
    url_subtitle: 'Analyze a URL for phishing indicators using Gemma3:4b',
    url_label: 'URL to analyze',
    url_placeholder: 'https://example.com/login',
    url_btn: 'Analyze URL',
    text_title: 'Email / Message Analysis',
    text_subtitle: 'Detect phishing tactics in email or message content',
    text_label: 'Paste email or message text',
    text_placeholder: 'Dear user, your account has been suspended. Click here to verify...',
    text_btn: 'Analyze Text',
    deepfake_title: 'Deepfake Detection',
    deepfake_subtitle: 'Upload an image or video to detect AI-generated manipulation',
    deepfake_upload: 'Click or drag & drop a file here',
    deepfake_hint: 'Supported: JPG, PNG, WEBP, MP4, AVI, MOV (max 100MB)',
    deepfake_btn: 'Analyze File',
    ransomware_title: 'Ransomware Detection',
    ransomware_subtitle: 'Analyze file behavior and patterns to detect ransomware indicators',
    ransomware_label: 'Analyze ransomware indicators',
    ransomware_placeholder: 'Enter file behavior logs, registry changes, or file characteristics...',
    ransomware_btn: 'Analyze',
    hist_title: 'Scan History',
    hist_subtitle: 'All previous analysis results',
    hist_filter_all: 'All',
    hist_filter_url: 'URL',
    hist_filter_text: 'Email',
    hist_filter_df: 'Deepfake',
    hist_filter_ransomware: 'Ransomware',
    hist_empty: 'No scans yet. Run your first analysis.',
    analyzing: 'Analyzing with Gemma3:4b...',
    result_safe: 'No strong indicators detected',
    result_phishing: 'Phishing Detected',
    result_deepfake: 'Deepfake Detected',
    result_genuine: 'No manipulation indicators identified',
    indicators_title: 'Indicators Found',
    no_indicators: 'No specific indicators found.',
    risk_high: 'HIGH RISK',
    risk_medium: 'MEDIUM RISK',
    risk_low: 'LOW RISK',
    confidence: 'Confidence',
    err_empty_url: 'Please enter a URL',
    err_empty_text: 'Please enter some text',
    err_no_file: 'Please select a file',
    err_server: 'Server error. Is the backend running?',
    delete: 'Delete',
  },
  ru: {
    nav_dashboard: 'Главная',
    nav_url: 'Проверка URL',
    nav_text: 'Анализ писем',
    nav_deepfake: 'Дипфейк',
    nav_ransomware: 'Обнаружение вредоноса',
    nav_history: 'История',
    dash_title: 'Обзор',
    dash_subtitle: 'Дашборд обнаружения угроз на основе ИИ',
    dash_total: 'Всего проверок',
    dash_high: 'Высокий риск',
    dash_medium: 'Средний риск',
    dash_low: 'Низкий риск',
    url_title: 'Проверка URL на фишинг',
    url_subtitle: 'Анализ URL-адреса с помощью Gemma3:4b',
    url_label: 'URL для анализа',
    url_placeholder: 'https://example.com/login',
    url_btn: 'Проверить URL',
    text_title: 'Анализ письма / сообщения',
    text_subtitle: 'Обнаружение фишинговых приёмов в тексте письма',
    text_label: 'Вставьте текст письма или сообщения',
    text_placeholder: 'Уважаемый пользователь, ваш аккаунт заблокирован. Нажмите здесь для верификации...',
    text_btn: 'Анализировать',
    deepfake_title: 'Обнаружение дипфейков',
    deepfake_subtitle: 'Загрузите изображение или видео для проверки на ИИ-манипуляцию',
    deepfake_upload: 'Нажмите или перетащите файл сюда',
    deepfake_hint: 'Поддерживается: JPG, PNG, WEBP, MP4, AVI, MOV (макс. 100МБ)',
    deepfake_btn: 'Проверить файл',
    ransomware_title: 'Обнаружение вредоноса',
    ransomware_subtitle: 'Анализ поведения файла и закономерностей для обнаружения индикаторов вредоноса',
    ransomware_label: 'Анализ индикаторов вредоноса',
    ransomware_placeholder: 'Введите логи поведения файла, изменения реестра или характеристики файла...',
    ransomware_btn: 'Анализировать',
    hist_title: 'История проверок',
    hist_filter_ransomware: 'Вредонос',
    hist_subtitle: 'Все предыдущие результаты анализа',
    hist_filter_all: 'Все',
    hist_filter_url: 'URL',
    hist_filter_text: 'Письма',
    hist_filter_df: 'Дипфейк',
    hist_empty: 'Проверок ещё нет. Запустите первый анализ.',
    analyzing: 'Анализирую с Gemma3:4b...',
    result_safe: 'Сильные признаки не обнаружены',
    result_phishing: 'Обнаружен фишинг',
    result_deepfake: 'Обнаружен дипфейк',
    result_genuine: 'Признаки манипуляции не выявлены',
    indicators_title: 'Обнаруженные признаки',
    no_indicators: 'Конкретных признаков не найдено.',
    risk_high: 'ВЫСОКИЙ РИСК',
    risk_medium: 'СРЕДНИЙ РИСК',
    risk_low: 'НИЗКИЙ РИСК',
    confidence: 'Уверенность',
    err_empty_url: 'Введите URL-адрес',
    err_empty_text: 'Введите текст для анализа',
    err_no_file: 'Выберите файл',
    err_server: 'Ошибка сервера. Запущен ли бэкенд?',
    delete: 'Удалить',
  },
};

let currentLang = 'en';
let currentSection = 'dashboard';
let selectedFile = null;
let historyFilter = 'all';

// ── Init ──────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  setLang('en');
  navigate('dashboard');
  loadStats();
  setupUploadZone();

  document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', e => {
      e.preventDefault();
      navigate(item.dataset.section);
    });
  });

  document.querySelectorAll('.filter-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      historyFilter = btn.dataset.filter;
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      loadHistory();
    });
  });
});

// ── Language ──────────────────────────────────────────────
function setLang(lang) {
  currentLang = lang;
  document.querySelectorAll('[data-lang-key]').forEach(el => {
    const key = el.dataset.langKey;
    if (LANG[lang][key] !== undefined) el.textContent = LANG[lang][key];
  });
  document.querySelectorAll('[data-lang-placeholder]').forEach(el => {
    const key = el.dataset.langPlaceholder;
    if (LANG[lang][key] !== undefined) el.placeholder = LANG[lang][key];
  });
  document.querySelectorAll('.lang-btn').forEach(b => {
    b.classList.toggle('active', b.dataset.lang === lang);
  });
}

function t(key) { return LANG[currentLang][key] || key; }

// ── Navigation ────────────────────────────────────────────
function navigate(section) {
  currentSection = section;
  document.querySelectorAll('.section').forEach(s => { s.classList.remove('active','entering'); });
  const targetSection = document.getElementById(section);
  targetSection.classList.add('active','entering');
  requestAnimationFrame(() => targetSection.classList.remove('entering'));
  document.querySelectorAll('.nav-item').forEach(item => {
    item.classList.toggle('active', item.dataset.section === section);
  });
  document.querySelectorAll('.module-pill').forEach(item => item.classList.toggle('active', item.dataset.target === section));
  window.scrollTo({top: 0, behavior: 'smooth'});
  if (section === 'dashboard') { loadStats(); initThreatMap(); }
  if (section === 'history') loadHistory();
}


// ── Interactive world map (geographic profile; no invented threat telemetry) ──
let threatMap = null;
let countryLayer = null;
async function initThreatMap() {
  const host = document.getElementById('threat-map');
  if (!host || threatMap || !window.L) return;
  threatMap = L.map(host, {worldCopyJump:true, scrollWheelZoom:false, minZoom:1.4}).setView([22, 12], 1.55);
  // OpenStreetMap's public tile service requires no API key. The previous
  // CARTO endpoint rendered an API-key watermark and made the map unusable.
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    attribution: '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap contributors</a>',
    maxZoom: 7,
    crossOrigin: true
  }).addTo(threatMap);
  try {
    const response = await fetch('https://raw.githubusercontent.com/datasets/geo-countries/master/data/countries.geojson');
    if (!response.ok) throw new Error('Country boundary source unavailable');
    const geo = await response.json();
    countryLayer = L.geoJSON(geo, {
      style: {color:'#4c7898', weight:0.8, fillColor:'#102b3d', fillOpacity:0.24},
      onEachFeature: (feature, layer) => {
        const props = feature.properties || {};
        const name = props.ADMIN || props.name || props.NAME || 'Unknown country';
        const iso = props.ISO_A3 || props.ISO3 || props.iso_a3 || 'N/A';
        layer.on('mouseover', () => layer.setStyle({color:'#42f5d7', weight:2, fillColor:'#087f79', fillOpacity:0.48}));
        layer.on('mouseout', () => countryLayer.resetStyle(layer));
        layer.on('click', () => {
          threatMap.fitBounds(layer.getBounds(), {padding:[32,32], maxZoom:5, animate:true, duration:1.1});
          const panel = document.getElementById('map-country-info');
          panel.innerHTML = `<strong>${escapeHtml(name)} <small>${escapeHtml(iso)}</small></strong><span>Country selected. The map is interactive geography; CyberShield has no verified country-level attack telemetry connected, so no attack counts are displayed.</span>`;
        });
      }
    }).addTo(threatMap);
  } catch (err) {
    document.getElementById('map-country-info').innerHTML = '<strong>Country boundaries unavailable</strong><span>Check the network connection. The map does not substitute sample data for live intelligence.</span>';
  }
  setTimeout(() => threatMap.invalidateSize(), 250);
  window.addEventListener('resize', () => threatMap && threatMap.invalidateSize());
}

// ── URL Check ─────────────────────────────────────────────
async function checkUrl() {
  const input = document.getElementById('url-input').value.trim();
  if (!input) { showToast(t('err_empty_url'), 'error'); return; }

  setLoading('url', true);
  clearResult('url');

  try {
    const res = await fetch(`${API}/url/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: input }),
    });
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    showPhishingResult('url', data, data.is_phishing);
  } catch (e) {
    showToast(t('err_server') + ' ' + e.message, 'error');
  } finally {
    setLoading('url', false); loadStats();
  }
}

// ── Text Check ────────────────────────────────────────────
async function checkText() {
  const input = document.getElementById('text-input').value.trim();
  if (!input) { showToast(t('err_empty_text'), 'error'); return; }

  setLoading('text', true);
  clearResult('text');

  try {
    const res = await fetch(`${API}/text/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: input }),
    });
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    showPhishingResult('text', data, data.is_phishing);
  } catch (e) {
    showToast(t('err_server') + ' ' + e.message, 'error');
  } finally {
    setLoading('text', false); loadStats();
  }
}

async function checkRansomware() {
  const input = document.getElementById('ransomware-input').value.trim();
  if (!input) { showToast('Please enter ransomware indicators to analyze', 'error'); return; }

  setLoading('ransomware', true);
  clearResult('ransomware');

  try {
    const res = await fetch(`${API}/ransomware/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: input }),
    });
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    showRansomwareResult(data);
  } catch (e) {
    showToast(t('err_server') + ' ' + e.message, 'error');
  } finally {
    setLoading('ransomware', false); loadStats();
  }
}

// ── Deepfake Check ────────────────────────────────────────
function setupUploadZone() {
  const zone = document.getElementById('upload-zone');
  const fileInput = document.getElementById('file-input');

  zone.addEventListener('click', event => { if (event.target !== fileInput) fileInput.click(); });
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('dragover'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
  zone.addEventListener('drop', e => {
    e.preventDefault();
    zone.classList.remove('dragover');
    const file = e.dataTransfer.files[0];
    if (file) handleFileSelect(file);
  });
  fileInput.addEventListener('change', () => {
    if (fileInput.files[0]) handleFileSelect(fileInput.files[0]);
  });
}

function handleFileSelect(file) {
  selectedFile = file;
  const zone = document.getElementById('upload-zone');
  const fileInput = document.getElementById('file-input');
  zone.innerHTML = `
    <svg width="28" height="28" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24">
      <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/>
    </svg>
    <p style="color:var(--success);font-weight:600">${escapeHtml(file.name)}</p>
    <p class="upload-hint">${(file.size / 1024 / 1024).toFixed(2)} MB — click to change</p>
  `;
  // Preserve the original input node so users can change the selected file repeatedly.
  zone.appendChild(fileInput);
}

async function checkDeepfake() {
  if (!selectedFile) { showToast(t('err_no_file'), 'error'); return; }

  setLoading('deepfake', true);
  clearResult('deepfake');

  const formData = new FormData();
  formData.append('file', selectedFile);

  try {
    const res = await fetch(`${API}/deepfake/check`, { method: 'POST', body: formData });
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    showDeepfakeResult(data);
  } catch (e) {
    showToast(t('err_server') + ' ' + e.message, 'error');
  } finally {
    setLoading('deepfake', false); loadStats();
  }
}

// ── Safe rendering helpers ─────────────────────────────────
function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[char]));
}

function resultMeta(data) {
  const status = data.analysis_status || 'legacy';
  const method = data.analysis_method || 'legacy-analysis';
  const confidence = data.confidence || 'not reported';
  return `<div class="result-meta"><span>Status: ${escapeHtml(status)}</span><span>Method: ${escapeHtml(method)}</span><span>Qualitative confidence: ${escapeHtml(confidence)}</span>${data.confidence_basis ? `<span>Basis: ${escapeHtml(data.confidence_basis)}</span>` : ''}</div>
    <p style="font-size:12px;color:var(--text-muted);margin-top:8px">${escapeHtml(data.confidence_note || 'Confidence is qualitative, not a calibrated probability.')} ${escapeHtml(data.disclaimer || 'A low-risk result does not prove the input is safe.')}</p>`;
}

function confusionMatrixHtml(data, detectorLabel) {
  // Only render measured counts if a reproducible labelled hold-out evaluation
  // is supplied by the backend. A single live scan cannot produce TP/FP/FN/TN.
  const m = data && data.evaluation_metrics && data.evaluation_metrics.confusion_matrix;
  const valid = m && ['tp','fp','fn','tn'].every(k => Number.isInteger(Number(m[k])) && Number(m[k]) >= 0);
  const cells = valid
    ? [['TP',m.tp],['FP',m.fp],['FN',m.fn],['TN',m.tn]]
    : [['TP','—'],['FP','—'],['FN','—'],['TN','—']];
  const status = valid ? 'BENCHMARK MEASURED' : 'NOT YET MEASURED';
  const note = valid
    ? `Labelled evaluation dataset: ${escapeHtml(data.evaluation_metrics.dataset_name || 'dataset not named')}.`
    : 'A live scan is not a labelled benchmark. Configure a labelled hold-out dataset and run evaluation before TP, FP, FN, TN, precision, recall or F1 can be reported.';
  return `<section class="result-evaluation" aria-label="${escapeHtml(detectorLabel)} confusion matrix">
    <div class="evaluation-head"><strong>Model evaluation · Confusion matrix</strong><span class="evaluation-status ${valid?'measured':''}">${status}</span></div>
    <p>${note}</p>
    <div class="confusion-grid">${cells.map(([label,value])=>`<div class="confusion-cell"><b>${label}</b><strong>${value}</strong></div>`).join('')}</div>
    ${valid ? `<div class="evaluation-metrics"><span>Precision <b>${escapeHtml(m.precision ?? '—')}</b></span><span>Recall <b>${escapeHtml(m.recall ?? '—')}</b></span><span>F1 <b>${escapeHtml(m.f1 ?? '—')}</b></span></div>` : ''}
  </section>`;
}

function evidenceHtml(data) {
  const evidence = Array.isArray(data.evidence) ? data.evidence : [];
  if (!evidence.length) return '';
  return `<p class="indicators-title" style="margin-top:14px">Supporting evidence</p><ul class="evidence-list">${evidence.map(item => `<li><strong>${escapeHtml(item.indicator || 'Evidence')}:</strong> ${escapeHtml(item.evidence || '')}</li>`).join('')}</ul>`;
}

// ── Result Rendering ──────────────────────────────────────
function showPhishingResult(section, data, isPhishing) {
  const box = document.getElementById(`${section}-result`);
  const riskLevel = data.risk_level || 'low';
  const headerClass = riskLevel === 'high' ? 'danger' : riskLevel === 'medium' ? 'medium' : 'safe';
  const icon = isPhishing
    ? `<svg width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z"/></svg>`
    : `<svg width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z"/></svg>`;

  const title = isPhishing ? t('result_phishing') : t('result_safe');
  const badgeClass = riskLevel === 'high' ? 'badge-high' : riskLevel === 'medium' ? 'badge-medium' : 'badge-low';
  const badgeText = riskLevel === 'high' ? t('risk_high') : riskLevel === 'medium' ? t('risk_medium') : t('risk_low');

  const indicators = data.indicators || [];
  const indicatorsHtml = indicators.length
    ? `<p class="indicators-title">${t('indicators_title')}</p>
       <ul class="indicator-list">${indicators.map(i => `<li class="indicator-item"><span class="indicator-dot"></span>${escapeHtml(i)}</li>`).join('')}</ul>`
    : `<p style="color:var(--text-muted);font-size:13px">${t('no_indicators')}</p>`;

  box.innerHTML = `
    <div class="result-header ${headerClass}">
      ${icon} ${title}
      <span class="badge ${badgeClass}" style="margin-left:auto">${badgeText}</span>
    </div>
    <div class="result-body">
      <p class="result-explanation">${escapeHtml(data.explanation || '')}</p>
      ${indicatorsHtml}
      ${evidenceHtml(data)}
      ${resultMeta(data)}
      ${confusionMatrixHtml(data, section === 'url' ? 'URL detector' : 'Text detector')}
    </div>
  `;
  box.classList.add('visible');
}

function showDeepfakeResult(data) {
  const box = document.getElementById('deepfake-result');
  const isDeepfake = data.is_deepfake;
  const confidence = data.confidence || 'low';
  const headerClass = data.risk_level === 'high' || isDeepfake ? 'danger' : data.risk_level === 'medium' ? 'medium' : 'safe';
  const icon = isDeepfake
    ? `<svg width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>`
    : `<svg width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z"/></svg>`;

  const title = isDeepfake ? t('result_deepfake') : t('result_genuine');
  const confidenceBadge = confidence === 'high' ? 'badge-high' : confidence === 'medium' ? 'badge-medium' : 'badge-low';

  const indicators = data.indicators || [];
  const indicatorsHtml = indicators.length
    ? `<p class="indicators-title">${t('indicators_title')}</p>
       <ul class="indicator-list">${indicators.map(i => `<li class="indicator-item"><span class="indicator-dot"></span>${escapeHtml(i)}</li>`).join('')}</ul>`
    : `<p style="color:var(--text-muted);font-size:13px">${t('no_indicators')}</p>`;

  const extraInfo = data.media_type === 'video' && data.frames_analyzed
    ? `<p style="font-size:12px;color:var(--text-muted);margin-top:10px">Frames analyzed: ${escapeHtml(data.frames_analyzed)} — Deepfake frames: ${escapeHtml(data.deepfake_frames)}</p>`
    : '';

  box.innerHTML = `
    <div class="result-header ${headerClass}">
      ${icon} ${title}
      <span class="badge ${confidenceBadge}" style="margin-left:auto">${t('confidence')}: ${confidence.toUpperCase()}</span>
    </div>
    <div class="result-body">
      <p class="result-explanation">${escapeHtml(data.explanation || '')}</p>
      ${indicatorsHtml}
      ${evidenceHtml(data)}
      ${resultMeta(data)}
      ${confusionMatrixHtml(data, 'Deepfake detector')}
      ${extraInfo}
    </div>
  `;
  box.classList.add('visible');
}

function showRansomwareResult(data, targetId = 'ransomware-result') {
  const box = document.getElementById(targetId);
  const isRansomware = data.is_ransomware;
  const riskLevel = data.risk_level || 'low';
  const family = data.ransomware_family || 'Unknown';
  const headerClass = riskLevel === 'high' ? 'danger' : riskLevel === 'medium' ? 'medium' : 'safe';
  const icon = isRansomware
    ? `<svg width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z"/></svg>`
    : `<svg width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z"/></svg>`;

  const title = isRansomware ? `Ransomware Detected: ${escapeHtml(family)}` : 'No strong ransomware indicators detected';
  const badgeClass = riskLevel === 'high' ? 'badge-high' : riskLevel === 'medium' ? 'badge-medium' : 'badge-low';
  const badgeText = riskLevel === 'high' ? t('risk_high') : riskLevel === 'medium' ? t('risk_medium') : t('risk_low');

  const indicators = data.indicators || [];
  const indicatorsHtml = indicators.length
    ? `<p class="indicators-title">${t('indicators_title')}</p>
       <ul class="indicator-list">${indicators.map(i => `<li class="indicator-item"><span class="indicator-dot"></span>${escapeHtml(i)}</li>`).join('')}</ul>`
    : `<p style="color:var(--text-muted);font-size:13px">${t('no_indicators')}</p>`;

  box.innerHTML = `
    <div class="result-header ${headerClass}">
      ${icon} ${title}
      <span class="badge ${badgeClass}" style="margin-left:auto">${badgeText}</span>
    </div>
    <div class="result-body">
      <p class="result-explanation">${escapeHtml(data.explanation || '')}</p>
      ${indicatorsHtml}
      ${evidenceHtml(data)}
      ${resultMeta(data)}\n      ${confusionMatrixHtml(data, 'Ransomware detector')}
    </div>
  `;
  box.classList.add('visible');
}

// ── Stats / Dashboard ─────────────────────────────────────
async function loadStats() {
  try {
    const res = await fetch(`${API}/history/stats`);
    const data = await res.json();
    document.getElementById('stat-total').textContent = data.total_scans;
    document.getElementById('stat-high').textContent = data.high_risk;
    document.getElementById('stat-medium').textContent = data.medium_risk;
    document.getElementById('stat-low').textContent = data.low_risk;
    document.getElementById('stat-url').textContent = data.by_type.url;
    document.getElementById('stat-text').textContent = data.by_type.text;
    document.getElementById('stat-deepfake').textContent = data.by_type.deepfake;
    document.getElementById('stat-ransomware').textContent = data.by_type.ransomware || 0;
    document.getElementById('stat-ransomware-file').textContent = data.by_type.ransomware_file || 0;
    drawDashboardCharts(data);
    const healthResponse = await fetch(`${API}/health`);
    if (healthResponse.ok) {
      const health = await healthResponse.json();
      const status = health.ai;
      const statusEl = document.getElementById('ai-status');
      if (status.available && status.model_available) statusEl.textContent = `Connected · ${status.configured_model} available locally.`;
      else if (status.available) statusEl.textContent = `Ollama is running, but ${status.configured_model} is not installed. Heuristic fallback will be used.`;
      else statusEl.textContent = 'Ollama is unavailable. Heuristic fallback is active; results will be marked degraded.';
    }
  } catch (e) { /* server might not be ready */ }
}


// Charts use only aggregate counts returned by /api/history/stats.
function drawDashboardCharts(stats) {
  const risk = [
    {label:'High', value:Number(stats.high_risk||0), color:'#f85149'},
    {label:'Medium', value:Number(stats.medium_risk||0), color:'#d29922'},
    {label:'Low', value:Number(stats.low_risk||0), color:'#3fb950'},
    {label:'Unclassified', value:Number(stats.unclassified||0), color:'#718096'}
  ];
  const types = [
    {label:'URL',value:Number(stats.by_type?.url||0)},
    {label:'Email / Text',value:Number(stats.by_type?.text||0)},
    {label:'Deepfake',value:Number(stats.by_type?.deepfake||0)},
    {label:'Ransomware',value:Number(stats.by_type?.ransomware||0)},
    {label:'Static file',value:Number(stats.by_type?.ransomware_file||0)}
  ];
  drawDonut('risk-chart', risk);
  drawBars('type-chart', types);
}
function canvasContext(id) {
  const canvas=document.getElementById(id); if(!canvas) return null;
  const ratio=window.devicePixelRatio||1, width=canvas.clientWidth||500, height=230;
  canvas.width=width*ratio; canvas.height=height*ratio;
  const ctx=canvas.getContext('2d'); ctx.scale(ratio,ratio); return {ctx,width,height};
}
function drawDonut(id, items) {
  const c=canvasContext(id); if(!c)return; const {ctx,width,height}=c;
  const total=items.reduce((s,x)=>s+x.value,0), cx=width/2, cy=height/2-4, radius=68, thick=19;
  ctx.clearRect(0,0,width,height);
  ctx.lineWidth=thick; ctx.lineCap='butt';
  if(!total){ctx.strokeStyle='#30363d';ctx.beginPath();ctx.arc(cx,cy,radius,0,Math.PI*2);ctx.stroke();}
  else {let a=-Math.PI/2;items.forEach(x=>{if(!x.value)return;const next=a+x.value/total*Math.PI*2;ctx.strokeStyle=x.color;ctx.beginPath();ctx.arc(cx,cy,radius,a,next);ctx.stroke();a=next;});}
  ctx.textAlign='center';ctx.fillStyle='#e6edf3';ctx.font='700 25px Segoe UI';ctx.fillText(String(total),cx,cy+5);
  ctx.fillStyle='#8b949e';ctx.font='11px Segoe UI';ctx.fillText('TOTAL',cx,cy+23);
  const legendY=height-16, gap=Math.min(145,(width-30)/items.length), start=cx-gap*(items.length-1)/2;
  items.forEach((x,i)=>{const px=start+i*gap;ctx.fillStyle=x.color;ctx.fillRect(px-26,legendY-8,7,7);ctx.fillStyle='#9da7b3';ctx.font='10px Segoe UI';ctx.textAlign='left';ctx.fillText(`${x.label} ${x.value}`,px-15,legendY);});
}
function drawBars(id, items) {
  const c=canvasContext(id);if(!c)return;const {ctx,width,height}=c;
  ctx.clearRect(0,0,width,height);const max=Math.max(1,...items.map(x=>x.value)), left=28, bottom=height-36, top=18, plotW=width-left-12, plotH=bottom-top;
  ctx.strokeStyle='#30363d';ctx.lineWidth=1;ctx.beginPath();ctx.moveTo(left,top);ctx.lineTo(left,bottom);ctx.lineTo(width-10,bottom);ctx.stroke();
  const slot=plotW/items.length, barW=Math.min(38,slot*.48);
  items.forEach((x,i)=>{const h=(x.value/max)*(plotH-8), bx=left+i*slot+(slot-barW)/2, by=bottom-h;ctx.fillStyle='#58a6ff';ctx.fillRect(bx,by,barW,h);ctx.fillStyle='#e6edf3';ctx.font='10px Segoe UI';ctx.textAlign='center';ctx.fillText(String(x.value),bx+barW/2,Math.max(12,by-5));ctx.fillStyle='#8b949e';ctx.font='10px Segoe UI';ctx.fillText(x.label,bx+barW/2,bottom+16);});
}
window.addEventListener('resize',()=>{if(currentSection==='dashboard')loadStats();});

// ── History ───────────────────────────────────────────────
async function loadHistory() {
  const container = document.getElementById('history-list');
  container.innerHTML = `<div style="color:var(--text-muted);font-size:13px;padding:16px 0">Loading...</div>`;

  try {
    const res = await fetch(`${API}/history/?limit=80&scan_type=${historyFilter}`);
    const items = await res.json();

    if (!items.length) {
      container.innerHTML = `
        <div class="empty-state">
          <svg width="40" height="40" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" d="M20.25 7.5l-.625 10.632a2.25 2.25 0 01-2.247 2.118H6.622a2.25 2.25 0 01-2.247-2.118L3.75 7.5M10 11.25h4M3.375 7.5h17.25c.621 0 1.125-.504 1.125-1.125v-1.5c0-.621-.504-1.125-1.125-1.125H3.375c-.621 0-1.125.504-1.125 1.125v1.5c0 .621.504 1.125 1.125 1.125z"/>
          </svg>
          <p>${t('hist_empty')}</p>
        </div>`;
      return;
    }

    container.innerHTML = items.map(item => {
      const risk = item.risk_level || 'low';
      const badgeClass = risk === 'high' ? 'badge-high' : risk === 'medium' ? 'badge-medium' : 'badge-low';
      const typeClass = `type-${escapeHtml(item.scan_type)}`;
      const typeLabel = item.scan_type.toUpperCase();
      const date = item.created_at ? new Date(item.created_at).toLocaleString() : '—';
      const preview = (item.input_data || '').substring(0, 80);

      return `
        <div class="history-item">
          <span class="history-type-badge ${typeClass}">${escapeHtml(typeLabel)}</span>
          <span class="history-input" title="${escapeHtml(item.input_data)}">${escapeHtml(preview)}</span>
          <span class="badge ${badgeClass}">${risk.toUpperCase()}</span>
          <div style="display:flex;align-items:center;gap:10px">
            <span class="history-time">${date}</span>
            <button class="btn btn-ghost btn-sm" onclick="deleteScan(${item.id})">${t('delete')}</button>
          </div>
        </div>`;
    }).join('');
  } catch (e) {
    container.innerHTML = `<div style="color:var(--danger);font-size:13px">${t('err_server')}</div>`;
  }
}

async function deleteScan(id) {
  try {
    await fetch(`${API}/history/${id}`, { method: 'DELETE' });
    loadHistory();
    loadStats();
  } catch (e) { showToast(t('err_server'), 'error'); }
}

// ── Static ransomware file triage ─────────────────────────
async function checkRansomwareFile() {
  const input = document.getElementById('ransomware-file-input');
  const file = input.files && input.files[0];
  if (!file) { showToast('Select a file to analyze', 'error'); return; }
  if (file.size > 25 * 1024 * 1024) { showToast('File exceeds the 25 MB limit', 'error'); return; }
  setLoading('ransomware-file', true);
  clearResult('ransomware-file');
  const form = new FormData();
  form.append('file', file);
  try {
    const response = await fetch(`${API}/ransomware/file-check`, { method: 'POST', body: form });
    if (!response.ok) throw new Error(await response.text());
    const data = await response.json();
    showRansomwareResult(data, 'ransomware-file-result');
  } catch (error) {
    showToast(t('err_server') + ' ' + error.message, 'error');
  } finally {
    setLoading('ransomware-file', false);
    loadStats();
  }
}

// ── Optional external IOC enrichment ─────────────────────
async function lookupIOC() {
  const value = document.getElementById('ioc-input').value.trim();
  if (!value) { showToast('Enter an IOC first', 'error'); return; }
  setLoading('ioc', true);
  clearResult('ioc');
  try {
    const response = await fetch(`${API}/threat-intel/lookup`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ indicator: value })
    });
    if (!response.ok) throw new Error(await response.text());
    const data = await response.json();
    const box = document.getElementById('ioc-result');
    const stats = data.last_analysis_stats || {};
    const body = data.lookup_status === 'completed'
      ? `<p class="result-explanation">VirusTotal reported ${escapeHtml(data.malicious || 0)} malicious and ${escapeHtml(data.suspicious || 0)} suspicious detections across reporting engines.</p><p>Type: ${escapeHtml(data.indicator_type)} · Status: ${escapeHtml(data.lookup_status)}</p><pre>${escapeHtml(JSON.stringify(stats, null, 2))}</pre>`
      : `<p class="result-explanation">${escapeHtml(data.message || `Lookup status: ${data.lookup_status}`)}</p><p>Type: ${escapeHtml(data.indicator_type)} · Provider: ${escapeHtml(data.provider)}</p>`;
    box.innerHTML = `<div class="result-header medium">Threat intelligence lookup</div><div class="result-body"><p><strong>Indicator:</strong> ${escapeHtml(data.indicator)}</p>${body}<p style="font-size:12px;color:var(--text-muted);margin-top:12px">External reputation is contextual and may be incomplete or outdated.</p></div>`;
    box.classList.add('visible');
  } catch (error) {
    showToast('IOC lookup failed: ' + error.message, 'error');
  } finally { setLoading('ioc', false); }
}

// ── Helpers ───────────────────────────────────────────────
function setLoading(section, on) {
  const btn = document.getElementById(`${section}-btn`);
  const spinner = document.getElementById(`${section}-loading`);
  if (btn) btn.disabled = on;
  if (spinner) spinner.classList.toggle('visible', on);
}

function clearResult(section) {
  const box = document.getElementById(`${section}-result`);
  if (box) { box.innerHTML = ''; box.classList.remove('visible'); }
}

function showToast(msg, type = 'error') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = `toast ${type} show`;
  setTimeout(() => el.classList.remove('show'), 3500);
}

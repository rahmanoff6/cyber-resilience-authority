# Cyber Resilience Authority 5.2.0

**An AI-assisted, local-first platform for cyber-threat triage with explainable results.**
Created and owned by Akbar Abdurahmonov. Runs under ICTI (International Cybersecurity and Technology Investigation). Formerly CyberShield: settings keep the
`CYBERSHIELD_` prefix and the database keeps the name `cybershield.db`, so an existing installation upgrades as it is.

Cyber Resilience Authority analyses URLs, emails/messages, images/videos, ransom notes, suspicious files and
memory-dump features, and enriches indicators with external threat intelligence when you
explicitly ask it to. A Command Center shows a live map built from public threat feeds, a
clearly labelled attack simulation, this computer's live resource use and every ML model's
reported accuracy.
Each result says what was detected, the exact evidence, which method produced it and which
checks passed or raised a flag.

<p align="center"><a href="https://www.youtube.com/watch?v=9JEH4dDfvUs&t=31s"><img src="https://img.youtube.com/vi/9JEH4dDfvUs/maxresdefault.jpg" width="640" alt="Cyber Resilience Authority: full platform overview video on YouTube"></a></p>
<p align="center"><b><a href="https://www.youtube.com/watch?v=9JEH4dDfvUs&t=31s">Watch the platform overview video on YouTube</a></b></p>

## User Book and video

* **User Book (PDF):** [`docs/Cyber_Resilience_Authority_User_Book.pdf`](docs/Cyber_Resilience_Authority_User_Book.pdf):
  every page, check and result explained with screenshots, a collection of frequently asked questions and guidelines
  for the proper use of the platform.
* **Video walkthrough:** [Cyber Resilience Authority, platform overview on YouTube](https://www.youtube.com/watch?v=9JEH4dDfvUs&t=31s): the platform in
  use, from the Command Center to every analysis page.
* **In Russian (на русском):** the User Book, [`docs/Cyber_Resilience_Authority_User_Book_RU.pdf`](docs/Cyber_Resilience_Authority_User_Book_RU.pdf),
  and the overview video with Russian narration and on-screen text, in the
  [`v5.2.0-ru` release](https://github.com/rahmanoff6/cyber-resilience-authority/releases/tag/v5.2.0-ru) (4K, 1080p and subtitles).
* **In Tajik (бо забони тоҷикӣ):** the User Book, [`docs/Cyber_Resilience_Authority_User_Book_TJ.pdf`](docs/Cyber_Resilience_Authority_User_Book_TJ.pdf),
  with screenshots of the platform's Tajik interface.
* **Short overview videos:** a quick tour of the six analysis pages, what each one does and what it is for, in English
  (3 min 43 s) and in Russian (4 min 23 s), in the
  [`v5.2.0-tj` release](https://github.com/rahmanoff6/cyber-resilience-authority/releases/tag/v5.2.0-tj) (4K, 1080p and subtitles).
* **Test samples:** [`test_samples/`](test_samples/) holds dangerous, suspicious and safe inputs for every analysis
  page, each with a short note on how to use it and the expected result.

> **Status labels used in this document:** ✅ implemented and tested here · 🧪 implemented,
> verified only against mocked/synthetic data.

---

## Quick start

**Windows:** double-click `run.bat`. **Linux/macOS:** `./run.sh`. Then open <http://127.0.0.1:8000>.

Both launchers create `venv/`, install `requirements.txt`, try the optional YARA package,
check Ollama, and start Uvicorn on **127.0.0.1 only**. API docs: <http://127.0.0.1:8000/docs>.
After the first successful start they skip the install and the preflight while nothing has
changed (requirements, Python, Cyber Resilience Authority version), so the server starts within seconds.
`run.bat --check` (or `./run.sh --check`) repeats the full check; a failed start repeats it
automatically the next time.

The ML models (PhishGuard, MemGuard, DeepEye) ship with the project and need no extra
packages. TextShield is optional and needs PyTorch: see [AI models](#ai-models).

For AI-assisted analysis, run [Ollama](https://ollama.com) and install the model once:

```bash
ollama pull gemma3:4b
```

Without Ollama every module still works using its deterministic engine; results are
marked **degraded** and the header shows "AI offline · heuristics only".

Optional threat intelligence: copy `.env.example` to `.env` and add any of
`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `ABUSECH_AUTH_KEY` (URLhaus + MalwareBazaar).

**Upgrading from 3.x:** stop the old Cyber Resilience Authority first (closing its window lets SQLite
checkpoint), then copy `cybershield.db` **and**, if present, `cybershield.db-wal` and
`cybershield.db-shm` into the new project root. The database runs in WAL mode, so recent
scans can live in the `-wal` file; copying only `cybershield.db` from a running or crashed
instance can lose them. The `scan_history` table is unchanged; the `intel_observations`
(4.0) and `feed_snapshots` (4.1) tables are created automatically. Old records still open in
History (legacy fields).

## Your account

The first time you open <http://127.0.0.1:8000> **on the computer that runs the platform**, it asks you to create
the owner account: a login and a password of at least 10 characters. There is only ever this one account. It can be
created only on that computer, so nobody who reaches the platform from elsewhere can claim it. Every visit after
that needs the login and password; "Sign out" is next to the language buttons, and restarting the server signs
everyone out.

Forgot the password? On the computer, run `venv\Scripts\python.exe scripts\reset_owner.py`
(Linux/macOS: `venv/bin/python scripts/reset_owner.py`), then create the account again. Scan history is kept. The
account (a salted password hash, never the password) is in `data/owner_account.json`; copy that file into a new
installation to keep the same account.

## Windows: blocked native libraries

Some Python packages contain compiled DLLs (`.pyd`). Windows **Smart App Control** can
refuse to load such a file when it has no trusted signature and Microsoft's cloud service
has no confident reputation for it, which is more likely for new or rarely downloaded
builds. An organisation's **App Control for Business** policy blocks any file its rules do
not allow, whatever its reputation. Python then reports
`ImportError: DLL load failed while importing … An Application Control policy has blocked this file`.

How Cyber Resilience Authority handles this (since 4.0.1):

| Library | Needed for | If blocked |
|---|---|---|
| SQLAlchemy | database | Pinned to 2.0 and run in pure-Python mode, so its compiled extension is never loaded (2.1 has no fallback and crashed start-up). |
| httptools, uvloop, websockets, watchfiles | nothing | Not installed in new environments; the launchers remove copies left over from 4.0.0, and the server runs with `--http h11 --ws none --loop asyncio`. |
| NumPy, Pillow | deepfake image analysis | Only that feature reports "unavailable"; everything else runs. |
| OpenCV (`cv2`) | deepfake video analysis | Only video analysis is unavailable. |
| yara-python | YARA scanning in file triage | The YARA check reports "not performed" with the reason. |
| pydantic-core, Python's `sqlite3` | the whole app | Cannot be worked around inside the app; see below. |

`run.bat` / `run.sh` run `scripts/preflight.py` before starting. It imports every library
in an isolated process and prints `OK`, `BLOCKED`, `MISSING` or `ERROR` with the root cause,
then starts the server only if every *required* library loads. You can run it any time:

```bat
venv\Scripts\python.exe scripts\preflight.py
```

If a **required** library is blocked, preflight prints the exact command for your case:

1. **pydantic-core:** do not downgrade it on its own (pydantic accepts only its exact
   matching build). Downgrade pydantic, which brings its matching pydantic-core, e.g.
   `venv\Scripts\python.exe -m pip install "pydantic<2.14"`, then run `run.bat` again.
   To keep that choice in new environments, add `pydantic<2.14` to `requirements.txt`.
   An older, widely used build is more likely to be accepted, but this is not certain.
2. **Another package:** the same idea: `venv\Scripts\python.exe -m pip install "PACKAGE<X.Y"`.
3. **sqlite3** belongs to Python itself; pip cannot replace it. Use option 4 or 5.
4. **WSL2 (Ubuntu):** Windows App Control does not evaluate Linux libraries inside WSL.
   In Ubuntu: `sudo apt install python3-venv`, copy the project into the Linux file system
   *without* its Windows `venv` folder (for example to `~/cybershield`), then run `./run.sh`
   there. Do not run `run.sh` in the Windows folder: it would replace the Windows `venv`.
   For Ollama running on Windows: with WSL *mirrored* networking (Windows 11 22H2+,
   `networkingMode=mirrored` under `[wsl2]` in `%UserProfile%\.wslconfig`, then
   `wsl --shutdown`), `http://127.0.0.1:11434` works unchanged. With the default NAT
   networking, start Ollama on Windows with `OLLAMA_HOST=0.0.0.0`, allow TCP 11434 in the
   firewall, and set `CYBERSHIELD_OLLAMA_URL=http://<Windows host IP>:11434` in WSL.
5. **Organisation-managed PC:** ask the administrator to allow the file.

Cyber Resilience Authority does not require turning Smart App Control off, and this guide does not
recommend it: it is a system-wide security decision.

## Architecture

```
frontend/            static SPA (no build step, no CDN): index.html, css/, js/app.js
  vendor/leaflet/    Leaflet 1.9.4 (BSD-2), served locally
  assets/geo/        Natural Earth 1:50m boundaries (public domain) + country_stats.json (World Bank 2025)
backend/
  main.py            app assembly, /api/health, static files
  security.py        Host allowlist, cross-site guard, remote-client guard, body cap, rate limit, CSP
  config.py          all settings from environment / .env
  models.py          scan_history (unchanged) + intel_observations + feed_snapshots
  routers/           url, text, deepfake, ransomware, memory, threat_intel, ml, system, history, evaluation
  ml/
    xgb_runtime.py      pure-Python XGBoost evaluator (predictions + per-feature contributions)
    deepeye.py          MobileNetV2 interpreter in NumPy (DeepEye face classifier)
    faces.py            YuNet face detector (OpenCV), Haar cascade fallback
    textshield.py       optional PyTorch spam model (TextShield)
    models/             model files (XGBoost JSON, DeepEye weights, YuNet ONNX)
    model_cards/        dataset, reported metrics, caveats and origin of every model
    samples/            example VolMemLyzer rows for MemGuard
  services/
    analysis_utils.py   shared result contract: findings, checks, ai metadata, grounding
    ollama_service.py   Ollama client: system/user separation, JSON-schema output, retry
    url_service.py + url_intel.py      URL engine + brand catalogue / homograph primitives
    phishguard.py       PhishGuard features (UCI definitions) and capped ML finding
    safe_fetch.py + rdap.py            opt-in deep scan: SSRF-safe page fetch, RDAP registration data
    text_service.py     email/message engine
    deepfake_service.py + media_forensics.py
    ransomware_service.py + file_triage/   text triage + static file analysis
    memguard.py         memory-forensics models (CIC-MalMem-2022 features)
    threat_feeds.py + geoip.py         DShield / Spamhaus / CISA KEV feeds, offline DB-IP lookup
    threat_intel/       providers (VirusTotal, AbuseIPDB, URLhaus, MalwareBazaar), correlation, cache
    history_service.py  single persistence path for all analyses
  feeds/seed.json    feed snapshot bundled with the release (the map has data before the first refresh)
  evaluation/        benchmark pipeline: python -m backend.evaluation
  yara_rules/        Cyber Resilience Authority's own YARA rules
data/                downloaded reference data (DB-IP database); created on the first feed refresh
evaluation/          datasets/ (yours), results/ (reports), README.md
tests/               pytest suite (no network, no real model server)
```

### The result contract

Every analysis returns the same structure (`schema_version: "4.0"`):

| Field | Meaning |
|---|---|
| `risk_level` | `high` / `medium` / `low` / `unknown` (**unknown = unclassified, never "safe"**) |
| `findings[]` | `{id, title, severity, category, source, evidence, detail, verified, span?}`; `source` is `heuristic`, `ai`, `ml`, `provenance`, `static`, `yara` or `threat_intel` |
| `checks[]` | detection breakdown: `pass` / `flag` / `info` / `not_performed` / `error` |
| `ai` | `{used, status, model, error, attempts}`; status `completed`, `unavailable`, `invalid_response`, `not_used`, `partial` |
| `analysis_status` | `completed`, `degraded` (AI requested but unavailable) or `partial` (a static-triage module failed) |
| `limitations[]` | method-specific caveats (returned by the API; the interface does not show them since 4.2.1) |
| `indicators[]`, `evidence[]` | legacy fields, derived from `findings` |

**Scoring** is deterministic and documented: high = 4, medium = 2, low = 1, info = 0 points;
each module states its thresholds in the result. **AI grounding:** the model must quote
evidence; quotes are verified against the submitted input. Unfound quotes are shown as
"AI · unverified" and never scored; quotes that repeat a heuristic finding corroborate it
without double-counting. In URL, email and ransomware-text analysis the model can raise risk
only through grounded findings (its own risk label and verdict are shown, never merged), and it
can never lower the deterministic result. The deepfake module is the documented exception: a
vision model's observations cannot be quoted, so its risk is used but capped at MEDIUM. A model
failure never yields a "safe" result. **ML models** add one finding each with a fixed cap (see
[AI models](#ai-models)); their score is shown with the features that drove it, and a model
whose recall is known to be poor (DeepEye) can raise risk but never lower it.

## Modules

### URL analysis: `POST /api/url/check` `{url, use_ai, deep_scan}`
✅ WHATWG-style normalization (defanged input, backslashes, missing scheme, IDNA) ·
registered domain via the offline Public Suffix List · IP literals and decimal/hex/octal/shorthand
obfuscated IPs (`3232235777`, `0xC0A80101`, `127.1`) · user-info · punycode decoding, mixed-script
labels (ordinary Japanese, Korean and Chinese script combinations allowed; Latin mixed with another
script flagged) and confusable skeletons against ~35 brands · typosquatting (edit distance ≥
6-letter brands, digit substitution) · brand tokens outside official domains (in the registered
name: high; only in a subdomain: medium; brand-named tenants of shared platforms such as
`*.ngrok.io` are not official) and official domains embedded in subdomains
(`paypal.com.evil.top`) · brand domains in paths (whole host names) · abuse-weighted TLDs ·
shared-hosting suffixes · shorteners · URLs embedded in redirect parameters · executable
and double-extension downloads · port, length, encoding, hyphenation, cleartext credential pages.
✅ **PhishGuard ML** (XGBoost, 347 trees, 30 UCI features) on every URL, with the ten features
that moved the score. URL-only mode knows 11 features and is capped at LOW.
✅ **Deep scan** (opt-in checkbox, `deep_scan: true`): one page download and one RDAP lookup.
The page is fetched only from public addresses (every redirect re-checked; loopback, private,
link-local and local names refused), without cookies or scripts, capped at 2 MB and 8 s. It
adds page features (forms, links, scripts, iframes, pop-ups), domain age and expiry from the
registry (`url.new_domain` < 30 days = medium, `url.young_domain` < 6 months = low), DNS and
the redirect chain; PhishGuard then knows up to 26 features and is capped at MEDIUM.
Without the deep scan the URL is never contacted, and the report lists only the checks that ran.

### Email / message analysis: `POST /api/text/check` `{text, use_ai}`
✅ Severity-weighted rules (English + Russian): urgency, account threats, credential
requests, verification lures, click pressure, payment/prize lures, BEC (bank-detail
changes, secrecy, executive requests), attachment and enable-macro lures, generic
greetings, organization mentions · sender checks from pasted headers (folded header lines
are unfolded): display-name spoofing, look-alike sender domains, Reply-To mismatch, recorded
SPF/DKIM/DMARC failures from `Authentication-Results` and `Received-SPF` ·
every link analysed by the URL engine · character spans for in-context highlighting.
✅ Optional **TextShield** spam model (multilingual MiniLM + classifier), capped at LOW because
spam is not phishing. When PyTorch or its weights are missing the check is skipped and the
AI Models page shows what is missing.

### Deepfake / synthetic media: `POST /api/deepfake/check` (multipart `file`)
✅ Content validation (images decoded; videos checked by container signature;
decompression-bomb limit) · provenance: C2PA manifest presence, IPTC
`trainedAlgorithmicMedia`, Stable Diffusion / ComfyUI parameters, generator/editor
software · JPEG Error Level Analysis with a visualisation (aid only, not scored) · up to 6
sampled video frames · Gemma 3 observations, **labelled unverified and capped at MEDIUM**.
✅ **DeepEye** (MobileNetV2, run in NumPy) scores the largest face found by the YuNet detector
(images and sampled video frames). A score of 80 % or more raises the risk to MEDIUM; 50-80 % is a
weak signal (LOW). A low score lowers nothing: DeepEye caught only 2 of 5 faces from a current
StyleGAN generator in Cyber Resilience Authority's spot check, so it is a one-way signal.
Without the vision model and without provenance or DeepEye evidence the result is **UNCLASSIFIED**.

### Ransomware: `POST /api/ransomware/check` `{text}` · `POST /api/ransomware/file-check` (multipart)
✅ Text: ransom-note phrases, shadow-copy/backup destruction commands, payment-for-decryption,
Tor contacts, extortion threats, extensions; family names are informational only.
✅ Static file triage (never executed, never extracted): hashes, magic-byte identification,
extension mismatch and double extensions, entropy, PE inspection with `pefile` (sections,
packer hints, imphash, Authenticode *presence*, imports grouped by capability), ZIP listing,
Office macro indicators, ASCII/UTF-16 strings, optional YARA with bundled rules.

### Memory forensics: `POST /api/memory/check` (multipart CSV)
✅ **MemGuard**: two XGBoost models on the 55 VolMemLyzer features of the CIC-MalMem-2022 dataset
(one row per memory dump, up to 1,000 rows): malware vs benign, and the Ransomware / Spyware /
Trojan category. Each row gets a malware score, family scores and whether both models agree;
the most suspicious row is explained feature by feature. HIGH needs a score of 0.9 or more with
both models agreeing; otherwise MEDIUM. Four sample files can be run from the page
(`GET /api/memory/samples`). Cyber Resilience Authority does not capture or parse memory itself: export the
features with VolMemLyzer from a Volatility analysis.

### Threat intelligence: `/api/threat-intel/*`
🧪 VirusTotal v3, AbuseIPDB v2, URLhaus and MalwareBazaar, queried concurrently with
per-provider isolation, a 10-minute cache and cross-provider correlation. Defanged input is
accepted; private, reserved and local indicators are **never sent**. Lookups happen only on
explicit request. Provider integrations are verified against mocked API responses; they
have not been exercised against the live services in this build.
`GET /status`, `POST /lookup`, `GET /geo` (country aggregation), `GET /observations`.
✅ **Public feeds** (no keys): `GET /feeds`, `POST /feeds/refresh`. A refresh downloads the SANS
ISC DShield top-500 attack sources, the Spamhaus ASN-DROP list and the CISA Known Exploited
Vulnerabilities catalog, plus the monthly DB-IP country database (about 5 MB, cached in `data/`)
used to place DShield IPs offline. Each source is stored with its retrieval time; a failed source
keeps its last good data and shows the error. A snapshot from 2026-11-18 is bundled.

### Command Center, map and history
✅ KPIs, risk distribution, module distribution and a 30-day trend come from
`/api/history/stats` and `/api/history/timeline`; empty databases show empty states.
✅ The **Global Threat Map** is a tile-less Leaflet map over bundled Natural Earth boundaries
(zoom, pan, hover, click-to-zoom, works offline) with switchable layers:
* **Attack sources (DShield)**, real: glowing markers sized by attacks per country.
* **Criminal networks (Spamhaus)**, real: countries shaded by listed networks (log scale).
* **Your lookups**, real: provider-reported countries of indicators you looked up.
* **Simulated attacks**, *synthetic*: animated arcs. Every country with at least a million
  internet users (World Bank) can be an origin or a target: targets are drawn at random for every
  attack, and origins get an equal share plus a small extra for real DShield sources, so no country
  is shown as the one under attack; attack types and severities are random. The layer, its counters and its feed table are always labelled
  **SIMULATED**, and the map carries a "synthetic events, not real attack telemetry" banner.
  It exists to demonstrate the interface, not to report attacks.
* **My location**, live: once you allow it in the browser, a pulsing marker shows where you are,
  your country is outlined, and a status on the map gives the country, the accuracy and the last
  update (clicking it zooms in and marks the country "You are here"). It follows the browser's
  location service as the position changes. The location stays in the browser: Cyber Resilience Authority does not
  store or send it, and the page's Permissions-Policy allows location for the page itself only.

The country panel shows World Bank 2025 population, internet users (% of population, latest
year per country), capital, region, income level, feed figures and your observations.
✅ **Exploited vulnerabilities** (latest CISA KEV entries, ransomware use), **top attack
sources** and **criminal networks by country** panels, each with its source and date.
✅ The dashboard has two zones: **Threat landscape** (the map and the feed panels, about the world)
and **Your workspace** (this computer and your own scans), separated by a labelled divider.
✅ **This computer (live)** opens Your workspace: CPU, memory and disk gauges, cores, uptime,
network traffic and the programs using the most memory (with their process IDs), read by
`psutil` every 5 s, the process table every 15 s (`GET /api/system/live`). Resource monitoring,
not malware detection.
✅ **AI model accuracy** cards on the dashboard, and an **AI Models** page per model: accuracy /
F1 / ROC-AUC from the Colab test set, confusion matrix, per-class precision and recall, the
features each XGBoost model relies on (computed from its trees), dataset and licence. The
caveats and spot checks stay in `backend/ml/model_cards/` and are not shown on the page.
✅ **Open in Colab** buttons on the URL, Email, Deepfake, Ransomware and Memory pages and on every
model card open the notebook in which that model was trained (new tab). English copies of the
notebooks, without credentials, are in `notebooks/`.
✅ Each analysis page explains **how it checks** in four steps with short labels; the details
appear when you point at a check.
✅ Interface languages: English, Russian and Tajik. Every label, button, message, chart, map tooltip, host-monitor
field, report heading, verdict, check name and model-card text switches (`frontend/js/i18n.js` translates the page;
`frontend/js/i18n-data.js` holds about 880 English, Russian and Tajik texts). Reports switch too: finding titles and
details, check details, explanations and provider messages from the detection engines are translated from
`frontend/js/i18n-engine.js` (about 710 texts and templates). Quotes from your input and data such as URLs, file
names and hashes stay as they are, and so does the text of the optional AI review.
✅ History: filters by module and risk, pagination, full stored report in a detail
drawer, delete. `GET /api/history/{id}`.

### Evaluation: `GET /api/evaluation/`
✅ Pipeline: `python -m backend.evaluation …` (see `evaluation/README.md`). Reports include
confusion matrix, accuracy/precision/recall with 95 % Wilson intervals (F1, specificity, FPR,
FNR and MCC as point estimates), coverage, dataset hash and
provenance, configuration and versions. **No benchmark has been run yet** because no
labelled dataset was reachable from the build environment. Since 4.2.0 the interface no longer
shows these benchmark panels (the AI Models page shows the Colab test results); the pipeline and
the endpoint remain for developers.

## AI models

| Model | Module | What it is | Reported accuracy* | Influence cap |
|---|---|---|---|---|
| PhishGuard | URL | XGBoost, 347 trees, 30 UCI phishing features | 96.9 % (F1 0.965, AUC 0.997, n = 2,211) | LOW (URL only), MEDIUM (deep scan) |
| MemGuard | Memory | XGBoost binary (37 trees) + 4-class (952 trees) | 99.98 % binary, 88.6 % four-class (n = 11,612) | HIGH only when both models agree |
| DeepEye | Deepfake | MobileNetV2, 2.4 M parameters | 96.6 % (ROC-AUC 0.995, n = 20,000, StyleGAN 2019) | MEDIUM, raise-only |
| TextShield | Email | MiniLM-L12 embeddings + 6-layer classifier | 97 % (F1 0.95, n = 3,543) | LOW (optional) |

\* Figures printed by each model's training notebook on a test split of its own dataset
(in-distribution), checked against the notebooks in `notebooks/`; Cyber Resilience Authority has not re-measured them. Real-world performance is lower; the
cards in `backend/ml/model_cards/` list the caveats (for example, PhishGuard's 2015 dataset makes
HTTPS carry half of the model's split gain).

All models came from the CYBER SHIELD hackathon project (SCO Hackathon 2026) and were ported,
not retrained. The port runs them without their original frameworks: XGBoost models are
evaluated by `backend/ml/xgb_runtime.py` (identical to xgboost 3.4.1 within 3e-6 on the test
fixture, including per-feature contributions) and DeepEye by a NumPy MobileNetV2 interpreter
(identical to TensorFlow 2.20 within 2e-6 on 19 test images).
Corrections made while porting: six PhishGuard page features had inverted directions; features
that cannot be computed any more (Alexa traffic, PageRank, Google index, backlinks) are sent as
missing instead of constants; DeepEye's output is the probability of a **real** face (the
original app read it as "fake", inverting every verdict); MemGuard reports family uncertainty.

**TextShield setup** (optional, about 1 GB): install the CPU build of PyTorch and
`requirements-ml.txt`, run `python scripts/setup_textshield.py` once while online to download
the encoder, and place the trained weights `NLP.pth` in `backend/ml/models/` (they were not in
the hackathon repository). Until then TextShield is listed as *not installed*.

## Data sources

| Data | Source | Licence |
|---|---|---|
| Country boundaries | Natural Earth 1:50m | Public domain |
| Population 2025, internet users, capital, region, income | World Bank WDI (SP.POP.TOTL, IT.NET.USER.ZS), retrieved 2026-11-18 | CC BY 4.0 |
| Attack sources | SANS Internet Storm Center / DShield | CC BY-NC-SA |
| Criminal networks | Spamhaus ASN-DROP | Spamhaus DROP terms |
| Exploited vulnerabilities | CISA KEV catalog | Public domain |
| IP to country | DB-IP IP to Country Lite ("IP Geolocation by DB-IP") | CC BY 4.0 |
| Face detector | OpenCV Zoo YuNet (2023mar) | MIT |

## Security model

Cyber Resilience Authority is designed for a single owner and has exactly one account (see [Your account](#your-account)).

* **Sign-in:** everything except the sign-in page needs a session (default deny, including the API and its docs).
  The password is stored as a salted PBKDF2-SHA256 hash (600,000 rounds); the session cookie is HttpOnly,
  SameSite=Strict and Secure over https. Five wrong attempts make an address wait 15 minutes.
* **Account creation** is possible once, only from a browser on the computer itself (localhost, no proxy headers).
* Binds to `127.0.0.1` by default; requests from non-loopback clients are refused unless
  `CYBERSHIELD_ALLOW_REMOTE=1`.
* **DNS rebinding:** strict `Host` allowlist. **CSRF:** state-changing requests with a
  foreign `Origin`, `Origin: null` or `Sec-Fetch-Site: cross-site` are refused. This also
  covers multipart uploads, which skip CORS preflight.
* Request bodies are capped before multipart parsing; uploads are validated by content;
  analysis POSTs are rate-limited per client.
* Strict CSP: `script-src 'self'` (no inline scripts or handlers), no third-party origins;
  all model output and user input is HTML-escaped in the UI.
* Prompts keep instructions in the system message and untrusted input inside neutralized
  delimiters.
* Secrets come only from environment/.env and never appear in responses or logs.
* Outbound traffic happens only on explicit actions: threat-intel lookups, "Update live feeds"
  (downloads only; nothing about you or your scans is sent) and the URL deep scan (one page
  from a public address, re-validated on every redirect, plus the registry's RDAP record).

## Testing

```bash
pip install -r requirements-dev.txt -r requirements-optional.txt
python -m pytest            # whole suite (456 tests); no network, no real model server
python scripts/smoke_test.py --base http://127.0.0.1:8000   # against a running server
```

The suite isolates itself (temporary database and results directory, an unreachable Ollama
URL, provider keys cleared) so it never touches your data or calls a real model.

## Known limitations

* No calibrated probabilities: confidence is qualitative, and ML scores are model scores.
* Gemma 3 4B is a general-purpose model; it is not a validated phishing or deepfake detector.
* No accuracy measured by Cyber Resilience Authority yet (see Evaluation); ML figures are the training
  notebooks' in-distribution results.
* DeepEye misses many faces from current generators and does not detect face swaps or
  diffusion images; MemGuard's dataset is nearly perfectly separable, so its 99.98 % will not
  carry over to other machines.
* The attack animation on the map is a simulation (labelled as such), not live telemetry.
* Threat-intelligence providers verified only against mocked responses.
* Rule coverage for messages: English and Russian. Reports are translated from fixed texts and templates, so a
  detection message added to the engines without a matching row stays in English (a test checks the current
  ones), and the Tajik text has not yet been reviewed by a native speaker.
* Text and files that *describe* ransomware (training material, incident reports) contain the same phrases
  as ransom notes and can be reported as ransomware-associated.
* A brand-named site on a shared platform (e.g. `<brand>.github.io`) is reported as impersonation unless it
  is listed as an official domain in `backend/services/url_intel.py`.
* Not suitable for exposure beyond localhost without adding authentication and TLS.

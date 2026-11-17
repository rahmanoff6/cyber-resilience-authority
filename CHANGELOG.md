# Changelog

## 4.0.1 — Windows start-up fix (Application Control)

**Fixed:** on Windows with Smart App Control, start-up crashed with
`ImportError: DLL load failed while importing _result_cy: An Application Control policy has
blocked this file.` A fresh virtual environment installed SQLAlchemy 2.1, whose compiled
Cython modules have no pure-Python fallback.

- SQLAlchemy pinned to `>=2.0.30,<2.1` and run with `DISABLE_SQLALCHEMY_CEXT_RUNTIME=1`
  (set in `backend/__init__.py`): the compiled extension is never loaded. Existing
  environments are corrected automatically: `pip install -r requirements.txt` downgrades 2.1.
- `uvicorn[standard]` → `uvicorn`; launchers pass `--http h11 --ws none --loop asyncio` and
  uninstall httptools, uvloop, watchfiles and websockets left over from 4.0.0 (uvicorn imports
  watchfiles at start-up if it is present).
- New `backend/native.py`: Pillow and OpenCV are imported only when media analysis runs;
  NumPy (file-triage fast path) and YARA are imported at start-up inside guards. A blocked or
  missing library disables only its feature (`HTTP 503` with an explanation for deepfake
  uploads; "not performed" with the reason for YARA). Errors report the root cause.
  `/api/health` reports `capabilities.native`; the UI shows an "N features unavailable" chip
  and a notice in the Deepfake module.
- New `scripts/preflight.py`, run by `run.bat` / `run.sh` before start-up: imports every
  required and optional library in an isolated subprocess, classifies each as OK / BLOCKED /
  MISSING / ERROR, imports the application, checks Ollama and the model, prints targeted
  guidance, and refuses to start only when a required library fails.
- Image pixel limit: checked explicitly from the header, and Pillow's own bomb guard follows
  `CYBERSHIELD_MAX_IMAGE_PIXELS` (limits above Pillow's 89 M default work again).
- Launchers check exact exit codes (`if %errorlevel% neq 0`), so native crashes with negative
  codes are reported instead of closing the window.
- Adversarial review fixes: preflight now reports the root cause of NumPy/OpenCV failures
  (previously a blocked NumPy core showed only "exit code 3" with no guidance); guidance for a
  blocked pydantic-core downgrades pydantic rather than pydantic-core; sqlite3 is checked;
  WSL instructions corrected.
- New tests (`tests/test_native_degradation.py`): the real app runs with simulated
  Application Control blocks on OpenCV, NumPy, Pillow, YARA, all four together, and on
  SQLAlchemy's extension; plus preflight exit codes and message classification.

## 4.0.0 — Explainable detection, intelligence layer, hardened local service

### Platform
- Shared result contract (`schema_version 4.0`): structured `findings` with exact evidence, source and verification state; `checks` breakdown (pass / flag / info / not performed / error); `ai` metadata; `limitations`. Legacy `indicators` / `evidence` still produced.
- Deterministic, documented scoring (high 4 · medium 2 · low 1). `risk_level: unknown` means unclassified, never safe.
- AI service: instructions in the system message, untrusted input in neutralised delimiters, JSON-schema constrained output, one retry on invalid output, explicit `unavailable` / `invalid_response` states. Model claims count only when their quoted evidence exists in the input; the model can never lower a deterministic result.
- Single persistence path (`history_service.record_scan`).

### URL analysis
- Browser-style normalisation (defanged input, backslashes, malformed schemes, IDNA); offline Public Suffix List registered domains.
- New checks: obfuscated IPv4 (decimal/hex/octal), homograph detection (confusable skeletons, mixed scripts), token-based brand impersonation with official-domain catalogue (~35 brands incl. regional), official domain embedded in subdomain, brand domain in path, edit-distance/substitution typosquatting, shorteners, embedded redirect targets, shared-hosting suffixes, executable and double-extension downloads, cleartext credential pages, phishing keywords in domain.
- Fixed false positives on `pineapple.com`, `purchase.com`, `google.co.uk`, `medium.com/@user`, AWS/Microsoft service domains.
- Explicit "not performed" rows for DNS, WHOIS, redirect chain, TLS and reputation.

### Email / message analysis
- Severity-weighted EN + RU rules with character spans; in-context evidence highlighting in the UI.
- Sender analysis from pasted headers: display-name spoofing, look-alike sender domain, Reply-To mismatch, recorded SPF/DKIM/DMARC failures.
- BEC, prize/refund, attachment and enable-macro lures; organisation mentions (reported as mentions, not impersonation).
- Every embedded link analysed by the URL engine. Fixed "fine" false positive.

### Deepfake / synthetic media
- Provenance: C2PA manifest presence, IPTC `trainedAlgorithmicMedia`, Stable Diffusion / ComfyUI parameters, generator/editor software, EXIF summary.
- JPEG Error Level Analysis with visualisation (aid only, not scored; not stored in history).
- Video container validated by signature; frames downscaled; container metadata reported.
- Vision-model observations labelled unverified and capped at MEDIUM. Model unavailable → UNCLASSIFIED result with provenance findings instead of HTTP 503.
- Decompression-bomb guard.

### Ransomware & static file triage
- Text rules rewritten with word boundaries (fixed `/all`, `continue`→Conti and other false positives); family names informational only; grounded AI review.
- Static triage package: magic-byte identification (PE, ELF, Mach-O, OOXML/JAR/APK, OLE, PDF, RTF, LNK, ISO, 7z, RAR, GZIP, images, scripts), extension mismatch / double extension / RTLO tricks, whole-file and windowed entropy, `pefile` inspection (sections, packer hints, imphash, Authenticode presence, imports by capability), ZIP listing without extraction, Office macro indicators, ASCII/UTF-16 strings with checksum-validated Bitcoin addresses, optional YARA with 6 original rules. Per-module failure isolation (`analysis_status: partial`).

### Threat intelligence
- Provider framework: VirusTotal v3, AbuseIPDB v2, URLhaus, MalwareBazaar; concurrent queries, per-provider isolation, 10-minute cache, cross-provider correlation with agreement/conflict.
- Indicator normalisation with defanging; private/reserved/local indicators are never sent.
- Lookups persisted to history (`scan_type: ioc`) and to the new `intel_observations` table.
- `GET /geo` and `GET /observations` power the map. Verified against mocked responses only.

### Dashboard, map, history, evaluation
- Map rebuilt: local Leaflet + bundled Natural Earth boundaries, no tiles/API keys/CDNs; hover, click-to-zoom, country panel; markers only for provider-reported country attribution; explicit empty state.
- New charts from real data: risk distribution, scans by module, 30-day stacked trend with legend, tooltips and table view. Recent events; detector evaluation status.
- History: module + risk filters, pagination, detail drawer with the full stored report, delete. New `GET /api/history/{id}`, `GET /api/history/timeline`; GROUP BY stats; UTC timestamps with explicit offset.
- Evaluation pipeline `python -m backend.evaluation`: deterministic hash split, confusion matrix, metrics with Wilson 95 % CIs, coverage, operating points, dataset hash/provenance, versions; `GET /api/evaluation/`. UI shows real matrices or NOT YET MEASURED.

### Security
- Host-header allowlist (DNS rebinding), cross-site/`Origin: null`/`Sec-Fetch-Site` guard for state-changing requests (covers multipart CSRF), loopback-only by default, streamed body cap, per-client rate limit, strict CSP without inline scripts, COOP/CORP, `no-store` for API responses.

### Frontend
- Rebuilt UI: centered module rail, capability panels split into implemented / optional / not implemented, analytical input panels, unified report renderer, drag-and-drop uploads with preview, provider status and selection, EN/RU navigation and headings, responsive to phone width, reduced-motion support.

### Tooling
- 253 automated tests (isolated from real DB, model and providers). `pytest.ini`, `requirements-dev.txt`, `requirements-optional.txt`, `run.sh`, `scripts/smoke_test.py`.
- Removed root-level live-server test scripts and superseded README/CHANGELOG files (content merged here and in README).

## 3.2.0
- Replaced the CARTO tile endpoint with OpenStreetMap tiles; evaluation panels marked unmeasured; neon chart styling.

## 3.0.0
- Centered module navigation; capability panels; interactive world map (geography only); honest confusion-matrix placeholders.

## 2.0.0
- Environment-driven Ollama configuration, JSON-mode requests and validation, `degraded` fallbacks, URL/text/ransomware heuristics, static file triage, optional VirusTotal lookup, security headers, narrowed CORS, upload limits, SQLite WAL.

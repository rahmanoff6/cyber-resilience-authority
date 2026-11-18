# CyberShield 4.0.2

**An AI-assisted, local-first platform for cyber-threat triage with explainable results.**
Under the ICTI (International Cybersecurity and Technology Institute) initiative.

CyberShield analyses URLs, emails/messages, images/videos, ransom notes and suspicious files,
and enriches indicators with external threat intelligence when you explicitly ask it to.
Each result says what was detected, the exact evidence, which method produced it, which
checks passed or were not performed, and what the method cannot tell you.

> **Status labels used in this document:** ✅ implemented and tested here · 🧪 implemented,
> verified only against mocked/synthetic data · ⏳ planned / not implemented.

---

## Quick start

**Windows:** double-click `run.bat`. **Linux/macOS:** `./run.sh`. Then open <http://127.0.0.1:8000>.

Both launchers create `venv/`, install `requirements.txt`, try the optional YARA package,
check Ollama, and start Uvicorn on **127.0.0.1 only**. API docs: <http://127.0.0.1:8000/docs>.

For AI-assisted analysis, run [Ollama](https://ollama.com) and install the model once:

```bash
ollama pull gemma3:4b
```

Without Ollama every module still works using its deterministic engine; results are
marked **degraded** and the header shows "AI offline · heuristics only".

Optional threat intelligence: copy `.env.example` to `.env` and add any of
`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `ABUSECH_AUTH_KEY` (URLhaus + MalwareBazaar).

**Upgrading from 3.x:** stop the old CyberShield first (closing its window lets SQLite
checkpoint), then copy `cybershield.db` **and**, if present, `cybershield.db-wal` and
`cybershield.db-shm` into the new project root. The database runs in WAL mode, so recent
scans can live in the `-wal` file; copying only `cybershield.db` from a running or crashed
instance can lose them. The `scan_history` table is unchanged; a new `intel_observations`
table is created automatically. Old records still open in History (legacy fields).

## Windows: blocked native libraries

Some Python packages contain compiled DLLs (`.pyd`). Windows **Smart App Control** can
refuse to load such a file when it has no trusted signature and Microsoft's cloud service
has no confident reputation for it, which is more likely for new or rarely downloaded
builds. An organisation's **App Control for Business** policy blocks any file its rules do
not allow, whatever its reputation. Python then reports
`ImportError: DLL load failed while importing … An Application Control policy has blocked this file`.

How CyberShield handles this (since 4.0.1):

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

CyberShield does not require turning Smart App Control off, and this guide does not
recommend it: it is a system-wide security decision.

## Architecture

```
frontend/            static SPA (no build step, no CDN): index.html, css/, js/app.js
  vendor/leaflet/    Leaflet 1.9.4 (BSD-2), served locally
  assets/geo/        Natural Earth 1:50m country boundaries (public domain), 1.6 MB / 565 KB gzip
backend/
  main.py            app assembly, /api/health, static files
  security.py        Host allowlist, cross-site guard, remote-client guard, body cap, rate limit, CSP
  config.py          all settings from environment / .env
  models.py          scan_history (unchanged) + intel_observations (new)
  routers/           url, text, deepfake, ransomware, threat_intel, history, evaluation
  services/
    analysis_utils.py   shared result contract: findings, checks, ai metadata, grounding
    ollama_service.py   Ollama client: system/user separation, JSON-schema output, retry
    url_service.py + url_intel.py      URL engine + brand catalogue / homograph primitives
    text_service.py     email/message engine
    deepfake_service.py + media_forensics.py
    ransomware_service.py + file_triage/   text triage + static file analysis
    threat_intel/       providers (VirusTotal, AbuseIPDB, URLhaus, MalwareBazaar), correlation, cache
    history_service.py  single persistence path for all analyses
  evaluation/        benchmark pipeline: python -m backend.evaluation
  yara_rules/        CyberShield's own YARA rules
evaluation/          datasets/ (yours), results/ (reports), README.md
tests/               pytest suite (no network, no real model)
```

### The result contract

Every analysis returns the same structure (`schema_version: "4.0"`):

| Field | Meaning |
|---|---|
| `risk_level` | `high` / `medium` / `low` / `unknown` (**unknown = unclassified, never "safe"**) |
| `findings[]` | `{id, title, severity, category, source, evidence, detail, verified, span?}` — `source` is `heuristic`, `ai`, `provenance`, `static`, `yara` or `threat_intel` |
| `checks[]` | detection breakdown: `pass` / `flag` / `info` / `not_performed` / `error` |
| `ai` | `{used, status, model, error, attempts}` — status `completed`, `unavailable`, `invalid_response`, `not_used`, `partial` |
| `analysis_status` | `completed`, `degraded` (AI requested but unavailable) or `partial` (a static-triage module failed) |
| `limitations[]` | method-specific caveats |
| `indicators[]`, `evidence[]` | legacy fields, derived from `findings` |

**Scoring** is deterministic and documented: high = 4, medium = 2, low = 1, info = 0 points;
each module states its thresholds in the result. **AI grounding:** the model must quote
evidence; quotes are verified against the submitted input. Unfound quotes are shown as
"AI · unverified" and never scored; quotes that repeat a heuristic finding corroborate it
without double-counting. In URL, email and ransomware-text analysis the model can raise risk
only through grounded findings (its own risk label and verdict are shown, never merged), and it
can never lower the deterministic result. The deepfake module is the documented exception: a
vision model's observations cannot be quoted, so its risk is used but capped at MEDIUM. A model
failure never yields a "safe" result.

## Modules

### URL analysis — `POST /api/url/check` `{url, use_ai}`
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
⏳ WHOIS/domain age, DNS, redirect-chain following, TLS inspection. The URL is never fetched.

### Email / message analysis — `POST /api/text/check` `{text, use_ai}`
✅ Severity-weighted rules (English + Russian): urgency, account threats, credential
requests, verification lures, click pressure, payment/prize lures, BEC (bank-detail
changes, secrecy, executive requests), attachment and enable-macro lures, generic
greetings, organization mentions · sender checks from pasted headers (folded header lines
are unfolded): display-name spoofing, look-alike sender domains, Reply-To mismatch, recorded
SPF/DKIM/DMARC failures from `Authentication-Results` and `Received-SPF` ·
every link analysed by the URL engine · character spans for in-context highlighting.
⏳ .eml/MIME parsing, HTML link-text mismatch, other languages (AI review only).

### Deepfake / synthetic media — `POST /api/deepfake/check` (multipart `file`)
✅ Content validation (images decoded; videos checked by container signature;
decompression-bomb limit) · provenance: C2PA manifest presence, IPTC
`trainedAlgorithmicMedia`, Stable Diffusion / ComfyUI parameters, generator/editor
software · JPEG Error Level Analysis with a visualisation (aid only, not scored) · up to 6
sampled video frames · Gemma 3 observations, **labelled unverified and capped at MEDIUM**.
Without the model and without provenance evidence the result is **UNCLASSIFIED**.
⏳ Validated deepfake classifier, C2PA signature validation, temporal and A/V-sync analysis.

### Ransomware — `POST /api/ransomware/check` `{text}` · `POST /api/ransomware/file-check` (multipart)
✅ Text: ransom-note phrases, shadow-copy/backup destruction commands, payment-for-decryption,
Tor contacts, extortion threats, extensions; family names are informational only.
✅ Static file triage (never executed, never extracted): hashes, magic-byte identification,
extension mismatch and double extensions, entropy, PE inspection with `pefile` (sections,
packer hints, imphash, Authenticode *presence*, imports grouped by capability), ZIP listing,
Office macro indicators, ASCII/UTF-16 strings, optional YARA with bundled rules.
⏳ Sandboxed behavioural analysis, file-system/process monitoring.

### Threat intelligence — `/api/threat-intel/*`
🧪 VirusTotal v3, AbuseIPDB v2, URLhaus and MalwareBazaar, queried concurrently with
per-provider isolation, a 10-minute cache and cross-provider correlation. Defanged input is
accepted; private, reserved and local indicators are **never sent**. Lookups happen only on
explicit request. Provider integrations are verified against mocked API responses; they
have not been exercised against the live services in this build.
`GET /status`, `POST /lookup`, `GET /geo` (country aggregation), `GET /observations`.

### Dashboard, map and history
✅ KPIs, risk distribution, module distribution and a 30-day trend come from
`/api/history/stats` and `/api/history/timeline` — empty databases show empty states.
✅ The **Global Security Map** is a tile-less Leaflet map over bundled Natural Earth
boundaries: zoom, pan, hover highlight, click-to-zoom, and a country panel (geography plus
your own observations). Country markers appear only for **provider-reported** country
attribution of indicators you looked up. It is explicitly *not* global attack telemetry,
and it works offline with no map API key.
✅ History: filters by module and risk, pagination, full stored report in a detail
drawer, delete. `GET /api/history/{id}`.

### Evaluation — `GET /api/evaluation/`
✅ Pipeline: `python -m backend.evaluation …` (see `evaluation/README.md`). Reports include
confusion matrix, accuracy/precision/recall with 95 % Wilson intervals (F1, specificity, FPR,
FNR and MCC as point estimates), coverage, dataset hash and
provenance, configuration and versions. **No benchmark has been run yet** because no
labelled dataset was reachable from the build environment; every panel shows
**NOT YET MEASURED** until you run one.

## Security model

CyberShield has **no user accounts** and is designed for a single user on their own machine.

* Binds to `127.0.0.1`; requests from non-loopback clients are refused unless
  `CYBERSHIELD_ALLOW_REMOTE=1`. Do not enable that on an untrusted network.
* **DNS rebinding:** strict `Host` allowlist. **CSRF:** state-changing requests with a
  foreign `Origin`, `Origin: null` or `Sec-Fetch-Site: cross-site` are refused — this also
  covers multipart uploads, which skip CORS preflight.
* Request bodies are capped before multipart parsing; uploads are validated by content;
  analysis POSTs are rate-limited per client.
* Strict CSP: `script-src 'self'` (no inline scripts or handlers), no third-party origins;
  all model output and user input is HTML-escaped in the UI.
* Prompts keep instructions in the system message and untrusted input inside neutralized
  delimiters.
* Secrets come only from environment/.env and never appear in responses or logs.

## Testing

```bash
pip install -r requirements-dev.txt -r requirements-optional.txt
python -m pytest            # whole suite (328 tests); no network, no real model
python scripts/smoke_test.py --base http://127.0.0.1:8000   # against a running server
```

The suite isolates itself (temporary database and results directory, an unreachable Ollama
URL, provider keys cleared) so it never touches your data or calls a real model.

## Known limitations

* No calibrated probabilities: confidence is qualitative.
* Gemma 3 4B is a general-purpose model; it is not a validated phishing or deepfake detector.
* No measured accuracy yet (see Evaluation).
* Threat-intelligence providers verified only against mocked responses.
* Rule coverage for messages: English and Russian; UI translations are partial (navigation and headings).
* Text and files that *describe* ransomware (training material, incident reports) contain the same phrases
  as ransom notes and can be reported as ransomware-associated.
* A brand-named site on a shared platform (e.g. `<brand>.github.io`) is reported as impersonation unless it
  is listed as an official domain in `backend/services/url_intel.py`.
* Not suitable for exposure beyond localhost without adding authentication and TLS.

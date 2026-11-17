# CyberShield 2.0 — Engineering Change Log

## AI reliability
- Moved Ollama URL, model name and timeout into environment-backed configuration.
- Added Ollama availability/model status reporting.
- Requested JSON-mode responses and added defensive JSON extraction.
- Added strict validation for the core detection response fields.
- Made model failures visible through `analysis_status=degraded` for fallback-capable services. Deepfake model failures now return an API error rather than a false negative.
- Added method, model, qualitative confidence, confidence basis and limitation metadata.

## Detection improvements
- URL normalization and validation; IP, user-info, punycode, suspicious TLD, nested subdomain, typosquatting-like and credential-path checks.
- Text phishing fallback now produces exact matched evidence and does not invent a URL indicator if no URL was submitted.
- Ransomware text triage separates family-name mentions from behavior evidence.
- Added non-executing static file triage with SHA-256, signature, entropy and selected suspicious-string checks.
- Deepfake image verification and more robust video frame sampling; explicitly labels the current method as general-purpose vision-model triage.

## Threat intelligence
- Added optional VirusTotal lookup for URLs, domains, IPs and file hashes.
- The integration is disabled without `VIRUSTOTAL_API_KEY`; lookup is explicit and the UI discloses that the IOC is sent to VirusTotal.

## Security and operations
- Narrowed CORS defaults to local origins and disabled credentialed cross-origin requests.
- Added common security response headers.
- Added file-size limits, image validation, sanitized upload names and temp-file cleanup.
- Escaped untrusted dynamic content before rendering in the frontend.
- Improved SQLite busy timeout and WAL mode.
- Updated history validation and unknown-risk counting.
- Updated the Windows launcher to invoke pip and Uvicorn as Python modules.

## Validation performed
- Python compile check: passed.
- JavaScript syntax check: passed.
- Unit tests: 9 passed.
- FastAPI smoke tests: root, health, OpenAPI, stats, IOC status, invalid URL, invalid IOC, empty upload and invalid image checks passed.
- API fallback tests ran with Ollama unavailable in the build environment. Live Gemma inference and VirusTotal API-key lookup still require verification on the user's machine.


## 3.0.0 — Interface & Intelligence Workspace

- Added centered module navigation rail with smooth navigation.
- Added per-analyzer capability panels.
- Added interactive world map with country click-to-zoom and geographic profile; no fabricated threat telemetry.
- Added honest confusion-matrix placeholders pending labelled benchmark datasets.
- Updated application version to 3.0.0.


## CyberShield 3.2 — Map and evaluation-panel correction

- Replaced the CARTO tile endpoint that displayed an API-key-required watermark with OpenStreetMap tiles; no map API key is required.
- Retained real country boundaries and click-to-zoom country selection. The map reports geography only; it does not invent attack telemetry.
- Added an evaluation/confusion-matrix panel below URL, text, deepfake, and ransomware results.
- TP, FP, FN, and TN remain explicitly unmeasured until a labelled hold-out benchmark is configured. A single interactive scan cannot establish those values.
- Added neon-accented chart/card hover states and map styling.
- Updated backend version metadata to 3.2.0.

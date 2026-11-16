# CyberShield 2.0 — Upgrade Notes

This upgrade keeps the existing FastAPI + SQLite + Ollama architecture and strengthens the analysis pipeline.

## What changed

- Centralized Ollama/model/timeout/CORS/upload configuration in `backend/config.py`.
- Ollama calls now request JSON output, use bounded timeouts, parse JSON defensively and report connection/model errors explicitly.
- AI output is validated before being accepted. If AI inference fails, supported modules use a clearly labelled heuristic fallback (`analysis_status: degraded`) rather than silently presenting the fallback as an AI result.
- Standard result metadata now includes `analysis_status`, `analysis_method`, `model`, qualitative `confidence`, `confidence_basis`, and a limitation disclaimer.
- URL checks validate schemes and hostnames and inspect IP literals, user-info, punycode, suspicious TLDs, excessive subdomains, typosquatting-like names and credential-oriented paths. No live reputation check is claimed by this local URL engine.
- Text phishing fallback returns evidence snippets and only reports a URL when one is actually present in the input.
- Ransomware text triage distinguishes family-name mentions from stronger behavior evidence.
- Added `/api/ransomware/file-check` for non-executing static sample triage: SHA-256, file signature, entropy and selected printable-string indicators. It does not execute samples and is not a substitute for sandbox/EDR behavior monitoring.
- Deepfake uploads are size-limited and image content is validated. AI/model failures return an API error instead of a false “not deepfake” result. Video analysis samples up to six frames and labels the method as preliminary vision-model triage, not forensic confirmation.
- Added optional VirusTotal IOC enrichment at `/api/threat-intel/lookup` for URLs, domains, IPs and hashes. It is disabled until `VIRUSTOTAL_API_KEY` is configured. An IOC is sent externally only when the lookup endpoint is explicitly called.
- History now validates filters/limits and reports unclassified scans separately.
- Added security response headers, narrowed local CORS defaults, SQLite WAL/busy-timeout settings and safer frontend HTML escaping.
- Updated `run.bat` to invoke tools through the virtual-environment Python interpreter, avoiding direct `pip.exe`/`uvicorn.exe` launchers.

## Run on Windows

1. Keep your existing `cybershield.db` in the project root if you want to retain scan history. The upgrade does not delete or overwrite it.
2. Open the project folder in File Explorer.
3. Double-click `run.bat`.
4. Open `http://127.0.0.1:8000`.
5. API docs: `http://127.0.0.1:8000/docs`.

The first launch may install Python dependencies into `venv`. Start Ollama Desktop and ensure `gemma3:4b` is installed (`ollama list`). The app remains able to use heuristic fallbacks when Ollama is unavailable, and those results are marked `degraded`.

## Optional VirusTotal configuration

1. Copy `.env.example` to `.env`.
2. Set `VIRUSTOTAL_API_KEY` to your own key.
3. Restart CyberShield.
4. Use the Threat Intelligence screen or `POST /api/threat-intel/lookup`.

Do not commit `.env` or share your API key. VirusTotal lookups disclose the submitted indicator to that provider.

## Important interpretation limits

- A low-risk result means no strong indicators were detected by the configured checks; it does not prove safety.
- Qualitative confidence is not a calibrated probability.
- The current deepfake engine uses a general-purpose vision model. It is not a validated deepfake forensic detector.
- Ransomware file triage is static and non-executing. High entropy alone does not establish ransomware.
- The local URL checks do not fetch the target URL and do not claim live domain reputation or redirect-chain analysis.
- VirusTotal is an optional external enrichment source, not a complete threat-intelligence platform.

## Deployment boundary

The Windows launcher binds the API to `127.0.0.1` for local use. This release does not implement user authentication or role-based access control. Do not change the bind address to `0.0.0.0` or expose the service to an untrusted network without adding authentication, authorization, rate limiting and deployment hardening first.

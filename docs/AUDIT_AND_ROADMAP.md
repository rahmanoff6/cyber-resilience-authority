# CyberShield 3.2 → 4.0: audit, baseline and roadmap

## 1. Baseline measured on the 3.2 archive (before changes)

| Check | Result |
|---|---|
| Python compile (22 files) | passed |
| Existing unit tests | 9 passed |
| `node --check app.js` | passed |
| Backend start, all endpoints respond | yes (Ollama unavailable in build env → heuristic fallbacks, labelled `degraded`) |
| Live Gemma inference, live VirusTotal | **not testable** in the build environment |
| Map | depended on unpkg (Leaflet), a **23 MB** GeoJSON from GitHub and OSM tiles; see defects |

## 2. Defects found and fixed

**Detection correctness**
- Ransomware text: "mass file encryption" regex fired on `/all` in `vssadmin delete shadows /all`; family detection used substrings (`"conti" in "continue"` → false Conti); a stray CJK token in a regex.
- URL: brand matching by substring flagged `pineapple.com` (Apple) and `purchase.com` (Chase); official ccTLD domains (`google.co.uk`) and service domains (`amazonaws.com`, `microsoftonline.com`) were treated as impersonation; any `@` in the path (e.g. `medium.com/@user`) was flagged; registered domain used an 8-entry suffix list, so `github.io` / `s3.amazonaws.com` tenants were misattributed; punycode was only "present/absent" (no homograph comparison); decimal/hex IPs were not recognised; backslash parser-confusion was not modelled.
- Text: "fine" in the threat pattern made "I'm doing fine" threat language; the UI advertised brand-impersonation and prize detection that the heuristics did not implement; links were extracted but never analysed.
- Deepfake: model failure returned HTTP 503 with no analysis at all; the model's "high" was presented without qualification.

**Data integrity**
- Timestamps were stored naive-UTC and serialised without an offset, so browsers displayed them as local time (shifted by the user's UTC offset).
- Unverified AI quotes could reach the legacy `evidence` list (introduced and fixed during this work).

**Security**
- CSP required `'unsafe-inline'` scripts because of inline `onclick` handlers.
- No Host-header validation → **DNS rebinding** could expose the local API to any website.
- Multipart uploads are CORS "simple requests" → **cross-site upload/CSRF** possible.
- No request-body cap before multipart parsing (large uploads spooled to disk); no rate limiting.
- `Referrer-Policy: no-referrer` conflicted with OpenStreetMap's tile policy, which rejects referrer-less tile requests.
- Untrusted text could close the prompt's `<message>` delimiter (prompt-injection surface).

**Maintainability**
- Root-level `test_*.py` scripts called a live server at import, breaking `pytest` from the project root.
- Duplicate persistence code in every router; history stats used one query per type.

## 3. Architectural changes (and why)

| Change | Problem solved | Cost |
|---|---|---|
| Shared result contract (`findings`, `checks`, `ai`, `limitations`) | Every module explains evidence, method and gaps the same way; UI renders all modules with one renderer | Legacy fields are still derived for compatibility |
| AI grounding (`merge_ai_indicators`) | Model claims must quote the input; unverified claims never score; model cannot lower deterministic risk | Slightly fewer AI-only findings counted |
| Ollama JSON-schema `format`, system/user separation, one retry | Fewer malformed responses; instructions separated from untrusted data | Requires Ollama ≥ 0.5 (Gemma 3 already requires ≥ 0.6) |
| `publicsuffixlist` (MPL-2.0, no deps) | Correct registered domains offline | +1 dependency |
| `pefile` (MIT, no deps) | Real PE inspection | +1 dependency |
| `yara-python` optional | Industry-standard static rules without blocking installs | Optional |
| Tile-less Leaflet + bundled Natural Earth | Map works offline, no API key, no tile-policy issues, 565 KB gzip | Basemap is boundaries only (no roads/labels) |
| `intel_observations` table | Provider-attributed geography for the map; correlation history | New table; `scan_history` unchanged |
| Security middleware | Rebinding, CSRF, exposure, size and rate controls | Remote access needs an explicit opt-in |
| Evaluation pipeline | Reproducible confusion matrices with provenance and CIs | Needs labelled data you supply |

## 4. Roadmap (re-prioritised after the audit)

**Next (highest value per effort)**
1. **Run the first real benchmarks** (URL, text) on a published dataset. The pipeline is ready, and this is the single biggest credibility gain. Keep `--split dev` for tuning and report `--split test`.
2. Verify the four threat-intel providers with real keys and add recorded-response fixtures.
3. `.eml` / MIME parsing (headers, HTML parts, attachments → static triage, HTML link-text mismatch).
4. ~~RDAP domain-age lookup as an *explicit*, opt-in enrichment (privacy-equivalent to TI lookups).~~ Done in 4.1.0 (URL deep scan).

**Phase II-III**
5. Dedicated deepfake classifier evaluated on a public benchmark (only ship it with a measured report); C2PA signature validation via the `c2pa` library. *4.1.0 added DeepEye (GAN faces only) as a raise-only signal with its notebook metrics and a spot check; a measured benchmark, face-swap and diffusion coverage are still open.*
6. Indicator extraction across modules (URLs/hashes/IPs from emails and files) into a unified IOC store; correlation between scans.
7. Additional providers only where they add distinct signal (e.g. OTX pulses for actor context).

**Phase IV-V**
8. Incident records grouping related scans; analyst notes; status workflow.
9. Authentication (local accounts or OIDC) **before** any non-localhost deployment; TLS via reverse proxy.
10. Sandboxed dynamic analysis in an isolated VM (e.g. CAPE), never on the CyberShield host.

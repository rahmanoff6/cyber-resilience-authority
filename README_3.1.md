# CyberShield 3.1 — Interface Rebuild

## Interface changes
- Removed the legacy fixed sidebar.
- Added a centered, sticky module navigation rail beneath a compact workspace header.
- Module changes use a short fade/slide transition and return the workspace to the top.
- Moved the interactive geographic map to the main dashboard.
- Added responsive dashboard charts for risk distribution and scan types.

## Data integrity
- Dashboard counts and charts are populated from `/api/history/stats`, which queries the local `scan_history` database table. Empty databases correctly display zero.
- The world map shows country boundaries and supports hover, click-to-zoom and a country profile panel. It does **not** claim to show live attack counts because the current project has no verified country-level telemetry feed.
- Confusion-matrix panels remain explicitly unmeasured. The supplied project does not contain labelled hold-out evaluation datasets for these detectors. TP/FP/FN/TN, accuracy, precision, recall and F1 must not be fabricated. Add labelled test data and run a reproducible benchmark before publishing metrics.

## Running
1. Extract the ZIP into a new folder.
2. If Windows marks the downloaded ZIP as blocked, open ZIP Properties and use **Unblock** (if shown) before extracting. Do not disable Smart App Control or Device Guard.
3. Open the extracted folder.
4. Run `run.bat`. It creates a local virtual environment and installs dependencies from `requirements.txt`.
5. Keep Ollama Desktop running with `gemma3:4b` installed.
6. Open `http://127.0.0.1:8000`.

## Validation performed for this package
- 22 Python files compile successfully.
- Frontend JavaScript passes `node --check`.
- HTML contains exactly one map instance and no legacy sidebar markup.

## External map assets
Leaflet, country boundary GeoJSON and CARTO/OpenStreetMap map tiles require internet access. Threat telemetry is not implied by geographic map data.

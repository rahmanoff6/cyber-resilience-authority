# CyberShield 3.0 — Interface & Intelligence Workspace

## Included in this build
- Centered module navigation rail above the workspace. Selecting a module switches to it and smoothly returns the viewport to the top.
- Capability panels on URL, Email/Text, Deepfake and Ransomware pages, describing the implemented checks and their scope.
- Interactive world map in Threat Intelligence: pan/zoom, country-boundary hover and click-to-zoom, plus a country profile panel.
- Map geography comes from the public `datasets/geo-countries` GeoJSON repository; basemap tiles are served by CARTO using OpenStreetMap data. Internet access is required for these map assets.
- The map deliberately does not display fabricated attack counts. Country-level telemetry is not connected in this release; selecting a country clearly reports that limitation.
- Confusion-matrix evaluation panels are present below each analysis result. They explicitly state that metrics are unavailable until a labelled hold-out dataset and reproducible benchmark are configured. No synthetic TP/FP/FN/TN, accuracy, precision, recall or F1 values are shown.
- Existing risk labels and result coloring remain tied to analyzer output; the app does not invent a numeric accuracy percentage from qualitative confidence.

## Validation
- Python backend compile check: passed.
- Existing test suite: 9 passed.
- JavaScript syntax check: passed.

## Notes
- The map requires a network connection to load Leaflet, country boundaries and map tiles.
- Threat Intelligence enrichment continues to use the configured VirusTotal API key, if supplied.
- A real confusion matrix requires ground-truth labels and held-out test samples for each detector. Do not interpret scan history as a labelled evaluation dataset.

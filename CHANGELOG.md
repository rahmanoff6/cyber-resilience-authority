# Changelog

## 5.2.0: User Book and test samples (2026-11-30)

- **User Book:** `docs/Cyber_Resilience_Authority_User_Book.pdf` explains every page, every check and every result
  with screenshots of the platform, plus a collection of frequently asked questions, guidelines for proper use, a
  glossary and reference tables.
- **Test samples:** `test_samples/` holds dangerous, suspicious and safe inputs for URL Check, Email Analysis,
  Deepfake Detection, Ransomware Detection (text and files), Memory Forensics and Threat Intelligence. Every file
  starts with a short note: the page, the expected result and what to do. Each sample was checked against the engines.
- **Memory Forensics:** lines starting with `#` in an uploaded CSV are treated as notes and skipped.
- **Overview video:** the platform overview is on YouTube and linked from the README.
- **Country panel:** Region shows the map's geographic subregion (for example Central Asia) instead of the World
  Bank group, with Russian and Tajik names.
- **Phone launchers removed for now:** `run_wifi.bat`, `run_public.bat` and `scripts/serve.py` are gone; the
  platform accepts connections only from the computer it runs on. The sign-in stays.

## 5.1.2: No panel, a smaller name (2026-11-29)

- The creator details sit straight on the page again: the black panel and the capsule around the email are
  removed, and the name is smaller.

## 5.1.1: Room to breathe, a signature plate (2026-11-29)

- **Introduction:** the status lights sit lower, level with the side circuit lines, leaving clear space under
  "Under ICTI".
- **Creator block:** a black plate with a much larger name; the role in slate between two short circuit lines, the
  email in a dark capsule, and small graphite buttons. The footer is slate grey, so ivory is kept for the names.
- **Fixes:** the "Not active" badge on the Command Center model cards no longer breaks onto two lines on wide
  screens, and the authority's name stays centred on phones in Russian.

## 5.1.0: Sign-in, phone and public access (2026-11-29)

- **One owner account:** the platform now asks for a login and password. The account can be created only once and only
  on the computer that runs it; after that nobody else can register. Everything else is closed without signing in,
  wrong guesses are slowed down, and "Sign out" sits next to the language buttons. `scripts/reset_owner.py` resets a
  forgotten password.
- **Phone and other devices:** `run_wifi.bat` opens the platform to the same Wi-Fi; `run_public.bat` gives an
  encrypted public address through a Cloudflare quick tunnel (needs `cloudflared` once).
- **Calmer simulation:** the attack simulation (bars, map arcs, labels, "Simulated" badges) is drawn in one muted ivory
  instead of eight bright colours and pink.
- **Creator block:** name, role and email first, then three smaller round buttons under them.
- New tests cover who can create the account, what stays closed, guess limits and the public link.

## 5.0.3: Signed by its creator (2026-11-28)

- **Creator links:** the Command Center now ends with three round buttons (Telegram, LinkedIn, GitHub) in the logo's
  ivory on black, each opening in a new tab, with "Akbar Abdurahmonov, Creator and owner" under them (written in
  Cyrillic in Russian and Tajik).
- **Footer:** the version number is no longer shown; the logo, name and "Under ICTI" stay.
- **Header traces:** one of the two lower circuit lines on each side is removed; it sat too close to the module bar.

## 5.0.2: One line of modules, a glide to the work (2026-11-28)

- **The name in every language:** switching to Russian or Tajik now translates the authority's name too: "Управление
  по киберустойчивости" and "Мақомоти устувории киберӣ", in the header, the footer, the browser tab title and every
  message that names the authority.
- **Module bar on one line again:** a little larger than before 5.0.1, sized to fit the window in one row. On a
  narrower window every button shrinks evenly to stay on one line; only when that would make the text too small does
  the bar fall back to two even rows. Phones keep the sideways scrolling bar.
- **Opening a module glides to it:** choosing a module (or a card that leads to one) smoothly scrolls the page until the
  module bar sits at the top of the window, so the logo leaves the screen and the page you are working on fills it.
  Opening the platform still starts on the introduction.
- **The module bar no longer follows you down the page:** it stays under the introduction instead of floating over the
  content.
- **Circuit traces from the logo:** a few faint traces in the logo's ivory and line weight fill the empty sides of the
  introduction, pointing in toward the shield. Hidden on narrow screens.
- **Phones:** the Command Center panels and the AI Models cards no longer run past the right edge of the screen; the
  wide attack feed table scrolls inside its panel instead.

## 5.0.1: The authority's introduction (2026-11-28)

- **Header:** the logo and the name are centred, much larger and lower on the page, with "Under ICTI" between two lines
  below them, as an introduction to the platform. Under them come the status lights (this computer, the AI engine,
  the language), then the module bar.
- **Module bar:** bigger buttons and icons. When the nine buttons do not fit in one row they form two even rows (five
  and four) in every language; phones keep the scrolling bar.
- **The logo's ivory, used sparingly:** page titles, the zone dividers and the new footer now use the ivory of the name;
  mint stays for live and interactive states, so fewer colours compete on screen.
- **Footer:** the authority's mark, name, "Under ICTI" and the running release on every page.

## 5.0.0: Cyber Resilience Authority (2026-11-28)

- **New name:** CyberShield is now the **Cyber Resilience Authority**, under ICTI (International Cybersecurity and
  Technology Investigation). The name changes everywhere it is shown: the page title, the header, the reports and
  messages in English, Russian and Tajik, the model cards, the API texts, the launchers and the README.
- **New logo:** an ivory shield with five circuit traces, as designed for the authority, in the header (with the serif
  wordmark and "Under ICTI") and as the browser tab icon (`frontend/assets/brand/`).
- **Kept on purpose, so upgrades need nothing:** the database file `cybershield.db`, the `CYBERSHIELD_*` settings in
  `.env`, and the language and location choices saved in the browser.
- Names sent to outside services now read `CRA-Feeds/5.0`, `CRA-RDAP/5.0`, `CRA-DeepScan/5.0` and `CRA-ThreatIntel/5.0`;
  the bundled YARA rules are named `CRA_*`.

## 4.2.9: More room, nothing out of its box (2026-11-27)

- **Command Center spacing:** wider gaps between the totals, the map, the feed panels and the workspace charts, more
  padding inside every panel, and more space around the two zone dividers. The same spacing applies on every page.
- **Threat Intelligence:** a long provider name (MalwareBazaar, URLhaus) no longer runs into its "not configured" badge;
  the badge now sits under every name, and the four cards fill the row.
- **History:** the "Unclassified" badge no longer overlaps the date.
- **Memory Forensics and URL Check:** feature values are rounded (292.52960205078125 becomes 292.53), so the feature
  names stay readable; on phones the names get their own line.
- **Command Center on medium and small screens:** the AI model accuracy cards, the source badges in panel headers and the
  vulnerability counters stay inside their panels; the feed panels switch to two columns below 1400 px wide; the bar
  values and the simulation banner fit on phones; the subtitle next to the logo hides before it would be cut off.
- Checked with an automatic layout audit of every page at 1440, 1280, 1024, 800 and 390 px.

## 4.2.8: Quiet grid background (2026-11-27)

- **Background:** a calmer page behind every section: a faint mint grid that fades towards the bottom, a soft blue
  glow in the top left corner and a soft mint glow in the bottom right. The purple glow at the bottom is gone, so the
  map and the charts stand out more.

## 4.2.7: A plain line above the map (2026-11-26)

- **Command Center:** the "Threat landscape" label box above the map is gone; a single line, fading out at both ends,
  now separates the totals from the map. The "Your workspace" divider below the feed panels is unchanged.
- README: the test count now reads 438.

## 4.2.6: Your workspace, your location on the map, even gauge glow (2026-11-24)

- **Two zones on the Command Center.** A "Threat landscape" label opens the map and its feed panels (the world), and
  a "Your workspace" divider separates what comes from this computer and your own scans: the live host monitor, the
  risk and module charts, detection activity, recent events and model accuracy, framed together in one area.
- **My location (live) on the map.** With the browser's permission a pulsing marker shows where you are, your country
  is outlined, and a status on the map reads "You are in {country} · live · ±accuracy"; clicking it zooms in and opens
  the country with a "You are here" mark. It follows the browser's location service as the position changes. The
  location stays in the browser: CyberShield does not store or send it. When access is blocked or Windows location
  services are off, the status says how to turn it on. The switch is remembered. The Permissions-Policy now allows
  location for the page itself only; camera and microphone stay blocked.
- **Gauges:** the glow around the CPU, memory, disk and model-score rings is no longer cut off at the edges of its
  square drawing area, and a soft, even halo surrounds each ring.
- README: the map section now describes the random simulation targets (since 4.2.2) and the host monitor refresh
  (every 5 s, the process table every 15 s).
- New tests: the dashboard zones, the location layer never sending the position, and the location permission header.

## 4.2.5: Detection results in Russian and Tajik (2026-11-23)

- **Whole reports in Russian and Tajik.** Finding titles and details, check details, the Explanation paragraph,
  provider and lookup messages, error messages and the History headlines now switch with the interface language,
  also for reports opened from History. `frontend/js/i18n-engine.js` lists about 710 texts written by the detection
  engines, and `te()` in `frontend/js/i18n.js` matches them by their English text or by templates such as
  "Brand '{brand}' used outside its official domains": the value stays as it is and the rest is translated.
  Explanations made of several sentences and lists of findings are split where every part matches.
- Quotes from the checked input, URLs, file names, hashes, domains and other data are never translated. Evidence is
  changed only by templates for evidence the engines write themselves (scores, dates), and the page translator now
  skips evidence quotes, the highlighted message, URL details, file names and the History input column.
- The text of the optional AI review (local Gemma model) stays in the language the model wrote it in; its label and
  the notes CyberShield adds to it are translated.
- New tests (`tests/test_engine_translations.py`): every row has Russian and Tajik with the same placeholders; a
  Python copy of the matcher follows the rules in `i18n.js`; every title, detail, check text and message in the
  engine sources has a row; real reports from the URL, email, ransomware text, file triage, media, memory and
  threat-intelligence engines read with no English left apart from data and quotes.

## 4.2.4: Colab buttons open clean notebooks (2026-11-23)

- The "Open in Colab" buttons (URL Check, Email Analysis, Deepfake, Ransomware, Memory Forensics and the AI Models
  cards) now open the owner's own copies of the three training notebooks, shared as "anyone with the link can
  view". They are the English notebooks from `notebooks/`, with no code comments and no Uzbek text. The buttons used
  to open the original hackathon notebooks in teammates' Google Drives, which still showed the old Uzbek notes and
  could not be edited from the owner's account.

## 4.2.3: Full Russian and Tajik interface, notebooks without notes (2026-11-22)

- **Whole interface in Russian and Tajik.** Before, only the menu, page titles and panel titles switched. Now every
  label, button, placeholder, tooltip, message, chart, map tooltip and legend, host-monitor field, report heading,
  verdict, status, check name and AI-model card switches, and dates and numbers use the local format. The old
  key-based labels were replaced by `frontend/js/i18n.js`, which translates the page by its English text and also
  everything drawn later (reports, the host monitor, map tooltips), and `frontend/js/i18n-data.js` with about 880
  English, Russian and Tajik texts. Texts with values use templates such as "{used} of {total} GB". Free text
  written by the detection engines (finding details, explanations, provider messages) stays in English.
- A test checks that every text on the page and every template in `app.js` has a Russian and a Tajik translation,
  with the same placeholders.
- The attack-simulation note no longer says that targets rotate among ten countries (they are random since 4.2.2).
- **Training notebooks:** every code comment was removed (the owner asked for no notes at all), and the PhishGuard
  notebook lost its superseded download cell. The code is unchanged: each cell parses to the same syntax tree.

## 4.2.2: Faster start, always the current interface, random simulation (2026-11-21)

- **Always the current interface:** `index.html` links `app.js` and `style.css` with a version tag
  that changes whenever either file changes, and every static file is sent with
  `Cache-Control: no-cache` (a cheap 304 when unchanged). Before, a browser could keep the 4.1
  script and stylesheet after an update: old layout, a stuck "AI engine" chip, no Tajik and a
  "Cannot set properties of null" message. The page also starts its status checks first now, so
  one missing element can no longer stop the rest of the start-up.
- **Faster start:** `run.bat` and `run.sh` skip the dependency install and the preflight when
  nothing changed since the last successful full check (0.3 s instead of about 8 s before the
  server starts, measured on the development PC). `run.bat --check` repeats the full check, and a
  failed start repeats it automatically next time.
- **Faster pages:** the live host monitor no longer blocks the server (it held it for about a
  second every 3 seconds). The process table is refreshed every 15 seconds in a worker thread and
  the panel polls every 5 seconds. The status check took up to a second because every outbound
  HTTP client rebuilt the TLS certificate store; one shared context (same certificate checks) cuts
  it to about 40 ms. Image, video, memory CSV, file triage and model registry work also runs
  outside the event loop. On the map the country borders are drawn on a canvas, and the
  panel blur and the SVG glow filters, which were redrawn on every animation frame, are gone.
- **Random simulation:** every country with at least one million internet users (151 countries)
  can be a target, drawn uniformly for each attack. Origins get an equal base share plus a small,
  damped extra for real DShield sources (with the bundled feed snapshot the United States had 70%
  of the origins before, about 4% now).
- **Blue "How it checks" blocks** on every page from URL to Threat Intelligence, which now has its
  own four steps: read the indicator, ask the providers, compare the answers, map and save.
- **Only checks that ran:** reports no longer list placeholder rows. Removed: face-swap detection,
  temporal consistency and audio-visual sync (media), memory capture (memory forensics), and DNS,
  WHOIS, redirect chain, TLS and reputation in quick URL scans (the deep scan still adds DNS,
  domain age and the redirect chain when it runs them). The TextShield row is left out while the
  model is not installed; the AI Models page still shows its status. The README no longer lists
  planned features.
- **Notebooks:** saved outputs that still showed Uzbek were cleared (the DeepEye evaluation chart,
  the PhishGuard training chart title and the TextShield cells that print raw dataset rows), and
  Colab's hidden "executed by" account details were removed. Running a notebook draws the charts
  again with English labels.

## 4.2.1: Shorter scan reports (2026-11-21)

- Scan reports no longer show the "Limitations" list or the note under Methodology. Results still
  return `limitations`, `confidence_note` and `disclaimer` for API users.
- Model panels drop the caveat sentences and the "Influence on risk" and "Scope" rows (the caps
  still apply); the note under the contribution bars is one plain sentence.
- Verdict subtitles, explanations and model finding notes are shorter. Where it matters they still
  say so in a few words, for example "This is not a guarantee of safety" or "Not proof that the
  image is genuine".
- One new test keeps the caveat lists out of the interface (415 tests in total).

## 4.2.0: Tajik interface, simpler pages, English training notebooks (2026-11-21)

- **Tajik** joins English and Russian (TJ button). It covers the same labels as Russian plus the
  Command Center panel titles and the Colab buttons; map country names use the Russian names.
  A test checks that every translatable label exists in both dictionaries.
- **Calmer Colab buttons:** a small "Open in Colab" button with the model's notebook name, instead
  of the large glowing one.
- **How each page checks:** the twelve identical "implemented" cards on every analysis page are
  replaced by four steps (for example Read the link, Spot disguises, Check the context, Score it)
  with short labels; the details appear when you point at a check. The section now sits below the
  input box, and the "not implemented / planned" list is no longer shown.
- **Removed from the interface:** the empty "Model evaluation: not yet measured" panels on the
  analysis pages and the benchmark list on the dashboard (the evaluation pipeline and
  `GET /api/evaluation/` remain for developers), and the limitation lists, spot checks and footnote
  on the AI Models page (they stay in the model cards). Accuracy notes now say where the figure
  was measured, for example "Measured in the Colab training notebook on its held-out test split
  (2,211 sites)", and 99.98% is no longer rounded up to 100.0%.
- **Model figures checked against the notebooks:** MemGuard's four-class accuracy is 88.6% on the
  11,612-dump test split (the app showed an unverified 87%); DeepEye's exact results are 96.56%
  accuracy, 0.9651 F1 and 0.9949 ROC-AUC, and its confusion matrix (9,789 / 211 / 477 / 9,523) is
  now shown; dataset sizes now match the files the notebooks used (PhishGuard 11,054 sites,
  MemGuard 58,058 dumps, TextShield 17,711 messages).
- **English training notebooks** in `notebooks/`: comments, headings and printed messages
  translated from Uzbek, the Kaggle API keys that were written in the shared notebook removed (Colab
  secrets are used instead), Google's "Welcome to Colab" template cells removed from the DeepEye
  notebook, a wrong comment about DeepEye's labels corrected (0 = fake, 1 = real), and a final cell
  in the TextShield notebook that exports `NLP.pth` for CyberShield.
- New tests for the translations, the removed panels and the four-step sections (414 in total).

## 4.1.1: Colab links, ten simulated targets, cleaner Command Center (2026-11-21)

- **Google Colab notebook buttons** on the URL Check, Email Analysis, Deepfake Detection, Ransomware
  Detection and Memory Forensics pages, and on every AI Models card. Each opens the notebook where
  that model was trained, in a new tab. The ransomware page links MemGuard, the model that classifies
  ransomware from memory dumps (used on the Memory Forensics page). A test checks that every button
  matches its model card.
- **Simulation targets:** attacks no longer converge on one chosen country. Targets rotate evenly
  among the ten countries with the most internet users (World Bank), listed under the map's layer
  switches; the "Protected region" picker is gone.
- **Removed:** the "Intel" status chip (provider status stays on the Threat Intelligence page) and
  the dashboard's Refresh button.
- **This computer (live)** now spans the full width with gauges, figures and the program list side by
  side, adds CPU cores and network traffic, and labels the PID column "Process ID".
- **TextShield** shows "Not active in this build" with a plain explanation instead of an error-styled
  notice; model tags read "not active" instead of "not installed".
- **House style:** every em dash and en dash was removed from the interface, messages, code comments
  and documents (a test now keeps them out; the third-party YuNet licence is kept verbatim).
- 4 new tests (411 in total).

## 4.1.0: Machine-learning models, live threat feeds and the Command Center (2026-11-18)

Everything the CYBER SHIELD hackathon project had and CyberShield did not, ported and checked,
except the Uzbek translation. Additive only: one new table (`feed_snapshots`), no change to
existing tables or to the result contract (findings gain the source value `ml`).

**New ML models** (all ported, none retrained; accuracy figures are the training notebooks' own
and are labelled as such everywhere)
- **PhishGuard** (URL): XGBoost, 347 trees, 30 UCI phishing features, with the ten features that
  moved each score. Capped at LOW for URL-only scoring and MEDIUM with the deep scan.
- **MemGuard** (new *Memory Forensics* page, `POST /api/memory/check`): binary and 4-class XGBoost
  models on VolMemLyzer features (CIC-MalMem-2022), per-row scores, model agreement and a
  feature-level explanation; four runnable sample files.
- **DeepEye** (deepfake): MobileNetV2 face classifier on the largest face found by the YuNet
  detector, for images and sampled video frames. Raise-only (see below).
- **TextShield** (email, optional): multilingual MiniLM + classifier, capped at LOW; needs PyTorch
  (`requirements-ml.txt`) and the `NLP.pth` weights, otherwise shown as not installed.
- The models run without xgboost or TensorFlow: `backend/ml/xgb_runtime.py` evaluates XGBoost JSON
  in pure Python (matches xgboost 3.4.1 within 3e-6, contributions included; pinned by
  `tests/fixtures/xgb_reference.json`) and `backend/ml/deepeye.py` runs MobileNetV2 in NumPy (matches the
  original model in TensorFlow 2.20 within 2e-6 on 19 images; recorded in the DeepEye model card).
- **AI Models** page and dashboard cards: reported accuracy, F1, ROC-AUC, confusion matrices,
  per-class metrics, split-gain feature importance computed from the trees, dataset, licence,
  caveats and spot checks (`GET /api/ml/models`).

**Defects in the original project fixed while porting**
- DeepEye's sigmoid output is the probability of a *real* face; the hackathon app read it as
  "fake", so every verdict was inverted (checked on 6 real photographs).
- Six PhishGuard page features had inverted directions (RequestURL, LinksInScriptTags,
  StatusBarCust, DisableRightClick, UsingPopupWindow, IframeRedirection).
- Features that can no longer be computed (Alexa traffic, PageRank, Google index, backlinks) were
  constants; they are now sent as missing. No third-party "page rank" request is made; WHOIS is
  replaced by RDAP.
- MemGuard's family label is reported with its score and model agreement instead of as a certainty.
- The hackathon dashboard's fabricated attack counters are replaced by real feeds plus a simulation
  that is labelled as one.

**URL deep scan** (opt-in checkbox / `deep_scan: true`)
- One SSRF-safe page download (`backend/services/safe_fetch.py`: public addresses only, every
  redirect re-validated, no cookies or scripts, 2 MB / 8 s caps) and one RDAP lookup through the
  IANA bootstrap (`backend/services/rdap.py`). New findings `url.new_domain` (< 30 days, medium),
  `url.young_domain` (< 6 months, low) and `url.no_registration` (medium); the DNS, redirect-chain
  and domain-age checks are now performed instead of "not performed".

**Command Center** (dashboard)
- Global Threat Map with layers: DShield attack sources and Spamhaus criminal networks (real), your
  provider lookups (real) and an animated attack simulation towards a region you choose. The
  simulation's origins follow the real DShield distribution and internet users per country; it is
  marked SIMULATED on the map, the layer switch, its counters and its feed table.
- Country panel with World Bank 2025 population, internet users (latest year per country),
  capital, region and income level (`frontend/assets/geo/country_stats.json`, 215 countries,
  replacing the 2019 Natural Earth estimates).
- Panels for CISA KEV exploited vulnerabilities, top attack sources, criminal networks by country
  and **This computer (live)**: CPU, memory, disk, uptime and top processes via `psutil`
  (`GET /api/system/live`; psutil added to `requirements.txt`, lazily loaded).
- `GET /api/threat-intel/feeds`, `POST /api/threat-intel/feeds/refresh`: DShield, Spamhaus
  ASN-DROP and CISA KEV with per-source isolation and retrieval times; DShield IPs are placed with
  the offline DB-IP database (downloaded to `data/` on refresh). A snapshot is bundled in
  `backend/feeds/seed.json`. Leading-zero IPs are accepted.

**Design**
- New glowing dark theme, a module rail where every module has its own icon (Command Center, URL,
  Email, Deepfake, Ransomware, Memory, Threat Intelligence, AI Models, History), score gauges and
  contribution bars. Layout checked at 1440 px and 375 px; reduced-motion is respected.

**Behaviour decided in this release**
- DeepEye can raise risk but never lower it: with only a low DeepEye score the image stays
  UNCLASSIFIED (`no_synthetic_face_indicators_ml_classifier`, risk `unknown`), because it caught
  only 2 of 5 faces from a current StyleGAN generator. 50-80 % is a weak signal (LOW), 80 % or more
  is MEDIUM.
- TextShield's availability check no longer raises when a package is broken or blocked by policy.

**Other**
- `scripts/preflight.py` lists psutil; `tests/conftest.py` keeps downloaded data in the temp folder;
  `.gitignore` excludes `data/`.
- New tests: `test_ml_models.py`, `test_deep_scan.py`, `test_threat_feeds.py`, and degradation
  tests for blocked psutil and blocked PyTorch. The suite is now 407 tests.

## 4.0.2: Fixes from the full code review (2026-11-18)

Every problem below was reproduced against the 4.0.1 code before it was fixed, and each fix has a
regression test (58 new tests; the suite is now 328 tests). No database schema change.

**Crash**
- A URL with six or more literal `%` signs and no valid `%XX` escape raised `AttributeError`, so
  `/api/url/check` returned HTTP 500, and so did `/api/text/check` for any message containing such a
  link. A randomized test now checks that the URL engine raises only `ValueError` on odd input.

**Missed detections**
- Brand-named hosts on shared platforms were treated as the brand's own domains
  (`microsoft.ngrok.io/login` and `paypal.com.de/webscr` were LOW). The country-domain rule (`google.de`) now
  requires an ICANN public suffix ending in a country code, as its comment always said.
- Email: `Authentication-Results` folded over several lines (how mail clients show raw headers) and
  `Received-SPF: fail` were never recognised. Headers are now unfolded and Received-SPF is parsed.
- `http:\\evil.com` was rejected (422) instead of analysed; backslashes are now converted before the scheme
  is repaired, as browsers do.
- Shorthand IPv4 hosts (`127.1`, `10.1.257`) are now recognised as encoded IP addresses (WHATWG parser rules).

**False positives that produced "phishing" or "ransomware" verdicts on legitimate input**
- Typosquatting: `cloud` (icloud) and `finance` (binance) are excluded from edit-distance matching
  (`TYPOSQUAT_EXCLUSIONS`); character substitutions such as `icl0ud` are still caught. This also fixes the
  email sender look-alike check.
- Brand names: a brand in the *registered* name stays HIGH; a brand only in a *subdomain* of an unrelated
  domain is now a MEDIUM `url.brand_in_subdomain` finding (`apple.stackexchange.com`); subdomains of a
  catalogued brand's own domain (`outlook.office365.com`) are not flagged. Added verified official domains:
  `github.blog`, `github.dev`, `amazon.jobs`, `amazon.science`, and the GitHub Pages sites of the Google,
  Microsoft, Meta (facebook) and Netflix organisations.
- Mixed-script: Japanese (Han + Kana), Korean (Han + Hangul) and Chinese (Han + Bopomofo) labels are no longer
  reported; Latin mixed with any other script still is.
- A path ending in `.com` (`/gui/domain/example.com`) is no longer an "executable download"; `.pdf.com`
  double extensions still are.
- Brand domains in paths must be whole host names (`g.co` no longer matches inside `img.compressed`).
- Hyphens are counted on the displayed name, not the punycode form (`bücher.de` is no longer "heavily
  hyphenated").
- An empty user-info (`https://@example.com`) is no longer reported.
- Ransom-note rule: product wording such as "your files are encrypted and synced/backed up/stored" or "...
  for your security" is no longer a ransom note (text triage and file strings).
- Deepfake provenance: generator and editor names now match whole words (`Imagenomic` is not `Imagen`).

**Consistency (closes handoff items 10.3 #1, #2, #4 and #5)**
- Ransomware-text AI review now follows the same rule as URL and email: only grounded, new findings are
  scored; the model's own `risk_level`/verdict is shown but never merged (#1).
- All modules persist through `history_service` (`record_scan()`, or `new_scan()` for the threat-intel
  lookup that writes observations in the same transaction) (#2).
- `/api/health` reports `limits`; the UI checks uploads and shows the limits from the server's configuration
  instead of hard-coded 25/100/25 MB, and the file-check 413 message states the configured size (#4).
- Documentation now states that only accuracy, precision and recall carry Wilson intervals (#5).

**Other**
- AI evidence spans are computed on the original text (an ellipsis earlier in the message used to shift
  highlights).
- Deepfake `MODEL_RISK_CAP` is now actually applied (it only changed the displayed text before). Videos in
  which a minority of frames is flagged get the new classification `some_frames_flagged_model_observation`
  instead of "no visible indicators".
- `testserver` is no longer in the default Host allowlist (the test suite adds it through the environment).
- `scripts/smoke_test.py` prints failed requests instead of crashing.
- The threat-intelligence privacy statement now says that the URL is sent as entered (including user-info
  and query string; only the fragment is removed).
- New limitation stated in text and file triage: documents that *describe* ransomware contain the same
  phrases as ransom notes and can be flagged.

## 4.0.1: Windows start-up fix (Application Control)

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

## 4.0.0: Explainable detection, intelligence layer, hardened local service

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

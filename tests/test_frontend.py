"""Static checks on the interface and texts (no browser needed)."""
import json
import re
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DASHES = (chr(0x2014), chr(0x2013))  # em dash, en dash
INDEX = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
APP = (ROOT / "frontend" / "js" / "app.js").read_text(encoding="utf-8")


def test_no_em_or_en_dashes_in_project_texts():
    """House style: plain punctuation only (the third-party YuNet licence is kept verbatim)."""
    offenders = []
    for folder in ("frontend", "backend", "scripts", "tests", "docs", "evaluation"):
        for path in (ROOT / folder).rglob("*"):
            if (path.is_file() and path.suffix in {".py", ".js", ".html", ".css", ".json", ".md", ".txt"}
                    and path.name != "LICENSE-yunet.txt" and "__pycache__" not in path.parts):
                text = path.read_text(encoding="utf-8", errors="ignore")
                offenders += [f"{path.relative_to(ROOT)}" for ch in DASHES if ch in text]
    for name in ("README.md", "CHANGELOG.md", ".env.example", "run.bat", "run.sh", "run_wifi.bat", "run_public.bat"):
        if any(ch in (ROOT / name).read_text(encoding="utf-8") for ch in DASHES):
            offenders.append(name)
    assert not offenders, sorted(set(offenders))


def test_every_ml_module_links_to_its_colab_notebook():
    cards = {name: json.loads((ROOT / "backend" / "ml" / "model_cards" / f"{name}.json").read_text(encoding="utf-8"))
             for name in ("phishguard", "memguard", "deepeye", "textshield")}
    buttons = re.findall(r'<a class="btn btn-colab" data-colab="(\w+)" href="([^"]+)" target="_blank" rel="noopener noreferrer"', INDEX)
    assert {model for model, _ in buttons} == set(cards)
    for model, href in buttons:
        assert href == cards[model]["training_notebook"] and href.startswith("https://colab.research.google.com/")
    sections = {section: body for section, body in re.findall(r'<section id="([\w-]+)" class="section"(.*?)</section>', INDEX, re.S)}
    expected = {"url": "phishguard", "text": "textshield", "deepfake": "deepeye", "memory": "memguard", "ransomware": "memguard"}
    for section, model in expected.items():
        assert f'data-colab="{model}"' in sections[section], section


def test_removed_controls_stay_removed():
    assert 'id="chip-ti"' not in INDEX and "chip-ti" not in APP  # threat-intel status chip
    assert "refresh-dashboard" not in INDEX and "refresh-dashboard" not in APP
    assert 'id="sim-target"' not in INDEX and "state.sim.target " not in APP  # one fixed target region


def test_simulation_picks_random_targets_worldwide():
    # Any country with a million internet users can be hit, drawn uniformly for every attack.
    assert "const SIM_MIN_ONLINE = 1e6;" in APP and "state.sim.targets = pool;" in APP
    assert "pool[Math.floor(Math.random() * pool.length)]" in APP
    assert "SIM_TARGET_COUNT" not in APP and "'UZ'" not in APP and "Uzbekistan" not in APP + INDEX
    assert "SIMULATION: synthetic events, not real attack telemetry" in INDEX


def test_every_element_the_script_looks_up_exists():
    """A missing element used to stop the start-up wiring (and the status chips) with a null error."""
    ids = set(re.findall(r'id="([\w-]+)"', INDEX)) | set(re.findall(r'id="([\w-]+)"', APP))
    used = set(re.findall(r"\$\('#([\w-]+)", APP)) | set(re.findall(r"\bon\('#([\w-]+)'", APP))
    assert len(used) > 20 and not used - ids, sorted(used - ids)


def _translations():
    data = (ROOT / "frontend" / "js" / "i18n-data.js").read_text(encoding="utf-8")
    body = data.split("window.CS_I18N_ENTRIES = [", 1)[1].rsplit("];", 1)[0]
    return {" ".join(en.split()): (ru, tg) for en, ru, tg in json.loads(f"[{body}]")}


class _PageText(HTMLParser):
    """Every text node and text attribute a visitor can see in index.html (what i18n.js translates)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.found = [], []

    def handle_starttag(self, tag, attrs):
        if tag not in {"input", "br", "img", "meta", "link", "use", "path", "circle", "rect", "hr"}:
            self.stack.append(tag)
        for name, value in attrs:
            if name in {"placeholder", "title", "aria-label", "alt", "data-desc"} and value:
                self.found.append(" ".join(value.split()))

    def handle_endtag(self, tag):
        while self.stack and self.stack.pop() != tag:
            pass

    def handle_data(self, data):
        if not {"script", "style", "code", "symbol"} & set(self.stack):
            self.found.append(" ".join(data.split()))


# Names and codes that read the same in every language.
UNTRANSLATED = {"EN", "RU", "TJ", "Telegram", "LinkedIn", "GitHub", "abdurahmonovakbar32@gmail.com", "DShield", "Spamhaus", "CISA KEV", "psutil", "MemGuard", "URL"}


def test_every_interface_text_is_translated_to_russian_and_tajik():
    table = _translations()
    assert len(table) > 800
    parser = _PageText()
    parser.feed(INDEX)
    # Upload limits ("25 MB") are written again by app.js from the server settings, in the chosen language.
    page = {t for t in parser.found if re.search(r"[A-Za-z]{2}", t) and t not in UNTRANSLATED and not re.fullmatch(r"\d+ MB", t)}
    missing = sorted(t for t in page if t not in table)
    assert not missing, missing
    # Texts that app.js builds with values or passes through t() must be in the table too.
    literals = set()
    for call in re.finditer(r"\btf?\(", APP):
        head = re.split(r",\s*\{|\)\s*[;,)\]}]", APP[call.end():call.end() + 400], maxsplit=1)[0]
        # string arguments, not the values they are compared with (=== 'degraded') or helper strings ('_count')
        literals |= {m.group(1) for m in re.finditer(r"'((?:[^'\\]|\\.)*)'", head)
                     if not head[:m.start()].rstrip().endswith("===")
                     and re.search(r"[A-Za-z]{2}", m.group(1)) and not m.group(1).startswith("_")}
    assert len(literals) > 60
    missing = sorted(lit for lit in literals if " ".join(lit.split()) not in table)
    assert not missing, missing
    for en, (ru, tg) in table.items():
        holders = set(re.findall(r"\{\w+\}", en))
        assert ru.strip() and tg.strip(), en
        assert set(re.findall(r"\{\w+\}", ru)) == holders == set(re.findall(r"\{\w+\}", tg)), en
    assert 'data-lang="tg"' in INDEX and 'data-lang="ru"' in INDEX and "data-i18n=" not in INDEX


def test_translator_loads_before_the_app():
    names = ("i18n-data.js", "i18n-engine.js", "i18n.js", "app.js")
    order = [INDEX.index(f'src="/static/js/{name}?v=__ASSET_VERSION__"') for name in names]
    assert order == sorted(order)
    main = (ROOT / "backend" / "main.py").read_text(encoding="utf-8")
    assert all(f'"js/{name}"' in main for name in names)  # cache-busting covers the dictionaries too


def test_benchmark_and_limitation_panels_are_not_in_the_interface():
    assert 'class="evaluation"' not in INDEX and 'id="eval-overview"' not in INDEX
    # The AI Models page shows no caveat lists, spot checks or footnotes (model cards still keep them).
    assert "renderEvaluationPanels" not in APP and "m.caveats" not in APP and "spot_checks" not in APP and "data.note)}</p>`;" not in APP


def test_each_analysis_page_explains_its_checks_in_four_steps():
    for section in ("url", "text", "deepfake", "ransomware", "memory", "threat-intel"):
        assert f'<div class="capabilities" data-module="{section}"></div>' in INDEX
        body = re.search(rf"\n  '?{section}'?: \{{ title: '[^']+', steps: \[\n(.*?)\n  \] \}},", APP, re.S).group(1)
        assert body.count("\n    ['i-") + body.startswith("    ['i-") == 4, section


def test_how_it_checks_blocks_use_one_blue_tone():
    css = (ROOT / "frontend" / "css" / "style.css").read_text(encoding="utf-8")
    assert ".how-step:nth-child" not in css and "--tone: var(--primary);" in css
    chip = re.search(r"\.how-chip \{(.*?)\}", css, re.S).group(1)
    assert "color: var(--primary-ink)" in chip and "rgba(76, 155, 255" in chip


def test_scan_reports_skip_limitation_lists_and_model_caveats():
    # Results still carry "limitations" for API users; the interface keeps reports short.
    assert "renderLimitations" not in APP and "<h3>Limitations</h3>" not in APP
    for phrase in ("not a confidence", "Influence on risk", "approx_contribs", "Not used for scoring"):
        assert phrase not in APP, phrase


def test_dashboard_separates_the_world_from_your_workspace():
    dashboard = re.search(r'<section id="dashboard".*?</section>', INDEX, re.S).group(0)
    world, workspace = dashboard.index('zone-divider world'), dashboard.index('zone-divider workspace')
    assert world < dashboard.index('class="panel map-panel') < dashboard.index('class="cc-grid"') < workspace
    zone = dashboard[dashboard.index('class="workspace-zone"'):]
    # Everything about this computer and the user's own scans sits in the workspace zone, after the divider.
    for part in ('id="host-panel"', 'id="chart-risk"', 'id="chart-modules"', 'id="chart-trend"', 'id="recent-events"', 'id="ml-overview"'):
        assert part in zone and dashboard.index(part) > workspace, part
    grid = dashboard[dashboard.index('class="cc-grid"'):workspace]
    assert 'id="host-panel"' not in grid


def test_my_location_layer_stays_in_the_browser():
    assert 'data-layer="location"' in INDEX and 'id="me-status"' in INDEX and "lg-me" in INDEX
    block = APP[APP.index("/* ─────────────── Your location"):APP.index("/* ─────────────── Real feeds")]
    assert "watchPosition" in block and "clearWatch" in block and "countryAt" in block
    assert "api(" not in block and "fetch(" not in block and "postJSON" not in block  # the position is never sent


def test_cyber_resilience_authority_branding():
    assert '<span class="brand-name">Cyber Resilience Authority</span>' in INDEX and '<span class="brand-tag">Under ICTI</span>' in INDEX
    assert 'href="/static/assets/brand/favicon.svg"' in INDEX and 'src="/static/assets/brand/cra-mark.svg"' in INDEX
    assert all((ROOT / "frontend" / "assets" / "brand" / name).is_file() for name in ("cra-mark.svg", "favicon.svg"))
    footer = INDEX[INDEX.index('<footer class="site-footer">'):INDEX.index("</footer>")]  # logo and name on every page
    assert "Cyber Resilience Authority" in footer and "Under ICTI" in footer and "version" not in footer
    old_name = [str(p.relative_to(ROOT)) for p in (ROOT / "frontend").rglob("*")
                if p.is_file() and p.suffix in {".html", ".js", ".css", ".svg"} and "vendor" not in p.parts
                and "CyberShield" in p.read_text(encoding="utf-8", errors="ignore")]
    assert not old_name, old_name


def test_authority_name_changes_with_the_language():
    table = _translations()
    assert table["Cyber Resilience Authority"] == ("Управление по киберустойчивости", "Мақомоти устувории киберӣ")
    assert table["Under ICTI"] == ("При ICTI", "Дар назди ICTI")
    engine = (ROOT / "frontend" / "js" / "i18n-engine.js").read_text(encoding="utf-8")
    body = engine.split("window.CS_I18N_ENGINE = [", 1)[1].rsplit("];", 1)[0]
    rows = list(table.values()) + [tuple(r[1:]) for r in json.loads(f"[{body}]")]
    # Russian and Tajik sentences name the authority in that language too, never in English.
    assert not [r for r in rows if any("Cyber Resilience Authority" in c for c in r)]


def test_module_bar_stays_put_on_one_line_and_opening_a_module_glides_to_it():
    css = (ROOT / "frontend" / "css" / "style.css").read_text(encoding="utf-8")
    rail = css[css.index(".module-rail {"):css.index("}", css.index(".module-rail {"))]
    assert "sticky" not in rail and "flex-wrap: nowrap" in rail  # one line, and it does not follow the page down
    assert "fitModuleRail" in APP and "--pill-size" in APP and "var(--pill-size" in css
    nav = APP[APP.index("function navigate("):APP.index("function navigate(") + 1200]
    assert "showWorkArea()" in nav and "scrollTo({ top: 0" not in nav
    assert "{ updateHash: false, scroll: false }" in APP  # the first view is still the introduction
    traces = (ROOT / "frontend" / "assets" / "brand" / "intro-traces.svg").read_text(encoding="utf-8")
    assert "#ece4d2" in traces and "intro-traces.svg" in css  # the logo's ivory beside the introduction


def test_creator_links_and_name_close_the_command_center():
    dashboard = INDEX[INDEX.index('<section id="dashboard"'):INDEX.index('<section id="url"')]
    block = dashboard[dashboard.index('<div class="creator">'):]
    assert re.findall(r'<a class="social" href="([^"]+)" target="_blank" rel="noopener noreferrer"', block) == [
        "https://t.me/rhmnff4", "https://www.linkedin.com/in/akbar-abdurahmonov", "https://github.com/rahmanoff6"]
    # name, role and email first, the three buttons under them
    order = [block.index(part) for part in ('<p class="creator-name">Akbar Abdurahmonov</p>',
             '<p class="creator-role">Creator and owner</p>', 'href="mailto:abdurahmonovakbar32@gmail.com"',
             '<nav class="creator-links"')]
    assert order == sorted(order)
    assert INDEX.count('<div class="creator">') == 1  # only the Command Center


def test_sign_in_page_is_translated_and_wired():
    login = (ROOT / "frontend" / "login.html").read_text(encoding="utf-8")
    script = (ROOT / "frontend" / "js" / "login.js").read_text(encoding="utf-8")
    table = _translations()
    parser = _PageText()
    parser.feed(login)
    texts = {t for t in parser.found if re.search(r"[A-Za-z]{2}", t) and t not in UNTRANSLATED}
    texts |= set(re.findall(r"(?:showError\(|textContent = )'([^']+)'", script))
    assert not sorted(t for t in texts if t not in table)
    used = set(re.findall(r"\$\('#([\w-]+)", script))
    assert used and not used - set(re.findall(r'id="([\w-]+)"', login))
    assert 'method="post"' in login and "data-action=\"sign-out\"" in INDEX and "'sign-out'" in APP


def test_attack_simulation_is_drawn_in_one_ivory():
    css = (ROOT / "frontend" / "css" / "style.css").read_text(encoding="utf-8")
    types = APP[APP.index("const ATTACK_TYPES = ["):APP.index("];", APP.index("const ATTACK_TYPES = ["))]
    assert "color" not in types and "const SIM_COLOR = '#d8cfb9';" in APP and "var(--sim-bar)" in APP
    sim_badge = re.search(r"^\.sim-badge \{[^}]*\}", css, re.M).group(0)
    assert "var(--ivory)" in sim_badge and "255, 77, 210" not in sim_badge

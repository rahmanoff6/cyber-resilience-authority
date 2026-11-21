"""Static checks on the interface and texts (no browser needed)."""
import json
import re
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
    for name in ("README.md", "CHANGELOG.md", ".env.example", "run.bat", "run.sh"):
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


def _dictionary_keys(lang):
    block = re.search(rf"\n  {lang}: \{{\n(.*?)\n  \}},", APP, re.S).group(1)
    return set(re.findall(r"(\w+): '", block))


def test_every_interface_label_is_translated_to_russian_and_tajik():
    keys = set(re.findall(r'data-i18n="(\w+)"', INDEX))
    assert keys and "colab_open" in keys
    for lang in ("ru", "tg"):
        missing = keys - _dictionary_keys(lang)
        assert not missing, (lang, sorted(missing))
    assert 'data-lang="tg"' in INDEX and 'data-lang="ru"' in INDEX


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

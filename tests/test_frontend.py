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


def test_simulation_spreads_attacks_over_ten_targets():
    assert "const SIM_TARGET_COUNT = 10;" in APP
    assert "targets[Math.floor(Math.random() * targets.length)]" in APP
    assert "SIMULATION: synthetic events, not real attack telemetry" in INDEX

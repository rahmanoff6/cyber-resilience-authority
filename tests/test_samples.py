"""The test samples in test_samples/: every page has dangerous, suspicious and safe inputs with notes on top."""
from pathlib import Path

from backend.services import memguard

ROOT = Path(__file__).resolve().parent.parent / "test_samples"


def test_every_page_has_three_groups_with_notes():
    pages = ["1_URL_Check", "2_Email_Analysis", "3_Deepfake_Detection", "4_Ransomware_Detection", "5_Memory_Forensics",
             "6_Threat_Intelligence"]
    assert sorted(p.name for p in ROOT.iterdir() if p.is_dir()) == pages
    for page in pages:
        names = [p.as_posix() for p in (ROOT / page).rglob("*") if p.is_file()]
        for group in ("dangerous", "suspicious", "safe"):
            assert any(group in name for name in names), (page, group)
    for text_file in ROOT.rglob("*.txt"):
        first = text_file.read_text(encoding="utf-8").splitlines()[0]
        assert first == "# Cyber Resilience Authority, test sample", text_file


def test_memory_samples_keep_their_notes_and_still_parse():
    for csv_file in (ROOT / "5_Memory_Forensics").glob("*.csv"):
        data = csv_file.read_bytes()
        assert data.startswith(b"# ")
        rows, problems = memguard.parse_csv(data)
        assert len(rows) == 5 and not problems

"""Static (non-executing) file triage for the ransomware module.

Public entry point: ``analyze_file_static(data, filename)``. Submodules:

    signatures     magic-byte file identification
    naming         extension mismatch / double extension / bidi tricks
    entropy        whole-file and windowed entropy
    pe             pefile-based PE header, section and import inspection
    containers     ZIP central-directory inspection (no extraction)
    office         OOXML / OLE macro indicators
    strings_scan   ASCII + UTF-16LE string indicators
    yara_scan      optional YARA scanning with bundled rules
    ransom_patterns shared ransomware text rules (also used by text triage)
"""
from .engine import analyze_file_static

__all__ = ["analyze_file_static"]

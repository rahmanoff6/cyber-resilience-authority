"""Optional YARA scanning over the in-memory sample using the bundled rule directory.

yara-python is optional. When it is missing, or no rules exist, the check is reported
as ``not_performed`` with the reason. Rules are compiled once and re-compiled only when
the rule files change.
"""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from backend.services.analysis_utils import check, finding

from .common import Section, printable

try:
    import yara  # type: ignore[import-not-found]
    _YARA_IMPORT_ERROR: str | None = None
except Exception as _exc:  # noqa: BLE001 - optional dependency (ImportError or a broken native library)
    yara = None
    _YARA_IMPORT_ERROR = str(_exc)


def _unavailable_reason() -> str:
    from backend.native import is_policy_block
    if _YARA_IMPORT_ERROR and is_policy_block(_YARA_IMPORT_ERROR):
        return "yara-python is installed but its native library was blocked by Windows Application Control"
    if _YARA_IMPORT_ERROR and "No module named" not in _YARA_IMPORT_ERROR:
        return f"yara-python could not be loaded: {_YARA_IMPORT_ERROR[:160]}"
    return "yara-python is not installed"

MATCH_TIMEOUT_SECONDS = 20
MAX_MATCHES = 25
_lock = threading.Lock()
_cache: dict[str, Any] = {"key": None, "rules": None, "error": None}


def rule_files(rules_dir: Path) -> list[Path]:
    if not rules_dir.is_dir():
        return []
    return sorted(path for path in rules_dir.iterdir() if path.suffix.lower() in {".yar", ".yara"} and path.is_file())


def load_rules(rules_dir: Path) -> tuple[Any, str | None, int]:
    """Return (compiled rules or None, reason/error, rule file count). Cached per file set + mtimes."""
    files = rule_files(rules_dir)
    if yara is None:
        return None, _unavailable_reason(), len(files)
    if not files:
        return None, f"no .yar rule files found in {rules_dir}", 0
    key = tuple((str(path), path.stat().st_mtime_ns) for path in files)
    with _lock:
        if _cache["key"] != key:
            try:
                rules = yara.compile(filepaths={f"ns{i}_{path.stem}": str(path) for i, path in enumerate(files)})
                _cache.update(key=key, rules=rules, error=None)
            except Exception as exc:  # noqa: BLE001 - yara.SyntaxError and friends
                _cache.update(key=key, rules=None, error=f"rule compilation failed: {printable(str(exc), 200)}")
        return _cache["rules"], _cache["error"], len(files)


def _string_identifiers(match: Any) -> list[str]:
    identifiers = []
    for item in getattr(match, "strings", []) or []:
        # yara-python >= 4.3 returns StringMatch objects; older versions return (offset, identifier, data) tuples.
        identifier = getattr(item, "identifier", None) or (item[1] if isinstance(item, tuple) and len(item) > 1 else None)
        if identifier:
            identifiers.append(str(identifier))
    return sorted(set(identifiers))[:20]


def _match_to_finding(match: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    meta = dict(getattr(match, "meta", {}) or {})
    severity = str(meta.get("severity", "medium")).lower()
    severity = severity if severity in {"low", "medium", "high"} else "medium"
    identifiers = _string_identifiers(match)
    description = printable(str(meta.get("description", "")), 240) or None
    family = printable(str(meta["family"]), 60) if meta.get("family") else None
    row = {"rule": match.rule, "namespace": getattr(match, "namespace", None), "severity": severity,
           "description": description, "family": family, "tags": list(getattr(match, "tags", []) or [])[:10],
           "matched_strings": identifiers}
    item = finding(
        f"yara_{match.rule}", f"YARA rule matched: {match.rule}", severity, category="yara_signature", source="yara",
        evidence=f"{match.rule}: {', '.join(identifiers) or 'condition-only match'}",
        detail=(description or "Bundled Cyber Resilience Authority rule.") + (f" Family: {family}." if family else ""))
    return item, row


def scan_yara(data: bytes, rules_dir: Path) -> Section:
    section = Section()
    rules, reason, file_count = load_rules(rules_dir)
    if rules is None:
        status = "error" if reason and reason.startswith("rule compilation") else "not_performed"
        section.checks.append(check("yara", "YARA signature scan", status, reason or "YARA unavailable"))
        section.details = {"performed": False, "reason": reason, "rule_files": file_count}
        return section
    try:
        matches = rules.match(data=data, timeout=MATCH_TIMEOUT_SECONDS)
    except Exception as exc:  # noqa: BLE001 - yara.TimeoutError / yara.Error
        section.checks.append(check("yara", "YARA signature scan", "error", f"Scan failed: {printable(str(exc), 160)}"))
        section.details = {"performed": False, "reason": type(exc).__name__, "rule_files": file_count}
        return section
    rows = []
    for match in matches[:MAX_MATCHES]:
        item, row = _match_to_finding(match)
        section.findings.append(item)
        rows.append(row)
    section.details = {"performed": True, "rule_files": file_count, "matches": rows}
    detail = (f"{len(rows)} rule(s) matched: {', '.join(row['rule'] for row in rows)}." if rows
              else f"No matches from {file_count} bundled rule file(s).")
    section.checks.append(check("yara", "YARA signature scan", "flag" if rows else "pass", detail))
    return section

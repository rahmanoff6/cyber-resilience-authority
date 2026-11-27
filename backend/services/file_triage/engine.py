"""Static file triage orchestrator: runs each module safely and assembles the shared result.

The sample is treated purely as bytes. It is never executed, imported, loaded, or
extracted to disk, and no module's failure can turn into an HTTP 500: any unexpected
exception becomes an ``error`` row in ``checks``.
"""
from __future__ import annotations

import hashlib
import logging
import mimetypes
from pathlib import PurePath
from typing import Any, Callable

from backend.config import settings
from backend.services.analysis_utils import (
    ai_meta, check, finalize_result, max_risk, risk_from_findings, score_findings)

from . import containers, office
from .common import Section, printable
from .entropy import inspect_entropy
from .naming import inspect_filename, split_extensions
from .pe import inspect_pe
from .signatures import FileType, describe, identify, refine_zip
from .strings_scan import scan_strings
from .yara_scan import scan_yara

logger = logging.getLogger("cybershield.file_triage")

METHOD = "static-file-triage"
_UNLISTED_ARCHIVES = {"7z", "rar", "gzip", "iso"}
_SUPPORTING_IDS = {"pe_ransomware_capable_imports", "strings_payment_for_decryption", "strings_tor_contact",
                   "strings_crypto_wallet"}
LIMITATIONS = [
    "The sample was never executed: no behavioral, dynamic or sandbox analysis was performed, so runtime actions "
    "(file encryption, network traffic, persistence) cannot be observed.",
    "Authenticode: only the presence of an embedded signature is reported; certificate chain, signer and signature "
    "validity are not verified (signature presence does not equal signature validity).",
    "Entropy is ambiguous: packing, compression, embedded media and encryption all raise it.",
    "YARA coverage is limited to the bundled Cyber Resilience Authority rules, and YARA runs only when yara-python is installed.",
    "Import-based capability profiles describe what a program could do; legitimate backup/archive tools import the "
    "same APIs, and statically linked or runtime-resolved APIs are invisible.",
    "Archive members are not extracted or decompressed (only a few header bytes of some members are sniffed); "
    "compressed or encrypted member contents are not scanned.",
    "String scanning covers printable ASCII/UTF-16LE strings in the first 4 MB only; obfuscated or encrypted strings "
    "are not visible. Office macro source is not decompressed or decompiled.",
    "Documents that describe ransomware (training material, incident reports, detection rules) contain the same "
    "phrases as ransom notes and can be reported as ransomware-associated; static rules cannot tell them apart.",
]


def _safe_filename(filename: str | None) -> str:
    name = PurePath((filename or "sample.bin").replace("\\", "/")).name or "sample.bin"
    return name[:255]


def _guarded(check_id: str, name: str, fn: Callable[..., Section], *args: Any) -> Section:
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - one module failing must not abort the whole triage
        logger.warning("Static triage module %s failed: %s", check_id, type(exc).__name__)
        return Section(checks=[check(check_id, name, "error", f"Module failed: {type(exc).__name__}")])


def _hashes(data: bytes) -> tuple[dict[str, str], Section]:
    digests = {"md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
               "sha256": hashlib.sha256(data).hexdigest()}
    detail = f"MD5 {digests['md5']}, SHA-1 {digests['sha1']}, SHA-256 {digests['sha256']}"
    return digests, Section(checks=[check("hashes", "Cryptographic hashes (MD5/SHA-1/SHA-256)", "info", detail)])


def _signature_check(ftype: FileType, zip_error: str | None) -> Section:
    if ftype.key == "mz":
        status, detail = "flag", "MZ header present but no valid PE header follows (DOS program or malformed PE)."
    elif zip_error:
        status, detail = "error", f"ZIP signature found but the central directory could not be read: {zip_error}"
    else:
        status, detail = "info", f"Detected {ftype.description} ({ftype.mime}) from magic bytes/structure."
    return Section(checks=[check("file_signature", "File signature identification", status, detail)])


def _open_zip(data: bytes, ftype: FileType) -> tuple[containers.ZipIndex | None, str | None]:
    if ftype.key != "zip":
        return None, None
    try:
        return containers.open_zip(data), None
    except Exception as exc:  # noqa: BLE001 - BadZipFile, ValueError, NotImplementedError, ...
        return None, printable(str(exc), 160) or type(exc).__name__


def _run_modules(data: bytes, name: str, ftype: FileType, zip_index, zip_error) -> tuple[Section, dict[str, Any], float]:
    report, details = Section(), {}
    report.extend(_signature_check(ftype, zip_error))
    report.extend(_guarded("filename", "Filename checks", inspect_filename, name, ftype))
    entropy_section, overall = inspect_entropy(data, ftype)
    report.extend(entropy_section)
    details["entropy"] = entropy_section.details
    if ftype.key in {"pe", "mz"}:
        _attach(report, details, "pe", _guarded("pe_structure", "PE header and section inspection", inspect_pe, data))
    else:
        report.checks.append(check("pe_structure", "PE header and section inspection", "not_performed",
                                   "Not a Windows PE file."))
    _archive_and_office(report, details, data, name, ftype, zip_index, zip_error)
    _attach(report, details, "strings", _guarded("strings", "Embedded string indicators", scan_strings, data))
    _attach(report, details, "yara", _guarded("yara", "YARA signature scan", scan_yara, data, settings.yara_rules_dir))
    return report, details, overall


def _attach(report: Section, details: dict[str, Any], key: str, section: Section) -> None:
    report.extend(section)
    if section.details is not None:
        details[key] = section.details


def _archive_and_office(report, details, data, name, ftype, zip_index, zip_error) -> None:
    if zip_index is not None:
        _attach(report, details, "archive", _guarded("archive", "Archive inspection", containers.inspect_zip, zip_index))
    elif zip_error:
        report.checks.append(check("archive", "Archive inspection", "error", f"Unreadable ZIP structure: {zip_error}"))
    elif ftype.key in _UNLISTED_ARCHIVES:
        report.checks.append(check("archive", "Archive inspection", "not_performed",
                                   f"{ftype.description}: member listing is not supported without extra libraries."))
    else:
        report.checks.append(check("archive", "Archive inspection", "not_performed", "Not an archive."))
    ext = (split_extensions(name) or [""])[-1]
    if zip_index is not None and ftype.key.startswith("ooxml_"):
        _attach(report, details, "office", _guarded("office_macros", "Office macro indicators",
                                                   office.inspect_ooxml, zip_index, ext))
    elif ftype.key == "ole":
        _attach(report, details, "office", _guarded("office_macros", "Office macro indicators", office.inspect_ole, data))
    else:
        report.checks.append(check("office_macros", "Office macro indicators", "not_performed", "Not an Office document."))


def _verdict(findings: list[dict[str, Any]]) -> tuple[bool, str, list[str]]:
    """is_ransomware only on ransomware-specific evidence; risk from the shared points scale."""
    verified = [item for item in findings if item.get("verified", True)]
    reasons = []
    yara_high = [item for item in verified if item["source"] == "yara" and item["severity"] == "high"]
    if yara_high:
        rules = ", ".join(item["id"].removeprefix("yara_") for item in yara_high[:3])
        reasons.append(f"high-severity ransomware YARA rule matched ({rules})")
    if any(item["category"] == "ransom_note" for item in verified):
        reasons.append("ransom-note text embedded in the file")
    recovery = any(item["category"] == "recovery_inhibition" for item in verified)
    supporting = [item["title"] for item in verified if item["id"] in _SUPPORTING_IDS]
    if recovery and supporting:
        reasons.append("recovery-inhibition command together with " + supporting[0].lower())
    risk = risk_from_findings(findings)
    if any(item["severity"] == "high" for item in verified) or reasons:
        risk = max_risk(risk, "high")
    return bool(reasons), risk, reasons


def _family(details: dict[str, Any]) -> str:
    matches = (details.get("yara") or {}).get("matches") or []
    ranked = sorted(matches, key=lambda row: row["severity"] != "high")
    return next((row["family"] for row in ranked if row.get("family")), "unknown")


def _explanation(name: str, file_info: dict[str, Any], findings, checks, is_ransomware: bool,
                 reasons: list[str], family: str) -> str:
    counts = {sev: sum(1 for f in findings if f["severity"] == sev and f.get("verified", True))
              for sev in ("high", "medium", "low")}
    ran = [c["name"] for c in checks if c["status"] in {"pass", "flag", "info"}]
    skipped = [f"{c['name']} ({c['status']}: {c['detail']})" for c in checks if c["status"] in {"not_performed", "error"}
               and c["id"] in {"pe_structure", "yara", "archive"} and "Not " not in c["detail"]]
    top = [f["title"] for f in sorted(findings, key=lambda f: ("high", "medium", "low", "info").index(f["severity"]))
           if f["severity"] != "info" and f.get("verified", True)][:4]
    parts = [f"Static triage of '{printable(name, 120)}' ({file_info['detected_type']}, {file_info['size_bytes']} bytes, "
             f"entropy {file_info['entropy_bits_per_byte']} bits/byte). Inspected: {', '.join(dict.fromkeys(ran))}."]
    if skipped:
        parts.append("Not completed: " + "; ".join(skipped) + ".")
    parts.append(f"Findings: {counts['high']} high, {counts['medium']} medium, {counts['low']} low"
                 + (f" (most significant: {'; '.join(top)})." if top else "."))
    if is_ransomware:
        parts.append("Ransomware-specific evidence: " + "; ".join(reasons) + ".")
    else:
        parts.append("No ransomware-specific evidence (ransom note, ransomware YARA match, or recovery-inhibition "
                     "command with supporting indicators) was found.")
    if family != "unknown":
        parts.append(f"A bundled YARA rule associates the content with the {family} family.")
    parts.append("The file was not executed; this is static triage, not behavioral analysis.")
    return " ".join(parts)


def analyze_file_static(data: bytes, filename: str) -> dict[str, Any]:
    """Safe static triage of an uploaded sample. Never executes, loads or extracts it."""
    data = bytes(data or b"")
    name = _safe_filename(filename)
    ftype = identify(data)
    zip_index, zip_error = _open_zip(data, ftype)
    if zip_index is not None:
        ftype = refine_zip(zip_index.names)
    digests, hash_section = _hashes(data)
    report, details, overall = _run_modules(data, name, ftype, zip_index, zip_error)
    if "pe" in details and "is_dll" in details["pe"]:
        ftype = describe(ftype, is_dll=details["pe"]["is_dll"])
    findings, checks = report.findings, hash_section.checks + report.checks
    is_ransomware, risk, reasons = _verdict(findings)
    family = _family(details)
    ext = (split_extensions(name) or [""])[-1]
    file_info = {"filename": printable(name, 255), "size_bytes": len(data), **digests,
                 "detected_type": ftype.description,
                 "mime_guess": ftype.mime if ftype.key not in {"data", "text"} else (mimetypes.guess_type(name)[0] or ftype.mime),
                 "extension": ext, "entropy_bits_per_byte": overall}
    result: dict[str, Any] = {
        "is_ransomware": is_ransomware, "risk_level": risk, "ransomware_family": family,
        "ransomware_evidence": reasons, "risk_score": score_findings(findings),
        "findings": findings, "checks": checks,
        "explanation": _explanation(name, file_info, findings, checks, is_ransomware, reasons, family),
        "analysis_scope": "static_file_triage_only", "file": file_info, **details,
    }
    errored = any(row["status"] == "error" for row in checks)
    confidence = "medium" if is_ransomware and len(reasons) >= 2 else "low"
    return finalize_result(result, method=METHOD, status="partial" if errored else "completed", confidence=confidence,
                           confidence_basis="static indicators only; no execution or behavioral monitoring",
                           ai=ai_meta(used=False, status="not_used"), limitations=LIMITATIONS)

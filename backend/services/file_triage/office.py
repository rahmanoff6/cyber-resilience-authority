"""Office macro indicators for OOXML (from ZIP entry names) and OLE compound files (raw bytes).

Macro source is never decompressed or decompiled. For OLE files the checks look for the
UTF-16LE storage/stream names that VBA projects create and for auto-execution procedure
names in the raw bytes; for OOXML they rely on part names (``vbaProject.bin``) plus a
bounded signature sniff of that part.
"""
from __future__ import annotations

import re
from typing import Any

from backend.services.analysis_utils import check, finding

from .common import Section
from .containers import ZipIndex, sniff_member
from .naming import MACRO_DOC_EXTS

_VBA_STREAM_NAMES = ("_VBA_PROJECT_CUR", "_VBA_PROJECT", "VBA", "Macros", "PROJECTwm")
_AUTO_EXEC = re.compile(rb"\b(Auto_?Open|AutoExec|Auto_?Close|AutoNew|Document_?Open|Document_?Close|"
                        rb"Workbook_?Open|Workbook_?Activate|Workbook_?BeforeClose)\b", re.I)
_SUSPICIOUS_VBA = re.compile(rb"\b(WScript\.Shell|Shell\.Application|URLDownloadToFile|powershell|"
                             rb"CreateObject|MSXML2\.XMLHTTP|ADODB\.Stream|cmd\.exe)\b", re.I)


def _utf16_name(name: str, terminated: bool) -> bytes:
    return name.encode("utf-16-le") + (b"\x00\x00" if terminated else b"")


def inspect_ole(data: bytes) -> Section:
    section = Section()
    # Directory entry names are UTF-16LE and NUL-terminated; short names need the terminator to avoid noise.
    streams = [name for name in _VBA_STREAM_NAMES
               if _utf16_name(name, terminated=len(name) < 8) in data]
    has_vba = any(name.startswith("_VBA_PROJECT") for name in streams) or {"VBA", "PROJECTwm"} <= set(streams)
    auto_exec = sorted({m.group(1).decode("ascii", "replace") for m in _AUTO_EXEC.finditer(data[:8 * 1024 ** 2])})[:10]
    keywords = sorted({m.group(1).decode("ascii", "replace") for m in _SUSPICIOUS_VBA.finditer(data[:8 * 1024 ** 2])})[:10]
    details: dict[str, Any] = {"container": "ole", "vba_project": has_vba, "vba_stream_names": streams,
                               "auto_exec_names": auto_exec if has_vba else [],
                               "suspicious_keywords": keywords if has_vba else [], "source_decompressed": False}
    if has_vba:
        _macro_findings(section, streams, auto_exec, keywords)
    section.details = details
    status = "flag" if has_vba else "pass"
    detail = (f"VBA project streams found ({', '.join(streams)}); auto-exec names: {', '.join(auto_exec) or 'none seen'}."
              if has_vba else "No VBA project storage names found in the compound file.")
    section.checks.append(check("office_macros", "Office macro indicators", status, detail))
    return section


def _macro_findings(section: Section, streams: list[str], auto_exec: list[str], keywords: list[str]) -> None:
    section.findings.append(finding(
        "office_vba_project", "VBA macro project present", "medium", category="office_macro", source="static",
        evidence=", ".join(streams),
        detail="The document contains a VBA project. Macros can run code when enabled by the user."))
    if auto_exec:
        section.findings.append(finding(
            "office_auto_exec", "Auto-executing macro procedure names", "medium", category="office_macro",
            source="static", evidence=", ".join(auto_exec),
            detail="Procedures such as AutoOpen/Document_Open run automatically once macros are enabled. "
                   "VBA source is stored compressed, so absence of these names is not conclusive."))
    if keywords:
        section.findings.append(finding(
            "office_suspicious_vba_keywords", "Suspicious keywords near VBA project", "medium",
            category="office_macro", source="static", evidence=", ".join(keywords),
            detail="Keywords associated with launching processes or downloading content. Found in raw bytes; "
                   "context was not verified because macro source is not decompressed."))


def inspect_ooxml(index: ZipIndex, extension: str) -> Section:
    section = Section()
    names = index.names
    vba_parts = [name for name in names if name.lower().endswith("vbaproject.bin")]
    embeddings = [name for name in names if "/embeddings/" in name.lower()][:20]
    activex = [name for name in names if "/activex/" in name.lower()][:20]
    vba_is_ole = None
    if vba_parts:
        info = next(info for info in index.infos if info.filename == vba_parts[0])
        prefix = sniff_member(index, info)
        vba_is_ole = bool(prefix and prefix.startswith(b"\xd0\xcf\x11\xe0"))
        section.findings.append(finding(
            "office_vba_project", "Macros present (vbaProject.bin)", "medium", category="office_macro",
            source="static", evidence=vba_parts[0],
            detail="The OOXML package contains a VBA project. Its source was not decompressed, so auto-execution "
                   "procedures could not be checked."))
        if extension and extension not in MACRO_DOC_EXTS:
            section.findings.append(finding(
                "office_macro_extension_mismatch", "Macro project inside a non-macro-enabled extension", "low",
                category="office_macro", source="static", evidence=f"{extension} contains {vba_parts[0]}",
                detail="Macro-enabled documents normally use .docm/.xlsm/.pptm; a macro project under another "
                       "extension is unusual."))
    if embeddings or activex:
        section.findings.append(finding(
            "office_embedded_objects", "Embedded OLE objects or ActiveX controls", "low", category="office_content",
            source="static", evidence=", ".join((embeddings + activex)[:5]),
            detail="Embedded objects can carry executables or exploit content and are not inspected further."))
    section.details = {"container": "ooxml", "vba_project": bool(vba_parts), "vba_parts": vba_parts[:10],
                       "vba_part_is_ole": vba_is_ole, "embedded_objects": embeddings, "activex_parts": activex,
                       "source_decompressed": False}
    section.checks.append(check("office_macros", "Office macro indicators", "flag" if vba_parts else "pass",
                                f"vbaProject.bin present: {bool(vba_parts)}; embedded objects: {len(embeddings)}; "
                                f"ActiveX parts: {len(activex)}."))
    return section

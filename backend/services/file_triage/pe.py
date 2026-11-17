"""Windows PE inspection with pefile: headers, sections, imports and packer hints.

pefile only parses the bytes; nothing is mapped for execution or loaded as a module.
Malformed input never raises out of ``inspect_pe``: it becomes an ``error`` check.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Iterable

import pefile

from backend.services.analysis_utils import check, finding

from .common import HIGH_ENTROPY, MAX_LIST_ITEMS, Section, capped, decode_name, printable

MAX_IMPORTS_PROCESSED = 5000
MAX_SECTIONS_SHOWN = 32

IMPORT_CATEGORIES: dict[str, frozenset[str]] = {
    "crypto": frozenset({
        "CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptDeriveKey", "CryptImportKey", "CryptExportKey",
        "CryptAcquireContext", "CryptGenRandom", "CryptDestroyKey", "BCryptEncrypt", "BCryptDecrypt",
        "BCryptGenerateSymmetricKey", "BCryptGenerateKeyPair", "BCryptImportKey", "BCryptImportKeyPair",
        "BCryptOpenAlgorithmProvider", "BCryptGenRandom", "BCryptSetProperty", "NCryptEncrypt", "NCryptImportKey"}),
    "file_enumeration": frozenset({
        "FindFirstFile", "FindFirstFileEx", "FindNextFile", "GetLogicalDrives", "GetLogicalDriveStrings",
        "GetDriveType", "NtQueryDirectoryFile", "FindFirstVolume", "FindNextVolume", "WNetEnumResource"}),
    "file_modification": frozenset({
        "MoveFile", "MoveFileEx", "MoveFileWithProgress", "WriteFile", "SetFileAttributes", "DeleteFile",
        "ReplaceFile", "SetEndOfFile", "NtWriteFile", "SetFileInformationByHandle"}),
    "process_injection": frozenset({
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx", "NtUnmapViewOfSection",
        "ZwUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtCreateThreadEx", "RtlCreateUserThread",
        "NtWriteVirtualMemory"}),
    "anti_analysis": frozenset({
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread",
        "OutputDebugString"}),
    "service_and_recovery": frozenset({
        "OpenSCManager", "OpenService", "ControlService", "ChangeServiceConfig", "DeleteService",
        "EnumServicesStatusEx", "CreateVssBackupComponents", "CreateVssBackupComponentsInternal"}),
    "networking": frozenset({
        "WSAStartup", "socket", "connect", "send", "recv", "gethostbyname", "getaddrinfo", "InternetOpen",
        "InternetOpenUrl", "InternetConnect", "HttpSendRequest", "HttpOpenRequest", "URLDownloadToFile",
        "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest", "WinHttpOpenRequest"}),
}
# The subset that actually performs encryption or key handling (not just randomness/hashing).
CRYPTO_CORE = frozenset({"CryptEncrypt", "CryptGenKey", "CryptDeriveKey", "CryptImportKey", "BCryptEncrypt",
                         "BCryptGenerateSymmetricKey", "BCryptGenerateKeyPair", "BCryptImportKey",
                         "BCryptImportKeyPair", "NCryptEncrypt", "NCryptImportKey"})
PACKER_SECTION_NAMES = frozenset({
    "upx0", "upx1", "upx2", "upx!", ".upx0", ".upx1", ".aspack", ".adata", "aspack", ".mpress1", ".mpress2",
    ".petite", ".nsp0", ".nsp1", ".nsp2", ".themida", ".vmp0", ".vmp1", ".vmp2", ".enigma1", ".enigma2", "pec2",
    ".packed", ".rlpack", "pebundle", "mew", "fsg!", ".perplex", ".yp", ".winlice"})
_SCN_EXEC, _SCN_READ, _SCN_WRITE = 0x20000000, 0x40000000, 0x80000000


def api_base_name(name: str) -> str:
    """Strip the ANSI/Unicode suffix: 'CryptAcquireContextW' -> 'CryptAcquireContext'."""
    if len(name) > 2 and name[-1] in "AW" and name[-2].islower():
        return name[:-1]
    return name


def categorize_imports(names: Iterable[str]) -> dict[str, list[str]]:
    """Group imported function names into capability categories (only non-empty categories)."""
    result: dict[str, set[str]] = {}
    for name in names:
        if not name:
            continue
        base = api_base_name(name)
        for category, members in IMPORT_CATEGORIES.items():
            if base in members:
                result.setdefault(category, set()).add(name)
    return {category: sorted(values)[:MAX_LIST_ITEMS] for category, values in sorted(result.items())}


def assess_import_profile(categories: dict[str, list[str]]) -> list[dict[str, Any]]:
    """Capability-profile findings derived from categorized imports (capability, not proof)."""
    findings = []
    core = sorted({name for name in categories.get("crypto", []) if api_base_name(name) in CRYPTO_CORE})
    if core and categories.get("file_enumeration") and categories.get("file_modification"):
        extra = [cat for cat in ("service_and_recovery",) if categories.get(cat)]
        evidence = ", ".join(core[:3] + categories["file_enumeration"][:2] + categories["file_modification"][:2])
        findings.append(finding(
            "pe_ransomware_capable_imports", "Ransomware-capable import profile (encrypt + enumerate + modify files)",
            "medium", category="capability", source="static", evidence=evidence,
            detail="The program imports encryption, file-enumeration and file-modification APIs together. This is a "
                   "capability profile, not proof: backup, archiving, sync and disk-encryption tools import the same "
                   "APIs. " + ("Service-control/VSS APIs are also imported. " if extra else "")
                   + "Many ransomware samples instead link crypto statically or resolve APIs at runtime."))
    if categories.get("process_injection"):
        injection = categories["process_injection"]
        findings.append(finding(
            "pe_injection_imports", "Process-injection capable imports", "medium" if len(injection) >= 2 else "low",
            category="capability", source="static", evidence=", ".join(injection[:5]),
            detail="APIs that can write to or start threads in other processes. Debuggers and security tools use them too."))
    if categories.get("anti_analysis"):
        findings.append(finding(
            "pe_anti_analysis_imports", "Anti-debugging related imports", "low", category="capability",
            source="static", evidence=", ".join(categories["anti_analysis"][:5]),
            detail="Debugger-detection APIs; common in protected commercial software as well as malware."))
    return findings


def inspect_pe(data: bytes) -> Section:
    section = Section()
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as exc:  # noqa: BLE001 - pefile raises PEFormatError and assorted structural errors
        return _parse_error(section, exc)
    try:
        _parse_import_dirs(pe, section)
        details = _header_details(pe, data)
        details["sections"] = _section_table(pe)
        imports = _imports(pe)
        details["imports"] = imports
        details["imphash"] = _safe(lambda: pe.get_imphash()) or None
        details["packer_hints"] = _packer_hints(section, details, imports)
        _timestamp_findings(section, details)
        _signature_presence(section, pe, data, details)
        _import_findings(section, imports, details)
        section.checks.append(check("pe_structure", "PE header and section inspection",
                                    "flag" if details["packer_hints"] else "pass",
                                    _structure_summary(details)))
        details["parser_warnings"] = [printable(w, 160) for w in (pe.get_warnings() or [])[:5]]
        section.details = details
    except Exception as exc:  # noqa: BLE001 - truncated/corrupt structures surface as errors, not 500s
        return _parse_error(Section(), exc)
    finally:
        pe.close()
    return section


def _parse_error(section: Section, exc: BaseException) -> Section:
    message = printable(str(exc), 200) or type(exc).__name__
    section.findings.append(finding(
        "pe_malformed", "Malformed or truncated PE structure", "low", category="file_structure", source="static",
        evidence=message, detail="pefile could not parse the PE headers. Corruption, truncation or deliberate "
                                 "header tampering (anti-analysis) are all possible; the file was not executed."))
    section.checks.append(check("pe_structure", "PE header and section inspection", "error", f"Parsing failed: {message}"))
    section.checks.append(check("pe_imports", "PE import capability analysis", "not_performed", "PE headers could not be parsed."))
    section.details = {"parse_error": message}
    return section


def _parse_import_dirs(pe: pefile.PE, section: Section) -> None:
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
    except Exception as exc:  # noqa: BLE001 - keep header details even if the import table is corrupt
        section.checks.append(check("pe_import_table", "PE import table parsing", "error",
                                    printable(str(exc), 160) or type(exc).__name__))


def _safe(fn):
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return None


def _lookup(table: dict, value: int, prefix: str) -> str:
    name = table.get(value)
    return name[len(prefix):] if isinstance(name, str) and name.startswith(prefix) else f"0x{value:x}"


def _header_details(pe: pefile.PE, data: bytes) -> dict[str, Any]:
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    is_dll = bool(fh.Characteristics & 0x2000)
    entry = oh.AddressOfEntryPoint
    ep_section = pe.get_section_by_rva(entry) if entry else None
    overlay = _safe(pe.get_overlay_data_start_offset)
    dirs = oh.DATA_DIRECTORY
    return {
        "machine": _lookup(pefile.MACHINE_TYPE, fh.Machine, "IMAGE_FILE_MACHINE_"),
        "is_64bit": oh.Magic == 0x20B,
        "is_dll": is_dll,
        "is_dotnet": len(dirs) > 14 and dirs[14].VirtualAddress != 0,
        "subsystem": _lookup(pefile.SUBSYSTEM_TYPE, oh.Subsystem, "IMAGE_SUBSYSTEM_"),
        "compile_timestamp": fh.TimeDateStamp,
        "compile_time_utc": _format_ts(fh.TimeDateStamp),
        "entry_point_rva": entry,
        "entry_point_section": decode_name(ep_section.Name, 16) if ep_section else None,
        "number_of_sections": fh.NumberOfSections,
        "overlay_bytes": (len(data) - overlay) if overlay else 0,
    }


def _format_ts(value: int) -> str | None:
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _section_table(pe: pefile.PE) -> list[dict[str, Any]]:
    rows = []
    for sec in pe.sections[:MAX_SECTIONS_SHOWN]:
        chars = sec.Characteristics
        flags = ("R" if chars & _SCN_READ else "-") + ("W" if chars & _SCN_WRITE else "-") + ("X" if chars & _SCN_EXEC else "-")
        rows.append({
            "name": decode_name(sec.Name, 16),
            "virtual_address": sec.VirtualAddress,
            "virtual_size": sec.Misc_VirtualSize,
            "raw_size": sec.SizeOfRawData,
            "entropy": round(_safe(sec.get_entropy) or 0.0, 3),
            "permissions": flags,
        })
    return rows


def _imports(pe: pefile.PE) -> dict[str, Any]:
    dlls: list[str] = []
    names: list[str] = []
    ordinals = 0
    entries = list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []) + list(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []) or [])
    for entry in entries:
        dlls.append(decode_name(entry.dll or b"", 64).lower())
        for imp in entry.imports or []:
            if len(names) + ordinals >= MAX_IMPORTS_PROCESSED:
                break
            if imp.name:
                names.append(decode_name(imp.name, 96))
            else:
                ordinals += 1
    categories = categorize_imports(names)
    return {
        "dll_count": len(set(dlls)),
        "function_count": len(names) + ordinals,
        "by_ordinal": ordinals,
        "dlls": capped(sorted(set(dlls))),
        "categories": categories,
        "truncated": len(names) + ordinals >= MAX_IMPORTS_PROCESSED,
    }


def _packer_hints(section: Section, details: dict[str, Any], imports: dict[str, Any]) -> list[str]:
    hints = []
    rows = details["sections"]
    packer_names = [row["name"] for row in rows if row["name"].lower() in PACKER_SECTION_NAMES]
    if packer_names:
        hints.append("packer_section_names")
        section.findings.append(finding(
            "pe_packer_sections", "Known packer/protector section names", "low", category="packing", source="static",
            evidence=", ".join(packer_names[:8]),
            detail="Section names used by executable packers/protectors (e.g. UPX). Packing hides code from static "
                   "inspection; it is used by both legitimate software and malware."))
    high = [f"{row['name']} ({row['entropy']})" for row in rows if row["entropy"] >= HIGH_ENTROPY and row["raw_size"] >= 512]
    if high:
        hints.append("high_entropy_sections")
        section.findings.append(finding(
            "pe_high_entropy_sections", "High-entropy PE section(s)", "low", category="packing", source="static",
            evidence=", ".join(high[:8]),
            detail="Section data close to random suggests compressed or encrypted code/data (packing). "
                   "Embedded compressed resources produce the same signal."))
    rwx = [row["name"] for row in rows if row["permissions"] == "RWX"]
    if rwx:
        hints.append("rwx_sections")
        section.findings.append(finding(
            "pe_rwx_sections", "Writable and executable section(s)", "low", category="packing", source="static",
            evidence=", ".join(rwx[:8]), detail="RWX sections allow self-modifying code; typical of packers/unpacking stubs."))
    if not details["is_dotnet"] and not details["is_dll"] and imports["function_count"] < 5:
        hints.append("tiny_import_table")
        section.findings.append(finding(
            "pe_few_imports", "Very small import table", "low", category="packing", source="static",
            evidence=f"{imports['function_count']} imported function(s)",
            detail="Packed or API-hashing binaries often import only a loader stub (e.g. LoadLibrary/GetProcAddress)."))
    return hints


def _timestamp_findings(section: Section, details: dict[str, Any]) -> None:
    ts = details["compile_timestamp"]
    if ts == 0:
        section.findings.append(finding(
            "pe_zero_timestamp", "Zeroed PE compile timestamp", "low", category="file_structure", source="static",
            evidence="TimeDateStamp = 0", detail="Timestamps are trivially edited; zero values appear in tampered "
                                                 "binaries and some toolchains."))
    elif ts > time.time() + 86400:
        section.findings.append(finding(
            "pe_future_timestamp", "PE compile timestamp is in the future", "low", category="file_structure",
            source="static", evidence=details["compile_time_utc"] or str(ts),
            detail="Can indicate timestamp tampering. Reproducible builds (e.g. MSVC /Brepro) also store a hash "
                   "here instead of a real date."))


def _signature_presence(section: Section, pe: pefile.PE, data: bytes, details: dict[str, Any]) -> None:
    dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    sec_dir = dirs[4] if len(dirs) > 4 else None
    present = bool(sec_dir and sec_dir.VirtualAddress and sec_dir.Size)
    in_bounds = present and sec_dir.VirtualAddress + sec_dir.Size <= len(data)
    details["authenticode"] = {"present": present, "within_file": bool(in_bounds),
                               "size_bytes": sec_dir.Size if present else 0, "validity_checked": False}
    if present:
        detail = ("An embedded Authenticode signature blob is present. Only its PRESENCE was checked: the certificate "
                  "chain, signer identity, timestamp and signature validity were NOT verified.")
        if not in_bounds:
            detail += " The security directory points beyond the end of the file (truncated or tampered)."
    else:
        detail = "No embedded Authenticode signature (file is unsigned or catalog-signed). Unsigned files are common."
    section.checks.append(check("pe_signature_presence", "Authenticode signature presence", "info", detail))


def _import_findings(section: Section, imports: dict[str, Any], details: dict[str, Any]) -> None:
    profile = assess_import_profile(imports["categories"])
    section.findings.extend(profile)
    summary = ", ".join(f"{cat}: {len(names)}" for cat, names in imports["categories"].items()) or "no categorized APIs"
    note = " Managed .NET assembly: native imports are not representative of its behavior." if details["is_dotnet"] else ""
    section.checks.append(check("pe_imports", "PE import capability analysis", "flag" if profile else "pass",
                                f"{imports['function_count']} imports from {imports['dll_count']} DLLs ({summary}).{note}"))


def _structure_summary(details: dict[str, Any]) -> str:
    kind = "DLL" if details["is_dll"] else "EXE"
    hints = ", ".join(details["packer_hints"]) or "none"
    return (f"{details['machine']} {kind}, subsystem {details['subsystem']}, {details['number_of_sections']} sections, "
            f"compiled {details['compile_time_utc'] or 'unknown'}; packer hints: {hints}.")

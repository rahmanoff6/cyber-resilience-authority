"""Filename checks: extension vs. detected format, double extensions, bidi tricks, risky types."""
from __future__ import annotations

import re

from backend.services.analysis_utils import check, finding

from .common import Section, printable
from .ransom_patterns import RANSOM_EXTENSIONS
from .signatures import FileType

EXECUTABLE_EXTS = frozenset({".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".drv", ".ocx", ".msi",
                             ".msp", ".efi", ".elf", ".so", ".dylib", ".app", ".appx", ".msix"})
SCRIPT_EXTS = frozenset({".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".bat",
                         ".cmd", ".sh", ".py", ".pyw", ".pl", ".rb", ".php", ".jar", ".reg", ".scf", ".url", ".xll"})
SHORTCUT_OR_CONTAINER_EXTS = frozenset({".lnk", ".iso", ".img", ".vhd", ".vhdx", ".chm", ".msc", ".application"})
RISKY_EXTS = EXECUTABLE_EXTS | SCRIPT_EXTS | SHORTCUT_OR_CONTAINER_EXTS
DECOY_EXTS = frozenset({".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt", ".csv", ".odt",
                        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".svg", ".mp3", ".mp4", ".wav",
                        ".avi", ".mov", ".mkv", ".zip", ".rar", ".7z", ".html", ".htm", ".xml", ".json", ".log"})
# Extensions that are rarely legitimate for files people receive (mail/web delivery formats).
DELIVERY_EXTS = frozenset({".scr", ".pif", ".com", ".cpl", ".hta", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
                           ".lnk", ".chm", ".scf", ".xll"})
MACRO_DOC_EXTS = frozenset({".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppsm"})
_BIDI = re.compile("[‪-‮⁦-⁩‎‏]")


def split_extensions(filename: str) -> list[str]:
    """Lower-cased extensions in order, e.g. 'a.pdf  .exe' -> ['.pdf', '.exe']."""
    parts = filename.split(".")[1:]
    return ["." + part.strip().lower() for part in parts if part.strip()]


def inspect_filename(filename: str, ftype: FileType) -> Section:
    section = Section()
    exts = split_extensions(filename)
    ext = exts[-1] if exts else ""
    _check_mismatch(section, ext, ftype)
    _check_tricks(section, filename, exts)
    _check_extension_risk(section, ext)
    return section


def _check_mismatch(section: Section, ext: str, ftype: FileType) -> None:
    name = "Extension vs. detected format"
    if ftype.key in {"text", "data", "empty"}:
        section.checks.append(check("extension_signature", name, "info",
                                    f"Format '{ftype.description}' has no fixed extension; consistency not evaluated."))
        return
    if ext in ftype.extensions:
        section.checks.append(check("extension_signature", name, "pass",
                                    f"Extension '{ext or '(none)'}' is consistent with {ftype.description}."))
        return
    if not ext:
        section.checks.append(check("extension_signature", name, "info", f"No extension; content is {ftype.description}."))
        return
    severity, title = _mismatch_severity(ext, ftype)
    section.findings.append(finding(
        "extension_mismatch", title, severity, category="file_masquerading", source="static",
        evidence=f"extension {ext} / content: {ftype.description}",
        detail="The file's magic bytes identify a different format than its extension claims. "
               "Disguising executable content behind a document or image extension is a common delivery trick."))
    section.checks.append(check("extension_signature", name, "flag",
                                f"Extension '{ext}' does not match detected format ({ftype.description})."))


def _mismatch_severity(ext: str, ftype: FileType) -> tuple[str, str]:
    if ftype.category == "executable" and ftype.key not in {"jar", "apk", "java_class"}:
        if ext in DECOY_EXTS:
            return "high", "Executable content disguised with a document/media extension"
        return "medium", "Executable content with a non-executable extension"
    if ftype.category in {"script", "shortcut"} and ext in DECOY_EXTS:
        return "medium", "Script or shortcut content disguised with a document/media extension"
    return "low", "Extension does not match detected file format"


def _check_tricks(section: Section, filename: str, exts: list[str]) -> None:
    name = "Double extension / filename tricks"
    flagged = []
    if _BIDI.search(filename):
        flagged.append("bidi")
        section.findings.append(finding(
            "filename_bidi_override", "Unicode bidirectional control character in filename", "high",
            category="file_masquerading", source="static", evidence=printable(filename),
            detail="Right-to-left override and similar characters can make 'exe.pdf' display as 'fdp.exe' "
                   "(or vice versa) and hide the real extension."))
    if len(exts) >= 2 and exts[-1] in RISKY_EXTS and exts[-2] in DECOY_EXTS:
        flagged.append("double")
        section.findings.append(finding(
            "double_extension", "Double extension hiding an executable/script type", "high",
            category="file_masquerading", source="static", evidence=printable(filename),
            detail=f"The visible extension '{exts[-2]}' suggests a harmless document, but the real type is "
                   f"'{exts[-1]}'. Windows hides known extensions by default, so the file may appear as a document."))
    if re.search(r"\s{4,}\.\w+$", filename):
        flagged.append("padding")
        section.findings.append(finding(
            "filename_padding", "Whitespace padding before the final extension", "medium",
            category="file_masquerading", source="static", evidence=printable(filename),
            detail="Long runs of spaces push the real extension out of view in file dialogs."))
    status = "flag" if flagged else "pass"
    section.checks.append(check("filename_tricks", name, status,
                                "Flagged: " + ", ".join(flagged) if flagged else "No double extension or bidi characters."))


def _check_extension_risk(section: Section, ext: str) -> None:
    name = "Extension risk class"
    if ext in RANSOM_EXTENSIONS:
        section.findings.append(finding(
            "ransomware_extension_on_file", "Filename carries a ransomware-associated extension", "medium",
            category="ransomware_artifact", source="static", evidence=ext,
            detail="This may be a victim file already encrypted by ransomware (an artifact of an infection), "
                   "not the ransomware program itself."))
        section.checks.append(check("extension_risk", name, "flag", f"'{ext}' is appended by known ransomware families."))
        return
    if ext in DELIVERY_EXTS:
        severity, label = "medium", "rarely legitimate in received files; common malware-delivery type"
    elif ext in SCRIPT_EXTS or ext in SHORTCUT_OR_CONTAINER_EXTS or ext in MACRO_DOC_EXTS:
        severity, label = "low", "can run code or contain code when opened"
    elif ext in EXECUTABLE_EXTS:
        severity, label = "info", "executable program type"
    else:
        section.checks.append(check("extension_risk", name, "pass", f"'{ext or '(none)'}' is not an executable/script type."))
        return
    section.findings.append(finding(
        "risky_extension", f"Executable/script file type ({ext})", severity, category="file_type", source="static",
        evidence=ext, detail=f"'{ext}' is {label}. File type alone does not indicate malice."))
    section.checks.append(check("extension_risk", name, "info" if severity == "info" else "flag", f"'{ext}': {label}."))

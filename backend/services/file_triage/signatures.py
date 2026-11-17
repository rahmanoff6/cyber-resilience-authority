"""File-type identification from magic bytes and light structural checks (no execution)."""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class FileType:
    key: str                     # stable identifier, e.g. "pe", "zip", "ooxml_docx", "script_powershell"
    description: str             # human readable
    mime: str
    category: str                # executable | script | archive | document | image | shortcut | disk_image | text | data
    extensions: frozenset[str]   # extensions considered consistent with this type ("" = no extension)

    @property
    def compressed(self) -> bool:
        """Formats whose payload is normally compressed, so high entropy is expected."""
        return self.category in {"archive", "image", "disk_image"} or self.key.startswith("ooxml_") or self.key in {
            "pdf", "jar", "apk", "odf"}


def _t(key: str, desc: str, mime: str, category: str, *exts: str) -> FileType:
    return FileType(key, desc, mime, category, frozenset(exts))


PE = _t("pe", "Windows PE executable", "application/vnd.microsoft.portable-executable", "executable",
        ".exe", ".dll", ".scr", ".sys", ".drv", ".ocx", ".cpl", ".com", ".efi", ".mui", ".ax", ".pyd", ".node")
MZ_DOS = _t("mz", "MZ executable without a valid PE header (DOS program or malformed PE)",
            "application/x-dosexec", "executable", ".exe", ".com")
ELF = _t("elf", "ELF executable/object", "application/x-elf", "executable", "", ".so", ".elf", ".bin", ".o", ".ko", ".out")
MACHO = _t("macho", "Mach-O executable", "application/x-mach-binary", "executable", "", ".dylib", ".bundle", ".so", ".o")
JAVA_CLASS = _t("java_class", "Java class file", "application/java-vm", "executable", ".class")
ZIP = _t("zip", "ZIP archive", "application/zip", "archive", ".zip", ".zipx")
OLE = _t("ole", "OLE Compound File (legacy Office/MSI/MSG)", "application/x-ole-storage", "document",
         ".doc", ".dot", ".xls", ".xlt", ".xla", ".ppt", ".pot", ".pps", ".msg", ".msi", ".msp", ".vsd", ".pub", ".mpp", ".db")
PDF = _t("pdf", "PDF document", "application/pdf", "document", ".pdf")
RTF = _t("rtf", "Rich Text Format document", "application/rtf", "document", ".rtf")
LNK = _t("lnk", "Windows shortcut (LNK)", "application/x-ms-shortcut", "shortcut", ".lnk")
ISO = _t("iso", "ISO 9660 disk image", "application/x-iso9660-image", "disk_image", ".iso", ".img")
SEVEN_Z = _t("7z", "7-Zip archive", "application/x-7z-compressed", "archive", ".7z")
RAR = _t("rar", "RAR archive", "application/vnd.rar", "archive", ".rar")
GZIP = _t("gzip", "GZIP compressed data", "application/gzip", "archive", ".gz", ".tgz", ".gzip")
PNG = _t("png", "PNG image", "image/png", "image", ".png")
JPEG = _t("jpeg", "JPEG image", "image/jpeg", "image", ".jpg", ".jpeg", ".jpe", ".jfif")
GIF = _t("gif", "GIF image", "image/gif", "image", ".gif")
TEXT = _t("text", "Plain text", "text/plain", "text")
DATA = _t("data", "Unrecognized binary data", "application/octet-stream", "data")
EMPTY = _t("empty", "Empty file", "application/octet-stream", "data")

ZIP_SUBTYPES = {
    "ooxml_docx": _t("ooxml_docx", "Office Open XML word-processing document (DOCX/DOCM)",
                     "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "document",
                     ".docx", ".docm", ".dotx", ".dotm"),
    "ooxml_xlsx": _t("ooxml_xlsx", "Office Open XML spreadsheet (XLSX/XLSM)",
                     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "document",
                     ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlam"),
    "ooxml_pptx": _t("ooxml_pptx", "Office Open XML presentation (PPTX/PPTM)",
                     "application/vnd.openxmlformats-officedocument.presentationml.presentation", "document",
                     ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm"),
    "jar": _t("jar", "Java archive (JAR)", "application/java-archive", "executable", ".jar", ".war", ".ear"),
    "apk": _t("apk", "Android application package (APK)", "application/vnd.android.package-archive", "executable",
              ".apk", ".xapk"),
    "odf": _t("odf", "OpenDocument file", "application/vnd.oasis.opendocument", "document",
              ".odt", ".ods", ".odp", ".odg"),
}

SCRIPT_TYPES = {
    "powershell": _t("script_powershell", "PowerShell script (heuristic)", "text/x-powershell", "script",
                     ".ps1", ".psm1", ".psd1"),
    "vbscript": _t("script_vbscript", "VBScript (heuristic)", "text/vbscript", "script", ".vbs", ".vbe", ".wsf", ".bas", ".vba"),
    "javascript": _t("script_javascript", "JavaScript/JScript (heuristic)", "text/javascript", "script",
                     ".js", ".jse", ".mjs", ".cjs", ".wsf"),
    "batch": _t("script_batch", "Windows batch script (heuristic)", "text/x-bat", "script", ".bat", ".cmd"),
    "hta": _t("script_hta", "HTML Application / HTML with script (heuristic)", "application/hta", "script",
              ".hta", ".html", ".htm"),
    "shell": _t("script_shell", "Shell script (shebang)", "text/x-shellscript", "script", "", ".sh", ".bash", ".zsh", ".ksh"),
    "python": _t("script_python", "Python script (shebang)", "text/x-python", "script", "", ".py", ".pyw"),
    "other_shebang": _t("script_other", "Interpreter script (shebang)", "text/plain", "script", "", ".pl", ".rb", ".php"),
}

_SCRIPT_HINTS: dict[str, tuple[re.Pattern[str], ...]] = {
    "powershell": tuple(re.compile(p, re.I) for p in (
        r"\b(?:Invoke-Expression|Invoke-WebRequest|New-Object|Get-WmiObject|Get-ChildItem|Set-ExecutionPolicy|"
        r"Start-Process|Write-Host|Get-Content|Set-Content)\b", r"\$env:\w+", r"\[System\.[\w.]+\]::",
        r"^\s*param\s*\(", r"-ExecutionPolicy\s+Bypass", r"\bIEX\b")),
    "vbscript": tuple(re.compile(p, re.I | re.M) for p in (
        r"\bCreateObject\s*\(", r"\bWScript\.(?:Shell|Echo|CreateObject|Arguments)\b", r"^\s*On\s+Error\s+Resume\s+Next",
        r"^\s*Dim\s+\w+", r"^\s*End\s+(?:Sub|Function)\b", r"^\s*Set\s+\w+\s*=")),
    "javascript": tuple(re.compile(p, re.I | re.M) for p in (
        r"\bnew\s+ActiveXObject\s*\(", r"\bWScript\.\w+", r"^\s*(?:var|let|const)\s+\w+\s*=", r"\bfunction\s+\w*\s*\(",
        r"\beval\s*\(", r"\bString\.fromCharCode\s*\(")),
    "batch": tuple(re.compile(p, re.I | re.M) for p in (
        r"^\s*@?echo\s+off\b", r"^\s*set\s+\"?\w+=", r"%~dp0", r"^\s*goto\s+:?\w+", r"^\s*rem\s", r"^\s*if\s+(?:not\s+)?exist\b")),
    "hta": tuple(re.compile(p, re.I) for p in (r"<hta:application", r"<script[^>]+language\s*=\s*[\"']?vbscript")),
}


def _is_valid_pe(data: bytes) -> bool:
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return False
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    return 0x40 <= e_lfanew <= len(data) - 24 and data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"


def _macho_or_java(data: bytes) -> FileType | None:
    head = data[:4]
    if head in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return MACHO
    if head == b"\xca\xfe\xba\xbe" and len(data) >= 8:
        # Same magic for Mach-O universal binaries and Java classes: universal binaries store a small
        # architecture count, Java classes store a class-file version (>= 45) in the next 4 bytes.
        second = struct.unpack_from(">I", data, 4)[0]
        return MACHO if 0 < second < 30 else JAVA_CLASS
    return None


_MAGIC: tuple[tuple[bytes, FileType], ...] = (
    (b"\x7fELF", ELF), (b"PK\x03\x04", ZIP), (b"PK\x05\x06", ZIP), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", OLE),
    (b"{\\rtf", RTF), (b"\x4c\x00\x00\x00\x01\x14\x02\x00", LNK), (b"7z\xbc\xaf\x27\x1c", SEVEN_Z),
    (b"Rar!\x1a\x07", RAR), (b"\x1f\x8b", GZIP), (b"\x89PNG\r\n\x1a\n", PNG), (b"\xff\xd8\xff", JPEG),
    (b"GIF87a", GIF), (b"GIF89a", GIF),
)


def identify(data: bytes) -> FileType:
    """Identify the format from magic bytes. ZIP subtypes are refined later via ``refine_zip``."""
    if not data:
        return EMPTY
    if data.startswith(b"MZ"):
        return PE if _is_valid_pe(data) else MZ_DOS
    for magic, ftype in _MAGIC:
        if data.startswith(magic):
            return ftype
    if b"%PDF-" in data[:1024]:
        return PDF
    macho = _macho_or_java(data)
    if macho:
        return macho
    if any(data[offset:offset + 5] == b"CD001" for offset in (0x8001, 0x8801, 0x9001)):
        return ISO
    text = decode_text(data)
    return identify_script(text) if text is not None else DATA


def refine_zip(names: list[str]) -> FileType:
    """Distinguish OOXML/JAR/APK/ODF from a plain ZIP using entry names only."""
    lowered = {name.lower() for name in names}
    if "[content_types].xml" in lowered:
        for prefix, key in (("word/", "ooxml_docx"), ("xl/", "ooxml_xlsx"), ("ppt/", "ooxml_pptx")):
            if any(name.startswith(prefix) for name in lowered):
                return ZIP_SUBTYPES[key]
    if "androidmanifest.xml" in lowered and "classes.dex" in lowered:
        return ZIP_SUBTYPES["apk"]
    if "meta-inf/manifest.mf" in lowered or any(name.endswith(".class") for name in lowered):
        return ZIP_SUBTYPES["jar"]
    if names and names[0] == "mimetype" and "content.xml" in lowered:
        return ZIP_SUBTYPES["odf"]
    return ZIP


def decode_text(data: bytes, sample: int = 65536) -> str | None:
    """Return decoded text if the sample looks like a text file, else None."""
    head = data[:sample]
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return head.decode("utf-16", errors="strict" if len(head) % 2 == 0 else "ignore")
        except UnicodeDecodeError:
            return None
    if b"\x00" in head:
        return None
    text = head.decode("utf-8", errors="replace")
    bad = sum(1 for ch in text if ch == "�" or (ord(ch) < 32 and ch not in "\t\r\n\f"))
    return text if bad <= max(2, len(text) // 100) else None


def identify_script(text: str) -> FileType:
    first_line = text.lstrip("﻿").split("\n", 1)[0].strip().lower()
    if first_line.startswith("#!"):
        if "python" in first_line:
            return SCRIPT_TYPES["python"]
        if any(shell in first_line for shell in ("/sh", "bash", "zsh", "ksh", "dash")):
            return SCRIPT_TYPES["shell"]
        if "pwsh" in first_line or "powershell" in first_line:
            return SCRIPT_TYPES["powershell"]
        return SCRIPT_TYPES["other_shebang"]
    scores = {lang: sum(1 for pattern in patterns if pattern.search(text))
              for lang, patterns in _SCRIPT_HINTS.items()}
    best = max(scores, key=lambda lang: scores[lang])
    threshold = 1 if best == "hta" else 2
    return SCRIPT_TYPES[best] if scores[best] >= threshold else TEXT


def describe(ftype: FileType, *, is_dll: bool | None = None) -> FileType:
    if ftype.key == "pe" and is_dll is not None:
        return replace(ftype, description="Windows PE executable (" + ("DLL" if is_dll else "EXE") + ")")
    return ftype

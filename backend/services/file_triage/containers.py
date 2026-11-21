"""ZIP inspection from the central directory only: nothing is extracted or written to disk.

The only member data ever read is a small, bounded prefix (``SNIFF_BYTES``) of a few
unencrypted members, used to recognise executables hidden under harmless names.
zipfile's streaming reader decompresses only what is needed to return those bytes, so a
decompression bomb cannot expand beyond that prefix.
"""
from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass
from typing import Any

from backend.services.analysis_utils import check, finding

from .common import MAX_LIST_ITEMS, Section, printable
from .naming import DECOY_EXTS, RISKY_EXTS, split_extensions

MAX_ENTRIES_ANALYZED = 5000
MAX_SNIFFED_ENTRIES = 25
SNIFF_BYTES = 64
BOMB_RATIO = 100            # uncompressed / compressed
BOMB_ENTRY_BYTES = 10 * 1024 ** 2
BOMB_TOTAL_BYTES = 2 * 1024 ** 3
_SNIFFABLE_METHODS = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
NESTED_CONTAINER_EXTS =frozenset({".zip", ".7z", ".rar", ".iso", ".img", ".vhd", ".vhdx", ".cab", ".gz", ".tar"})
_SNIFF_MAGIC = ((b"MZ", "Windows executable (MZ)"), (b"\x7fELF", "ELF executable"),
                (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound file"),
                (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut (LNK)"))


@dataclass
class ZipIndex:
    infos: list[zipfile.ZipInfo]
    total_entries: int
    archive: zipfile.ZipFile

    @property
    def names(self) -> list[str]:
        return [info.filename for info in self.infos]


def open_zip(data: bytes) -> ZipIndex:
    """Read the central directory (raises zipfile.BadZipFile / ValueError on corrupt input)."""
    archive = zipfile.ZipFile(io.BytesIO(data))
    infos = archive.infolist()
    return ZipIndex(infos[:MAX_ENTRIES_ANALYZED], len(infos), archive)


def sniff_member(index: ZipIndex, info: zipfile.ZipInfo) -> bytes | None:
    """Read at most SNIFF_BYTES from one unencrypted member (bounded; never written anywhere).

    Only STORED and DEFLATED members are sniffed: for those, zipfile passes a ``max_length``
    to the decompressor, so output is bounded. bzip2/LZMA chunks are decompressed without
    such a bound and are therefore skipped.
    """
    if info.flag_bits & 0x1 or info.is_dir() or info.compress_type not in _SNIFFABLE_METHODS:
        return None
    try:
        with index.archive.open(info) as member:
            return member.read(SNIFF_BYTES)
    except Exception:  # noqa: BLE001 - unsupported compression or corrupt member: just skip sniffing
        return None


def _magic_label(prefix: bytes | None) -> str | None:
    if not prefix:
        return None
    return next((label for magic, label in _SNIFF_MAGIC if prefix.startswith(magic)), None)


def _entry_row(info: zipfile.ZipInfo) -> dict[str, Any]:
    ratio = round(info.file_size / info.compress_size, 1) if info.compress_size else None
    return {"name": printable(info.filename, 200), "size": info.file_size, "compressed_size": info.compress_size,
            "encrypted": bool(info.flag_bits & 0x1), "compression_ratio": ratio}


def inspect_zip(index: ZipIndex) -> Section:
    section = Section()
    infos = [info for info in index.infos if not info.is_dir()]
    risky, doubles, nested, encrypted = [], [], [], []
    for info in infos:
        exts = split_extensions(info.filename.rsplit("/", 1)[-1])
        if exts and exts[-1] in RISKY_EXTS:
            risky.append(printable(info.filename))
            if len(exts) >= 2 and exts[-2] in DECOY_EXTS:
                doubles.append(printable(info.filename))
        if exts and exts[-1] in NESTED_CONTAINER_EXTS:
            nested.append(printable(info.filename))
        if info.flag_bits & 0x1:
            encrypted.append(printable(info.filename))
    hidden, sniffed = _sniff_hidden_executables(index, infos)
    bomb = _bomb_hints(index, infos)
    _add_zip_findings(section, risky=risky, doubles=doubles, nested=nested, encrypted=encrypted, hidden=hidden, bomb=bomb)
    section.details = {
        "format": "zip",
        "entry_count": index.total_entries,
        "entries_analyzed": len(index.infos),
        "entries": [_entry_row(info) for info in index.infos[:MAX_LIST_ITEMS]],
        "entries_truncated": index.total_entries > MAX_LIST_ITEMS,
        "encrypted_entries": len(encrypted),
        "executable_or_script_entries": risky[:MAX_LIST_ITEMS],
        "double_extension_entries": doubles[:MAX_LIST_ITEMS],
        "nested_containers": nested[:MAX_LIST_ITEMS],
        "sniffed_members": sniffed,
        "total_uncompressed_bytes": sum(info.file_size for info in infos),
        "bomb_hints": bomb,
        "extracted": False,
    }
    flagged = any((risky, doubles, encrypted, hidden, bomb))
    section.checks.append(check("archive", "Archive inspection (central directory, no extraction)",
                                "flag" if flagged else "pass",
                                f"{index.total_entries} entries; {len(risky)} executable/script, {len(encrypted)} "
                                f"encrypted, {len(doubles)} double-extension, {len(nested)} nested containers."))
    return section


def _sniff_hidden_executables(index: ZipIndex, infos: list[zipfile.ZipInfo]) -> tuple[list[str], list[dict[str, str]]]:
    hidden, sniffed = [], []
    for info in infos[:MAX_SNIFFED_ENTRIES]:
        label = _magic_label(sniff_member(index, info))
        if not label:
            continue
        name = printable(info.filename)
        sniffed.append({"name": name, "detected": label})
        exts = split_extensions(info.filename.rsplit("/", 1)[-1])
        if label.startswith(("Windows executable", "ELF")) and (not exts or exts[-1] not in RISKY_EXTS):
            hidden.append(name)
    return hidden, sniffed


def _bomb_hints(index: ZipIndex, infos: list[zipfile.ZipInfo]) -> list[str]:
    hints = []
    for info in infos:
        if info.compress_size and info.file_size >= BOMB_ENTRY_BYTES and info.file_size / info.compress_size >= BOMB_RATIO:
            hints.append(f"{printable(info.filename, 80)}: ratio {info.file_size // info.compress_size}:1")
            if len(hints) >= 5:
                break
    total = sum(info.file_size for info in infos)
    if total >= BOMB_TOTAL_BYTES:
        hints.append(f"declared uncompressed total {total} bytes")
    if index.total_entries > MAX_ENTRIES_ANALYZED:
        hints.append(f"{index.total_entries} entries (only the first {MAX_ENTRIES_ANALYZED} analyzed)")
    return hints


def _add_zip_findings(section: Section, *, risky, doubles, nested, encrypted, hidden, bomb) -> None:
    add = section.findings.append
    if doubles:
        add(finding("archive_double_extension", "Archive member with a double extension", "high", category="archive",
                    source="static", evidence=", ".join(doubles[:5]),
                    detail="A member named like a document but ending in an executable/script extension."))
    if hidden:
        add(finding("archive_hidden_executable", "Executable content under a non-executable member name", "high",
                    category="archive", source="static", evidence=", ".join(hidden[:5]),
                    detail="The first bytes of the member are an executable header although its name does not say so."))
    if risky:
        add(finding("archive_executable_members", "Archive contains executable/script files", "medium",
                    category="archive", source="static", evidence=", ".join(risky[:5]),
                    detail="Archives are a common way to deliver executables past mail filters. Software distributions "
                           "also ship executables in ZIP files; check the source."))
    if encrypted:
        add(finding("archive_encrypted_members", "Password-protected (encrypted) archive members", "medium",
                    category="archive", source="static", evidence=", ".join(encrypted[:5]),
                    detail="Encrypted members cannot be inspected by scanners; attackers send the password in the "
                           "message body to evade filtering."))
    if bomb:
        add(finding("archive_bomb_hint", "Possible decompression bomb", "medium", category="archive", source="static",
                    evidence="; ".join(bomb[:3]),
                    detail="Declared sizes/ratios from the central directory (not verified by extraction)."))
    if nested:
        add(finding("archive_nested_containers", "Nested archive or disk image inside archive", "low",
                    category="archive", source="static", evidence=", ".join(nested[:5]),
                    detail="Nesting containers can hide content from single-layer scanners."))

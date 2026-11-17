"""Printable-string extraction (ASCII + UTF-16LE) and ransomware-relevant string rules.

Scanning is bounded to the first ``STRING_SCAN_BYTES`` of the sample. Compressed archive
members and encrypted/obfuscated strings are invisible to this check.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from backend.services.analysis_utils import check, finding

from .common import STRING_SCAN_BYTES, Section, printable
from .ransom_patterns import PAYMENT_FOR_DECRYPTION, RANSOM_NOTE, RECOVERY_INHIBITION, TOR_CONTACT, RuleGroup, first_match

MIN_STRING = 6
MAX_STRINGS = 60000
_ASCII = re.compile(rb"[\x20-\x7e\t]{%d,}" % MIN_STRING)
_UTF16 = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % MIN_STRING)
_URL = re.compile(r"\bhttps?://[^\s\"'<>`{}|\\^]{4,200}", re.I)
_BTC_BASE58 = re.compile(r"\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b")
_BTC_BECH32 = re.compile(r"\bbc1[ac-hj-np-z02-9]{11,71}\b", re.I)
_XMR = re.compile(r"\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
_POWERSHELL = re.compile(
    r"\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,80}?\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|"
    r"\b(?:IEX|Invoke-Expression)\b\s*\(|\.DownloadString\s*\(|\.DownloadFile\s*\(|\bNet\.WebClient\b|"
    r"\bInvoke-WebRequest\b[^\n]{0,80}?\b(?:-OutFile|\|\s*IEX)\b|-ExecutionPolicy\s+Bypass\b|"
    r"\[(?:System\.)?Convert\]::FromBase64String\s*\(", re.I)
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

# (rule, severity in the file context, title override)
_FILE_RULES: tuple[tuple[RuleGroup, str, str], ...] = (
    (RANSOM_NOTE, "high", "Ransom-note phrase embedded in file"),
    (RECOVERY_INHIBITION, "high", "Shadow-copy / backup deletion command embedded in file"),
    (PAYMENT_FOR_DECRYPTION, "medium", "Payment-for-decryption wording embedded in file"),
    (TOR_CONTACT, "medium", "Tor / .onion reference embedded in file"),
)


def extract_strings(data: bytes, limit: int = STRING_SCAN_BYTES) -> tuple[list[str], int, int]:
    """Return (strings, ascii_count, utf16_count) from the first ``limit`` bytes."""
    window = data[:limit]
    ascii_strings = [m.group(0).decode("ascii") for m in _ASCII.finditer(window)][:MAX_STRINGS]
    utf16_strings = [m.group(0).decode("utf-16-le") for m in _UTF16.finditer(window)][:MAX_STRINGS]
    return ascii_strings + utf16_strings, len(ascii_strings), len(utf16_strings)


def valid_base58check(address: str) -> bool:
    """Bitcoin P2PKH/P2SH address with a correct double-SHA-256 checksum."""
    value = 0
    for char in address:
        index = _B58.find(char)
        if index < 0:
            return False
        value = value * 58 + index
    pad = len(address) - len(address.lstrip("1"))
    raw = b"\x00" * pad + value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(raw) != 25 or raw[0] not in (0x00, 0x05):
        return False
    return hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]


def valid_bech32(address: str) -> bool:
    """Segwit address with a valid bech32 (BIP-173) or bech32m (BIP-350) checksum."""
    if address.lower() != address and address.upper() != address:
        return False
    address = address.lower()
    hrp, _, payload = address.rpartition("1")
    if hrp != "bc" or len(payload) < 7:
        return False
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + [_BECH32_CHARSET.find(c) for c in payload]
    if -1 in values:
        return False
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for bit in range(5):
            checksum ^= generators[bit] if (top >> bit) & 1 else 0
    return checksum in (1, 0x2BC830A3)


def find_wallets(text: str, limit: int = 10) -> list[str]:
    wallets = [m.group(0) for m in _BTC_BASE58.finditer(text) if valid_base58check(m.group(0))]
    wallets += [m.group(0) for m in _BTC_BECH32.finditer(text) if valid_bech32(m.group(0))]
    wallets += [m.group(0) for m in _XMR.finditer(text)]
    return list(dict.fromkeys(wallets))[:limit]


def scan_strings(data: bytes) -> Section:
    section = Section()
    strings, ascii_count, utf16_count = extract_strings(data)
    text = "\n".join(strings)
    matched = []
    for rule, severity, title in _FILE_RULES:
        match, count = first_match(rule, text)
        if match:
            matched.append(rule.id)
            section.findings.append(finding(
                f"strings_{rule.id}", title, severity, category=rule.category, source="static",
                evidence=printable(match.group(0), 300), detail=f"{rule.detail} {count} occurrence(s) in extracted strings."))
    matched += _wallet_and_script_findings(section, text)
    urls = list(dict.fromkeys(m.group(0) for m in _URL.finditer(text)))
    if urls:
        section.findings.append(finding(
            "strings_urls", f"Embedded URLs ({len(urls)})", "info", category="network_indicator", source="static",
            evidence=printable(urls[0], 300), detail="URLs found in the file; destinations were not contacted."))
    section.details = _details(data, strings, ascii_count, utf16_count, urls, matched)
    section.checks.append(check("strings", "Embedded string indicators", "flag" if matched else "pass",
                                f"{len(strings)} strings scanned from the first {min(len(data), STRING_SCAN_BYTES)} bytes; "
                                f"matched: {', '.join(matched) or 'none'}; URLs: {len(urls)}."))
    return section


def _wallet_and_script_findings(section: Section, text: str) -> list[str]:
    matched = []
    wallets = find_wallets(text)
    if wallets:
        matched.append("cryptocurrency_wallet")
        section.findings.append(finding(
            "strings_crypto_wallet", "Cryptocurrency wallet address embedded in file", "medium",
            category="payment_demand", source="static", evidence=", ".join(wallets[:3]),
            detail="Bitcoin addresses are checksum-validated; Monero matches are format-only. Wallets also appear in "
                   "legitimate donation text and cryptocurrency software."))
    ps_match = _POWERSHELL.search(text)
    if ps_match:
        matched.append("suspicious_powershell")
        section.findings.append(finding(
            "strings_suspicious_powershell", "Suspicious PowerShell usage", "medium", category="script_behavior",
            source="static", evidence=printable(ps_match.group(0), 300),
            detail="Encoded commands, download cradles or Invoke-Expression are common in malware loaders."))
    return matched


def _details(data: bytes, strings: list[str], ascii_count: int, utf16_count: int, urls: list[str],
             matched: list[str]) -> dict[str, Any]:
    return {
        "bytes_scanned": min(len(data), STRING_SCAN_BYTES),
        "truncated": len(data) > STRING_SCAN_BYTES,
        "ascii_strings": ascii_count,
        "utf16le_strings": utf16_count,
        "url_count": len(urls),
        "urls_sample": [printable(url, 200) for url in urls[:5]],
        "matched_rules": matched,
    }

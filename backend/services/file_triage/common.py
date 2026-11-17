"""Shared helpers for static file triage: result sections, size caps and entropy.

Nothing in this package executes, imports, loads or writes a submitted sample to disk.
All parsing happens on the in-memory ``bytes`` object handed to the analyzer.
"""
from __future__ import annotations

import math
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

try:  # Optional fast path; numpy ships with opencv but is not required.
    import numpy as _np
except Exception:  # noqa: BLE001 - any import problem simply disables the fast path
    _np = None

# ── Bounds that keep analysis time and result size predictable ─────────────────
STRING_SCAN_BYTES = 4 * 1024 * 1024      # printable-string extraction window
MAX_LIST_ITEMS = 50                      # max items shown in any list in the result
ENTROPY_WINDOW = 8192                    # sliding-window size (bytes)
MAX_ENTROPY_WINDOWS = 512                # windows sampled evenly across the file
HIGH_ENTROPY = 7.2                       # bits/byte; compressed or encrypted data
NEAR_RANDOM_ENTROPY = 7.9                # bits/byte; very close to uniformly random


@dataclass
class Section:
    """Output of one triage module: findings, check rows and an optional details object."""
    findings: list[dict[str, Any]] = field(default_factory=list)
    checks: list[dict[str, Any]] = field(default_factory=list)
    details: dict[str, Any] | None = None

    def extend(self, other: "Section") -> None:
        self.findings.extend(other.findings)
        self.checks.extend(other.checks)


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 for empty input, 8.0 maximum)."""
    if not data:
        return 0.0
    length = len(data)
    if _np is not None:
        counts = _np.bincount(_np.frombuffer(data, dtype=_np.uint8), minlength=256)
        probs = counts[counts > 0] / length
        return float(-(probs * _np.log2(probs)).sum())
    return -sum((count / length) * math.log2(count / length) for count in Counter(data).values())


def window_entropies(data: bytes, window: int = ENTROPY_WINDOW,
                     max_windows: int = MAX_ENTROPY_WINDOWS) -> list[tuple[int, float]]:
    """Entropy of fixed-size windows spread evenly over the file: [(offset, entropy)].

    Files with more than ``max_windows`` windows are sampled with a larger stride so the
    cost stays bounded regardless of file size.
    """
    if len(data) < window:
        return [(0, shannon_entropy(data))] if data else []
    total = len(data) // window
    stride = max(1, math.ceil(total / max_windows)) * window
    return [(offset, shannon_entropy(data[offset:offset + window]))
            for offset in range(0, len(data) - window + 1, stride)][:max_windows]


def printable(value: str, limit: int = 200) -> str:
    """Make attacker-controlled names safe to display: drop control/format characters."""
    cleaned = "".join(ch if unicodedata.category(ch)[0] != "C" else "?" for ch in value)
    return cleaned[:limit]


def decode_name(raw: bytes, limit: int = 200) -> str:
    return printable(raw.split(b"\x00", 1)[0].decode("latin-1", errors="replace"), limit)


def capped(items: list[Any], limit: int = MAX_LIST_ITEMS) -> list[Any]:
    return list(items[:limit])

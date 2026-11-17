"""Whole-file and windowed entropy. High entropy is a weak triage signal, never a verdict."""
from __future__ import annotations

from backend.services.analysis_utils import check, finding

from .common import ENTROPY_WINDOW, HIGH_ENTROPY, NEAR_RANDOM_ENTROPY, Section, shannon_entropy, window_entropies
from .signatures import FileType

MIN_SIZE_FOR_FINDINGS = 1024


def inspect_entropy(data: bytes, ftype: FileType) -> tuple[Section, float]:
    section = Section()
    overall = round(shannon_entropy(data), 3)
    windows = window_entropies(data)
    high = [(offset, value) for offset, value in windows if value >= HIGH_ENTROPY]
    ratio = round(len(high) / len(windows), 3) if windows else 0.0
    section.details = {
        "overall_bits_per_byte": overall,
        "window_size": ENTROPY_WINDOW,
        "windows_analyzed": len(windows),
        "max_window_entropy": round(max((value for _, value in windows), default=0.0), 3),
        "high_entropy_windows": len(high),
        "high_entropy_ratio": ratio,
        "first_high_entropy_offsets": [offset for offset, _ in high[:10]],
        "threshold_bits_per_byte": HIGH_ENTROPY,
    }
    name = "Byte entropy (whole file and sliding windows)"
    if len(data) < MIN_SIZE_FOR_FINDINGS:
        section.checks.append(check("entropy", name, "info", f"{overall} bits/byte; file too small for a meaningful signal."))
        return section, overall
    if ftype.compressed:
        section.checks.append(check("entropy", name, "info", f"{overall} bits/byte; high entropy is expected for "
                                                            f"{ftype.description} (compressed format)."))
        return section, overall
    _entropy_findings(section, overall, ratio)
    status = "flag" if section.findings else "pass"
    section.checks.append(check("entropy", name, status, f"{overall} bits/byte overall; {len(high)}/{len(windows)} "
                                                         f"windows >= {HIGH_ENTROPY} bits/byte."))
    return section, overall


def _entropy_findings(section: Section, overall: float, ratio: float) -> None:
    ambiguity = ("Entropy is ambiguous: compression, packing, embedded media and encryption all produce it. "
                 "It cannot by itself show that a file is ransomware or was encrypted by ransomware.")
    if overall >= NEAR_RANDOM_ENTROPY:
        section.findings.append(finding(
            "entropy_near_random", "Near-random byte distribution", "medium", category="entropy", source="static",
            evidence=f"{overall} bits/byte", detail="Consistent with encrypted or strongly compressed content "
                                                   "(e.g. a file encrypted by ransomware, or a packed payload). " + ambiguity))
    elif overall >= HIGH_ENTROPY:
        section.findings.append(finding(
            "entropy_high", "High overall entropy", "low", category="entropy", source="static",
            evidence=f"{overall} bits/byte", detail=ambiguity))
    elif ratio >= 0.25:
        section.findings.append(finding(
            "entropy_high_regions", "Large high-entropy regions", "low", category="entropy", source="static",
            evidence=f"{round(ratio * 100)}% of sampled windows >= {HIGH_ENTROPY} bits/byte", detail=ambiguity))

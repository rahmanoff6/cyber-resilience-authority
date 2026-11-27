"""Optional native (compiled) components and graceful degradation when they cannot load.

Some features depend on compiled libraries (NumPy, Pillow, OpenCV, YARA). An operating
system security policy (on Windows, Smart App Control or App Control for Business) may
refuse to load them. Such a refusal must disable only the feature that needs the library,
never the whole application. Pillow and OpenCV are imported only when a media analysis
runs; NumPy (file-triage fast path) and YARA are imported at start-up inside guards. Each
module is probed at most once per process.
"""
from __future__ import annotations

import functools
import importlib
from typing import Any

# Text fragments that identify an OS application-control refusal (Windows error 4551 /
# 0x800711C7 "An Application Control policy has blocked this file").
_POLICY_MARKERS = ("application control policy", "smart app control", "0x800711c7", "4551")

COMPONENTS: dict[str, dict[str, Any]] = {
    "media_image": {"label": "Image analysis (Pillow + NumPy)", "modules": ("numpy", "PIL.Image"),
                    "feature": "Deepfake image analysis"},
    "media_video": {"label": "Video frame extraction (OpenCV + NumPy)", "modules": ("numpy", "cv2"),
                    "feature": "Deepfake video analysis"},
    "yara": {"label": "YARA rule engine (yara-python)", "modules": ("yara",),
             "feature": "YARA scanning in static file triage"},
    "system_monitor": {"label": "Live system monitor (psutil)", "modules": ("psutil",),
                       "feature": "Live CPU, memory and process monitor"},
}


def is_policy_block(message: str) -> bool:
    lowered = (message or "").lower()
    return any(marker in lowered for marker in _POLICY_MARKERS)


def root_cause(exc: BaseException) -> str:
    """One-line description of the underlying failure.

    NumPy wraps a failed compiled-module load in a long multi-line ImportError whose real
    cause is chained (``raise ... from exc``) and repeated after "Original error was:".
    """
    root = exc
    while root.__cause__ is not None:
        root = root.__cause__
    text = str(root)
    if "Original error was:" in text:
        text = text.split("Original error was:", 1)[1]
    return " ".join(f"{type(root).__name__}: {text}".split())


@functools.lru_cache(maxsize=None)
def probe(module: str) -> dict[str, Any]:
    """Try to import ``module`` once; never raises."""
    try:
        loaded = importlib.import_module(module)
    except Exception as exc:  # noqa: BLE001 - any import failure disables only the dependent feature
        cause = root_cause(exc)
        return {"module": module, "available": False,
                "blocked_by_policy": is_policy_block(str(exc)) or is_policy_block(cause),
                "missing": isinstance(exc, ModuleNotFoundError), "error": cause[:300]}
    version = getattr(loaded, "__version__", None) or getattr(loaded, "VERSION", None)
    return {"module": module, "available": True, "blocked_by_policy": False, "missing": False,
            "version": str(version) if version else None}


def component_status(name: str) -> dict[str, Any]:
    spec = COMPONENTS[name]
    failed = []
    for module in spec["modules"]:  # stop at the first failure: later modules usually depend on it
        result = probe(module)
        if not result["available"]:
            failed = [result]
            break
    return {
        "name": name, "label": spec["label"], "feature": spec["feature"], "available": not failed,
        "blocked_by_policy": any(p["blocked_by_policy"] for p in failed),
        "failed_modules": [p["module"] for p in failed],
        "error": failed[0]["error"] if failed else None,
    }


def all_status() -> dict[str, dict[str, Any]]:
    return {name: component_status(name) for name in COMPONENTS}


class NativeComponentUnavailable(RuntimeError):
    """Raised when a feature's native library cannot be loaded."""

    def __init__(self, status: dict[str, Any]):
        self.status = status
        modules = ", ".join(status["failed_modules"])
        if status["blocked_by_policy"]:
            reason = (f"Windows Application Control (Smart App Control / App Control for Business) blocked the "
                      f"native library {modules}. Other Cyber Resilience Authority modules keep working; see README "
                      f"'Windows: blocked native libraries'.")
        elif any(probe(m)["missing"] for m in status["failed_modules"]):
            reason = f"the library {modules} is not installed (run: pip install -r requirements.txt)."
        else:
            reason = f"the native library {modules} failed to load: {status['error']}"
        super().__init__(f"{status['feature']} is unavailable: {reason}")


def require(name: str) -> None:
    status = component_status(name)
    if not status["available"]:
        raise NativeComponentUnavailable(status)

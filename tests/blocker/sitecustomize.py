"""Test-only: simulate Windows Application Control refusing to load native modules.

Activated by putting this directory on PYTHONPATH and listing module names in
CS_SIMULATE_BLOCK (comma-separated). Importing a listed module, or any of its
submodules, raises the same ImportError text Windows produces for a blocked DLL.
Never shipped on the application's import path.
"""
import os
import sys

_BLOCKED = tuple(name.strip() for name in os.environ.get("CS_SIMULATE_BLOCK", "").split(",") if name.strip())


class _ApplicationControlBlocker:
    def find_spec(self, fullname, path=None, target=None):
        for name in _BLOCKED:
            if fullname == name or fullname.startswith(name + "."):
                raise ImportError(f"DLL load failed while importing {fullname.rsplit('.', 1)[-1]}: "
                                  "An Application Control policy has blocked this file.")
        return None


if _BLOCKED:
    sys.meta_path.insert(0, _ApplicationControlBlocker())

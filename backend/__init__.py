"""Cyber Resilience Authority backend package.

SQLAlchemy ships optional compiled (Cython) speed-ups. On Windows, Smart App Control /
App Control for Business can refuse to load such unsigned, low-reputation DLLs, which
previously crashed start-up ("An Application Control policy has blocked this file").
Cyber Resilience Authority's database load is tiny, so the pure-Python implementation is used everywhere.
This must run before any ``sqlalchemy`` import. SQLAlchemy treats any non-empty value as
"disabled" (even "0"); to use the compiled extension, remove this line.
"""
import os

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT_RUNTIME", "1")

"""Make sibling ``vm_runtime``, ``net_enforce``, ``host_guard``,
``review_runner`` and ``package_gate`` packages importable.

The supervisor can be run directly from a checkout with ``PYTHONPATH=supervisor``
before the sibling packages are installed into the environment. When they sit
next to the supervisor directory in the same platform tree, add them to
``sys.path`` as a development fallback. Installed environments are unaffected.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SIBLINGS = ('vm_runtime', 'net_enforce', 'host_guard', 'review_runner', 'package_gate')


def ensure_sibling_packages():
    platform_root = Path(__file__).resolve().parents[2]
    for name in _SIBLINGS:
        candidate = platform_root / name
        if candidate.is_dir() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))

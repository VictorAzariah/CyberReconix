"""Package module entrypoint (`python -m flawhawk` and `flawhawk` console script)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Optional


def _bootstrap_paths() -> None:
    """When executed directly from source checkout (`python -m flawhawk`), wire backend & vendor paths."""
    pkg_parent = Path(__file__).resolve().parent.parent
    backend_dir = pkg_parent / "backend"
    if (backend_dir / "app").is_dir() and str(backend_dir) not in sys.path:
        sys.path.insert(0, str(backend_dir))
    for vendor_dir in (backend_dir / "vendor" / "pathplunderer", backend_dir / "vendor" / "endpointgalaxy"):
        if vendor_dir.is_dir() and str(vendor_dir) not in sys.path:
            sys.path.insert(0, str(vendor_dir))


def entrypoint(argv: Optional[List[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    _bootstrap_paths()
    from app.cli import main

    return main(argv)


if __name__ == "__main__":
    raise SystemExit(entrypoint())

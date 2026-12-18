"""FlawHawk Direct Python Launcher (`python flawhawk.py`)."""

from __future__ import annotations

from flawhawk.__main__ import entrypoint

if __name__ == "__main__":
    raise SystemExit(entrypoint())

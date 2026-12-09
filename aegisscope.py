"""AegisScope Cross-Platform Launcher (binds strictly to 127.0.0.1 by default)."""

from __future__ import annotations

import argparse
import sys
import webbrowser
from pathlib import Path

import uvicorn

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import APP_NAME, APP_TAGLINE, APP_VERSION, DEFAULT_HOST, DEFAULT_PORT  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} v{APP_VERSION} — {APP_TAGLINE}")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Bind address (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Port (default: {DEFAULT_PORT})")
    parser.add_argument("--open-browser", action="store_true", help="Open local dashboard in default browser")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}"
    print(f"Starting {APP_NAME} v{APP_VERSION} at {url}")
    if args.open_browser:
        webbrowser.open(url)

    uvicorn.run("app.main:app", host=args.host, port=args.port, reload=False, log_level="info")


if __name__ == "__main__":
    main()

"""Unified SkillGuard launcher for standalone PyInstaller builds and desktop double-click.

- With CLI arguments (e.g. `SkillGuard.exe scan ...`, `--help`): delegates to `cli.main.app`.
- With NO arguments: binds a free localhost port (preferring 8000), opens the default
  browser to the Security Console UI, and runs Uvicorn.
"""

from __future__ import annotations

import socket
import sys
import threading
import webbrowser

import uvicorn

from app.main import app as fastapi_app
from cli.main import app as cli_app


def _find_free_port(preferred: int = 8000) -> int:
    """Return preferred localhost port if available, otherwise an OS-assigned free port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def launch_console(preferred_port: int = 8000) -> None:
    """Start the FastAPI Security Console and open it in the default browser."""
    port = _find_free_port(preferred_port)
    url = f"http://127.0.0.1:{port}"
    print(f"SkillGuard Security Console starting at {url}")
    print("Press Ctrl+C to stop.")

    timer = threading.Timer(1.0, lambda: webbrowser.open(url))
    timer.daemon = True
    timer.start()

    uvicorn.run(fastapi_app, host="127.0.0.1", port=port, log_level="warning")


def main() -> None:
    if len(sys.argv) > 1:
        cli_app()
        return
    launch_console()


if __name__ == "__main__":
    main()

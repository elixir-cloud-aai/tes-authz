"""Stand-ins for the external commands the TES adapters run (``docker``, ``kubectl``, TES binaries).

Each fake is an executable Python script in a directory that a test puts
first (or alone) on ``PATH``, or names as the adapter's binary. It appends
its command line to the JSON-lines file ``FAKE_COMMANDS_LOG``, then runs the
body the test gave it. ``SERVE`` is a body that answers every ``GET`` with
``FAKE_STATUS`` (default ``200``) on ``FAKE_PORT`` until it is terminated,
like a TES that came up.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PREAMBLE = """\
import json, os, sys
with open(os.environ["FAKE_COMMANDS_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps({"argv": sys.argv, "cwd": os.getcwd()}) + "\\n")
"""

SERVE = """\
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        self.send_response(int(os.environ.get("FAKE_STATUS", "200")))
        self.send_header("Content-Length", "0")
        self.end_headers()

HTTPServer(("127.0.0.1", int(os.environ["FAKE_PORT"])), Handler).serve_forever()
"""


def install(directory: Path, name: str, body: str = "") -> Path:
    """Write a fake command.

    Args:
        directory: The directory of the fakes.
        name: The command name.
        body: Python code run after the command line is logged.

    Returns:
        The path of the executable.
    """
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(f"#!{sys.executable}\n{PREAMBLE}{body}")
    path.chmod(0o755)
    return path


def calls(log: Path) -> list[list[str]]:
    """Read the command lines the fakes logged.

    Args:
        log: The ``FAKE_COMMANDS_LOG`` file.

    Returns:
        The command lines, oldest first.
    """
    if not log.exists():
        return []
    return [json.loads(line)["argv"] for line in log.read_text().splitlines()]

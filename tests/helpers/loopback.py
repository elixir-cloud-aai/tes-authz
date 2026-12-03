"""Shared stand-ins for tests in process: loopback servers and processes.

``LoopbackServer`` runs a request handler on ``127.0.0.1`` in a daemon
thread, ``QuietHandler`` keeps the handlers' access logs out of the test
output, ``StatusServer`` answers every ``GET`` with one status,
``FakeProcess`` stands in for a ``subprocess.Popen`` that a supervisor
waits for and stops, and ``FakeMainServer`` stands in for the server a
``main`` function makes and serves forever.
"""

from __future__ import annotations

import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class QuietHandler(BaseHTTPRequestHandler):
    """A request handler that keeps the test output quiet."""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Drop the access log line.

        Args:
            format: The format string.
            *args: The format arguments.
        """


class LoopbackServer:
    """A threaded HTTP server on the loopback interface, in a daemon thread."""

    def __init__(self, handler: type[BaseHTTPRequestHandler], port: int = 0) -> None:
        """Start the server.

        Args:
            handler: The request handler class.
            port: The port (0 picks a free one).
        """
        self.server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self.port: int = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        """Stop the server and wait for its thread."""
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class StatusServer(LoopbackServer):
    """A loopback server that answers every ``GET`` with one status and no body."""

    def __init__(self, status: int, port: int = 0) -> None:
        """Start the server.

        Args:
            status: The status of every answer.
            port: The port (0 picks a free one).
        """

        class Handler(QuietHandler):
            def do_GET(self) -> None:
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

        super().__init__(Handler, port)


class FakeProcess:
    """A ``Popen`` stand-in for the waits and stops of supervisors."""

    def __init__(self, returncode: int | None = None, ignores_terminate: bool = False) -> None:
        """Create the process.

        Args:
            returncode: The exit status ``poll`` reports (``None``: running).
            ignores_terminate: Whether ``wait`` with a timeout times out
                (the process doesn't stop on ``SIGTERM``).
        """
        self.returncode = returncode
        self.ignores_terminate = ignores_terminate
        self.calls: list[str] = []

    def poll(self) -> int | None:
        """Return the exit status, if the process exited."""
        return self.returncode

    def terminate(self) -> None:
        """Record the termination."""
        self.calls.append("terminate")

    def kill(self) -> None:
        """Record the kill and exit."""
        self.calls.append("kill")
        if self.returncode is None:
            self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        """Exit, or time out if the process ignores ``SIGTERM``.

        Args:
            timeout: Seconds to wait.

        Returns:
            The exit status.

        Raises:
            subprocess.TimeoutExpired: If the process ignores ``SIGTERM``.
        """
        if timeout is not None and self.ignores_terminate:
            raise subprocess.TimeoutExpired("process", timeout)
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


class FakeMainServer:
    """A stand-in for the server a ``main`` function makes and serves."""

    def __init__(self, calls: list[Any], port: int) -> None:
        """Create the server.

        Args:
            calls: The list that records ``"serving"`` when served.
            port: The port reported in ``server_address``.
        """
        self.calls = calls
        self.server_address = ("0.0.0.0", port)

    def serve_forever(self) -> None:
        """Record serving."""
        self.calls.append("serving")

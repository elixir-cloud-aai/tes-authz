"""The golden file generator's write mode and the Kubernetes network probe, without a cluster."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from scripts import gen_golden, k8s_probe

# gen_golden.py


@pytest.fixture
def out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the generator at an empty golden tree under the repository root's stand-in.

    Returns:
        The golden directory.
    """
    golden = tmp_path / "harness" / "golden"
    monkeypatch.setattr(gen_golden, "ROOT", tmp_path)
    monkeypatch.setattr(gen_golden, "OUT", golden)
    return golden


def _main(monkeypatch: pytest.MonkeyPatch, *args: str) -> int:
    monkeypatch.setattr("sys.argv", ["gen_golden.py", *args])
    return gen_golden.main()


def test_write_mode_writes_the_files_and_removes_stale_ones(
    out: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    """Without ``--check``, the files are written and requests no case produces are removed."""
    (out / "requests").mkdir(parents=True)
    (out / "requests" / "stale.json").write_text("{}")
    assert _main(monkeypatch) == 0
    files = gen_golden.render()
    assert all(path.read_text() == text for path, text in files.items())
    assert not (out / "requests" / "stale.json").exists()
    assert capsys.readouterr().out == f"wrote {len(files)} files\n"
    assert _main(monkeypatch, "--check") == 0


def test_check_mode_names_outdated_and_stale_files(out: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    """``--check`` names missing, changed and stale files and fails."""
    assert _main(monkeypatch) == 0
    capsys.readouterr()
    (out / "url-stripping.json").write_text("[]\n")
    (out / "requests" / "stale.json").write_text("{}")
    assert _main(monkeypatch, "--check") == 1
    lines = capsys.readouterr().out.splitlines()
    assert "out of date: harness/golden/url-stripping.json" in lines
    assert "out of date: harness/golden/requests/stale.json" in lines


# k8s_probe.py


class Server:
    """A loopback server that answers every ``GET`` with one status."""

    def __init__(self, status: int) -> None:
        """Start the server.

        Args:
            status: The status of every answer.
        """

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                """Keep the test output quiet."""

            def do_GET(self) -> None:
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/health"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        """Stop the server."""
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


@pytest.fixture
def servers() -> Iterator[Any]:
    """Start loopback servers; stop them after the test.

    Yields:
        A function from status to a started ``Server``.
    """
    started: list[Server] = []

    def start(status: int) -> Server:
        server = Server(status)
        started.append(server)
        return server

    yield start
    for server in started:
        server.close()


@pytest.fixture
def closed_url() -> str:
    """A loopback URL that refuses connections.

    Returns:
        The URL.
    """
    server = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = server.server_address[1]
    server.server_close()
    return f"http://127.0.0.1:{port}/health"


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Skip the probe's pauses between attempts.

    Returns:
        The pauses it would have taken.
    """
    sleeps: list[float] = []
    monkeypatch.setattr(k8s_probe.time, "sleep", sleeps.append)
    return sleeps


def test_any_http_answer_is_reachable(servers: Any, closed_url: str) -> None:
    """Error statuses count as reachable; refused connections don't."""
    assert k8s_probe.reachable(servers(200).url)
    assert k8s_probe.reachable(servers(403).url)
    assert not k8s_probe.reachable(closed_url)


def test_reachable_soon_retries(closed_url: str, no_sleep: list[float]) -> None:
    """A check that expects a connection retries ``RETRIES`` times, a second apart."""
    assert not k8s_probe.reachable_soon(closed_url)
    assert no_sleep == [1] * k8s_probe.RETRIES


@pytest.mark.parametrize("kind", ["labelled", "unlabelled"])
def test_probe_passes(kind: str, servers: Any, closed_url: str, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    """Labelled clients reach the Service, unlabelled ones don't; neither reaches OPA."""
    monkeypatch.setattr(k8s_probe, "SERVICE_HEALTH", servers(200).url if kind == "labelled" else closed_url)
    monkeypatch.setattr(k8s_probe, "reachable", _opa_closed(k8s_probe.reachable))
    assert k8s_probe.main([kind, "127.0.0.1"]) == 0
    assert "[FAIL]" not in capsys.readouterr().out


def _opa_closed(reachable: Any) -> Any:
    """Wrap ``reachable`` so that OPA on the pod IP (port 8181) never answers.

    Args:
        reachable: The real check.

    Returns:
        The wrapped check.
    """
    return lambda url: False if ":8181/" in url else reachable(url)


@pytest.mark.parametrize("kind", ["labelled", "unlabelled"])
def test_probe_fails_on_the_wrong_service_reachability(
    kind: str, servers: Any, closed_url: str, monkeypatch: pytest.MonkeyPatch, capsys: Any
) -> None:
    """A labelled client that can't reach the Service, or an unlabelled one that can, fails."""
    monkeypatch.setattr(k8s_probe, "SERVICE_HEALTH", closed_url if kind == "labelled" else servers(200).url)
    assert k8s_probe.main([kind, "127.0.0.1"]) == 1
    assert f"[FAIL] {kind} client: Service reachable" in capsys.readouterr().out


def test_probe_fails_when_opa_is_reachable(servers: Any, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    """A client that reaches OPA's Data API on the pod IP fails."""
    monkeypatch.setattr(k8s_probe, "SERVICE_HEALTH", servers(200).url)
    monkeypatch.setattr(k8s_probe, "reachable", lambda url: True)
    assert k8s_probe.main(["labelled", "10.0.0.1"]) == 1
    assert "[FAIL] labelled client reaches OPA's Data API" in capsys.readouterr().out

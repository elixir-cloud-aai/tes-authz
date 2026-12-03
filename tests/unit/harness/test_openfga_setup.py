"""Unit tests of the OpenFGA setup job's API calls (`harness/openfga/setup.py`).

The tuples and the policy checks are tested in
`tests/unit/service/test_common.py`; here a loopback stand-in for OpenFGA's
HTTP API answers the job's calls.
"""

from __future__ import annotations

import importlib.util
import json
import socket
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from ...helpers.loopback import LoopbackServer, QuietHandler

ROOT = Path(__file__).resolve().parents[3]
POLICY = ROOT / "service" / "reference-policy.json"


@pytest.fixture
def setup_module() -> ModuleType:
    """Load ``harness/openfga/setup.py`` afresh (it is a script, not a package module).

    Returns:
        The loaded module.
    """
    spec = importlib.util.spec_from_file_location("openfga_setup_api", ROOT / "harness" / "openfga" / "setup.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeOpenFga(LoopbackServer):
    """A loopback stand-in for the parts of OpenFGA's API that the setup job calls."""

    def __init__(self) -> None:
        """Start the server."""
        self.calls: list[tuple[str, str, Any]] = []
        self.evaluation_status = 200
        fake = self

        class Handler(QuietHandler):
            def _answer(self, status: int, body: Any) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802 (http.server's name)
                fake.calls.append(("GET", self.path, None))
                self._answer(200, {"status": "SERVING"})

            def do_POST(self) -> None:  # noqa: N802 (http.server's name)
                body = json.loads(self.rfile.read(min(int(self.headers["Content-Length"]), 1024 * 1024)))
                fake.calls.append(("POST", self.path, body))
                if self.path == "/stores":
                    self._answer(201, {"id": "s1"})
                elif self.path.endswith("/authorization-models"):
                    self._answer(201, {"authorization_model_id": "m1"})
                elif self.path.endswith("/write"):
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self._answer(fake.evaluation_status, {"decision": False})

        super().__init__(Handler)
        self.url = self.base


@pytest.fixture
def openfga(setup_module: ModuleType, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeOpenFga]:
    """Point the setup job at a fresh stand-in for OpenFGA.

    Yields:
        The stand-in.
    """
    fake = FakeOpenFga()
    monkeypatch.setattr(setup_module, "FGA_URL", fake.url)
    yield fake
    fake.close()


def test_main_writes_model_tuples_and_state(
    setup_module: ModuleType, openfga: FakeOpenFga, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: Any
) -> None:
    """The job creates the store, writes model and tuples, self-checks and records the IDs."""
    policy = json.loads(POLICY.read_text())
    (tmp_path / "model.json").write_text('{"schema_version": "1.1"}')
    monkeypatch.setenv("POLICY_FILE", str(POLICY))
    monkeypatch.setenv("MODEL_FILE", str(tmp_path / "model.json"))
    monkeypatch.setenv("FGA_STATE_FILE", str(tmp_path / "state" / "openfga.json"))
    setup_module.main()
    tuples = setup_module.tuples_for(policy)
    assert openfga.calls[:4] == [
        ("GET", "/healthz", None),
        ("POST", "/stores", {"name": "tes-authz-reference"}),
        ("POST", "/stores/s1/authorization-models", {"schema_version": "1.1"}),
        ("POST", "/stores/s1/write", {"writes": {"tuple_keys": tuples}, "authorization_model_id": "m1"}),
    ]
    claims = {"entitlements": policy["entitlement_claim"]}
    worst = [
        setup_module.to_openfga(case, claims)
        for service in policy["services"]
        for case in setup_module.worst_cases(policy, service)
    ]
    assert worst
    assert openfga.calls[4:] == [("POST", "/stores/s1/access/v1/evaluation", body) for body in worst]
    state = json.loads((tmp_path / "state" / "openfga.json").read_text())
    assert state == {"store_id": "s1", "model_id": "m1", "claims": {"entitlements": policy["entitlement_claim"]}}
    assert capsys.readouterr().out == f"store=s1 model=m1 tuples={len(tuples)}\n"


def test_self_check_fails_on_engine_errors(setup_module: ModuleType, openfga: FakeOpenFga) -> None:
    """An OpenFGA error on a worst case fails the setup with advice on the cost budget."""
    openfga.evaluation_status = 500
    with pytest.raises(SystemExit, match="OPENFGA_MAX_CONDITION_EVALUATION_COST"):
        setup_module.self_check(json.loads(POLICY.read_text()), "s1", "m1")


def test_wait_ready_times_out(setup_module: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without a health check answer before the deadline, the job fails."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    monkeypatch.setattr(setup_module, "FGA_URL", f"http://127.0.0.1:{port}")
    sleeps: list[float] = []
    monkeypatch.setattr(setup_module.time, "sleep", sleeps.append)
    with pytest.raises(TimeoutError, match="did not become ready"):
        setup_module.wait_ready(timeout=0.2)
    assert sleeps

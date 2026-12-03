"""The recording stub PDP and its client, in process (no containers).

The body limits are tested in ``test_request_bodies.py``.
"""

from __future__ import annotations

import http.client
import threading
import time
from collections.abc import Iterator
from typing import Any

import pytest

from harness.stub import recording_pdp
from harness.stub_client import ALLOW, DENY, StubClient, rule

from ...conftest import http as http_json
from ...helpers.loopback import FakeMainServer

REQUEST = {
    "subject": {"type": "user", "id": "alice"},
    "action": {"name": "GetTask"},
    "resource": {"type": "tes_task", "id": "t1"},
}
"""An evaluation request; the stub matches on its keys."""


@pytest.fixture
def stub() -> Iterator[tuple[str, StubClient]]:
    """Serve a fresh stub on a loopback port.

    Yields:
        The stub's base URL and a client for it.
    """
    server, _ = recording_pdp.make_server(0, host="127.0.0.1")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        yield base, StubClient(base + "/")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_scripted_answers_and_recordings(stub: tuple[str, StubClient]) -> None:
    """Rules match on request keys, first match wins; requests are recorded, the token masked."""
    base, client = stub
    client.script(rules=[rule(ALLOW, action="GetTask", subject_id="alice"), rule(DENY, action="GetTask")])
    url = base + "/access/v1/evaluation"
    assert http_json("POST", url, REQUEST, {"Authorization": "Bearer t", "X-Request-ID": "r1"}) == (
        200,
        {"decision": True},
    )
    other = {**REQUEST, "subject": {"type": "user", "id": "bob"}}
    assert http_json("POST", url, other) == (200, {"decision": False})
    assert http_json("POST", url, ["not", "an", "object"]) == (200, {"decision": False})
    recorded = client.requests()
    assert [r["body"] for r in recorded] == [REQUEST, other, ["not", "an", "object"]]
    assert recorded[0]["headers"]["Authorization"] == "<present>"
    assert recorded[0]["headers"]["X-Request-ID"] == "r1"
    assert recorded[1]["headers"]["Authorization"] is None
    client.reset()
    assert client.requests() == []


def test_request_keys_ignore_malformed_parts() -> None:
    """Parts that are not objects give no match keys."""
    assert recording_pdp.request_keys({"action": "GetTask", "resource": []}) == {
        "action": None,
        "resource_type": None,
        "resource_id": None,
        "subject_id": None,
    }


def test_raw_and_status_responses(stub: tuple[str, StubClient]) -> None:
    """Scripted responses may set the status and a raw body with its content type."""
    base, client = stub
    client.script(default={"status": 503, "raw": "down", "content_type": "text/plain"})
    assert http_json("POST", base + "/access/v1/evaluation", REQUEST) == (503, "down")
    client.script(default={"status": 200})
    assert http_json("POST", base + "/access/v1/evaluation", REQUEST) == (200, {"decision": False})


def test_delayed_and_closed_responses(stub: tuple[str, StubClient]) -> None:
    """A delay holds the answer; ``close`` drops the connection without one."""
    base, client = stub
    client.script(default={"delay": 0.2, "body": {"decision": True}})
    started = time.monotonic()
    assert http_json("POST", base + "/access/v1/evaluation", REQUEST) == (200, {"decision": True})
    assert time.monotonic() - started >= 0.2
    client.script(default={"close": True})
    connection = http.client.HTTPConnection(base.removeprefix("http://"), timeout=5)
    try:
        connection.request("POST", "/access/v1/evaluation", body=b"{}", headers={"Content-Length": "2"})
        with pytest.raises(http.client.RemoteDisconnected):
            connection.getresponse()
    finally:
        connection.close()


def test_non_json_bodies_are_recorded_as_text(stub: tuple[str, StubClient]) -> None:
    """A body that is not JSON is recorded as text and answered by the script."""
    base, client = stub
    status, _ = _raw(base, "POST", "/access/v1/evaluation", b"not json")
    assert status == 200
    assert client.requests()[0]["body"] == "not json"


def _raw(base: str, method: str, path: str, body: bytes, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    """Send raw bytes.

    Args:
        base: The stub's base URL.
        method: The HTTP method.
        path: The path.
        body: The body.
        headers: Extra headers.

    Returns:
        The status and the body text.
    """
    connection = http.client.HTTPConnection(base.removeprefix("http://"), timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


@pytest.mark.parametrize("body", [b"[]", b"not json"])
def test_scripts_must_be_json_objects(stub: tuple[str, StubClient], body: bytes) -> None:
    """A script that is not a JSON object is refused."""
    base, _ = stub
    assert _raw(base, "PUT", "/_control/script", body)[0] == 400


def test_bad_lengths_are_refused(stub: tuple[str, StubClient]) -> None:
    """A length that is not a number is refused."""
    base, _ = stub
    connection = http.client.HTTPConnection(base.removeprefix("http://"), timeout=5)
    try:
        connection.putrequest("POST", "/access/v1/evaluation")
        connection.putheader("Content-Length", "x")
        connection.endheaders()
        assert connection.getresponse().status == 400
    finally:
        connection.close()


def test_metadata_health_and_unknown_paths(stub: tuple[str, StubClient]) -> None:
    """The stub serves health and metadata for the host used; other paths are 404."""
    base, _ = stub
    assert http_json("GET", base + "/health") == (200, {"status": "ok"})
    status, metadata = http_json("GET", base + "/.well-known/authzen-configuration", headers={"Host": "pdp:8080"})
    assert status == 200
    assert metadata == {
        "policy_decision_point": "http://pdp:8080",
        "access_evaluation_endpoint": "http://pdp:8080/access/v1/evaluation",
    }
    assert http_json("GET", base + "/x")[0] == 404
    assert http_json("PUT", base + "/x", {})[0] == 404
    assert http_json("POST", base + "/x", {})[0] == 404


def test_main_serves_on_the_configured_port(monkeypatch: pytest.MonkeyPatch) -> None:
    """``main`` serves on ``STUB_PORT``."""
    calls: list[Any] = []

    def fake_make_server(port: int) -> tuple[FakeMainServer, None]:
        calls.append(port)
        return FakeMainServer(calls, 9001), None

    monkeypatch.setattr(recording_pdp, "make_server", fake_make_server)
    monkeypatch.setenv("STUB_PORT", "9001")
    recording_pdp.main()
    assert calls == [9001, "serving"]

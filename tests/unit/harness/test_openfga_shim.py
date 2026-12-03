"""Unit tests of the OpenFGA shim's decision call and entry point (`harness/openfga/openfga_shim.py`).

The request mapping is tested with the generic shim steps in
`tests/unit/service/test_common.py`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import openfga_shim
from common import UpstreamError

CLAIMS = {"entitlements": "eduperson_entitlement"}
"""The claim map of the tests."""


def _request(**subject_properties: Any) -> dict[str, Any]:
    """Return a valid profile request.

    Args:
        **subject_properties: The subject's properties.

    Returns:
        The request.
    """
    return {
        "subject": {"type": "user", "id": "u", "properties": subject_properties},
        "action": {"name": "GetTask"},
        "resource": {"type": "tes_task", "id": "t", "properties": {"owner": "u"}},
        "context": {"tes": {"profile": "tes-authzen/1", "service_id": "s"}},
    }


def test_mapping_ignores_claims_that_are_no_object() -> None:
    """Claims other than an object count as no claims."""
    mapped = openfga_shim.to_openfga(_request(claims=["g"]), CLAIMS)
    assert mapped["subject"]["properties"]["entitlements"] == []


class Upstream:
    """OpenFGA as the shim sees it: recorded calls and queued answers."""

    def __init__(self) -> None:
        """Start with no calls and no answers."""
        self.calls: list[tuple[str, Any, dict[str, str]]] = []
        self.answers: list[Any] = []

    def post_json(self, url: str, body: Any, timeout: float, headers: dict[str, str]) -> Any:
        """Record a call and return the next answer.

        Args:
            url: The URL.
            body: The JSON body.
            timeout: The timeout.
            headers: The extra headers.

        Returns:
            The next queued answer.
        """
        self.calls.append((url, body, headers))
        return self.answers.pop(0)


@pytest.fixture
def upstream(monkeypatch: pytest.MonkeyPatch) -> Upstream:
    """Replace the shim's calls to OpenFGA.

    Returns:
        The stand-in for OpenFGA.
    """
    fake = Upstream()
    monkeypatch.setattr(openfga_shim, "post_json", fake.post_json)
    return fake


@pytest.mark.parametrize("model_id", ["m1", None])
@pytest.mark.parametrize("decision", [True, False])
def test_decide_asks_the_store(upstream: Upstream, model_id: str | None, decision: bool) -> None:
    """The mapped request goes to the store's endpoint, with the model pinned if known."""
    upstream.answers.append({"decision": decision})
    shim = openfga_shim.OpenFgaShim("store", model_id, CLAIMS)
    assert shim.decide(_request(), {"X-Request-ID": "r"}) is decision
    [(url, body, headers)] = upstream.calls
    assert url == f"{openfga_shim.FGA_URL}/stores/store/access/v1/evaluation"
    assert body == openfga_shim.to_openfga(_request(), CLAIMS)
    expected = {"X-Request-ID": "r"} | ({"Openfga-Authorization-Model-Id": model_id} if model_id else {})
    assert headers == expected


@pytest.mark.parametrize("answer", [{}, {"decision": "true"}, [True]])
def test_decide_refuses_answers_without_a_boolean(upstream: Upstream, answer: Any) -> None:
    """An answer without a boolean decision is an engine error (fail closed)."""
    upstream.answers.append(answer)
    with pytest.raises(UpstreamError, match="no boolean decision"):
        openfga_shim.OpenFgaShim("store", None, CLAIMS).decide(_request(), {})


def test_decide_refuses_too_long_lists(upstream: Upstream, monkeypatch: pytest.MonkeyPatch) -> None:
    """Claim lists longer than ``MAX_LIST_ITEMS`` are refused before OpenFGA is asked."""
    monkeypatch.setattr(openfga_shim, "MAX_LIST_ITEMS", 1)
    request = _request(claims={"eduperson_entitlement": ["a", "b"]})
    with pytest.raises(UpstreamError, match="more than 1"):
        openfga_shim.OpenFgaShim("store", None, CLAIMS).decide(request, {})
    assert upstream.calls == []


def test_load_state_reads_the_file(tmp_path: Path) -> None:
    """The state file is decoded."""
    path = tmp_path / "state.json"
    path.write_text('{"store_id": "s"}')
    assert openfga_shim.load_state(str(path)) == {"store_id": "s"}


def test_load_state_waits_for_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing file is waited for until the deadline, then the error is raised."""
    path = tmp_path / "state.json"
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == 1:
            path.write_text('{"store_id": "s"}')

    monkeypatch.setattr(openfga_shim.time, "sleep", sleep)
    assert openfga_shim.load_state(str(path), wait_seconds=60) == {"store_id": "s"}
    assert sleeps == [0.5]
    with pytest.raises(FileNotFoundError):
        openfga_shim.load_state(str(tmp_path / "missing.json"), wait_seconds=-1)


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[tuple[int, Any, dict[str, str]]]:
    """Run ``main`` without serving: record what it would serve.

    Returns:
        The port, decision function and metadata of each ``serve`` call.
    """
    calls: list[tuple[int, Any, dict[str, str]]] = []
    monkeypatch.setattr(openfga_shim, "serve", lambda port, decide, metadata: calls.append((port, decide, metadata)))
    for name in ("FGA_STORE_ID", "FGA_MODEL_ID", "FGA_CLAIMS", "SHIM_PORT", "SHIM_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FGA_STATE_FILE", str(tmp_path / "state.json"))
    return calls


def test_main_reads_the_setup_state(served: list[Any], tmp_path: Path) -> None:
    """Without settings, store, model and claim map come from the setup job's state file."""
    (tmp_path / "state.json").write_text(json.dumps({"store_id": "s", "model_id": "m", "claims": CLAIMS}))
    openfga_shim.main()
    [(port, decide, metadata)] = served
    assert port == 8080
    shim = decide.__self__
    assert (shim.url.rsplit("/stores/", 1)[1], shim.model_id, shim.claim_map) == (
        "s/access/v1/evaluation",
        "m",
        CLAIMS,
    )
    assert metadata == {
        "policy_decision_point": "http://localhost:8080",
        "access_evaluation_endpoint": "http://localhost:8080/access/v1/evaluation",
    }


def test_main_with_settings_only(served: list[Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """A store ID and claim map from the environment need no state file."""
    monkeypatch.setenv("FGA_STORE_ID", "s")
    monkeypatch.setenv("FGA_CLAIMS", "entitlements=eduperson_entitlement")
    monkeypatch.setenv("SHIM_PORT", "9000")
    openfga_shim.main()
    [(port, decide, _)] = served
    assert port == 9000
    assert decide.__self__.model_id is None


def test_main_needs_a_claim_map(served: list[Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """Without a claim map from either source, the shim doesn't start."""
    monkeypatch.setenv("FGA_STORE_ID", "s")
    with pytest.raises(SystemExit, match="no claim map"):
        openfga_shim.main()


def test_main_refuses_claim_maps_that_disagree(
    served: list[Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``FGA_CLAIMS`` must agree with the claim map of the policy data."""
    (tmp_path / "state.json").write_text(json.dumps({"store_id": "s", "claims": CLAIMS}))
    monkeypatch.setenv("FGA_CLAIMS", "groups=eduperson_entitlement")
    with pytest.raises(SystemExit, match="disagrees"):
        openfga_shim.main()
    assert served == []

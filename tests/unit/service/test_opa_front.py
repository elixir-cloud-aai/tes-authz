"""Unit tests of the OPA front (`service/opa_front.py`)."""

from __future__ import annotations

from typing import Any

import pytest

import common
import opa_front


@pytest.mark.parametrize("result", [True, False])
def test_decide_returns_opas_boolean(monkeypatch: pytest.MonkeyPatch, result: bool) -> None:
    """OPA's boolean result is the decision; the request goes to the decision path as input."""
    calls: list[tuple[str, Any, dict[str, str]]] = []

    def post_json(url: str, body: Any, timeout: float, headers: dict[str, str]) -> Any:
        calls.append((url, body, headers))
        return {"result": result}

    monkeypatch.setattr(opa_front, "post_json", post_json)
    assert opa_front.decide({"r": 1}, {"X-Request-ID": "x"}) is result
    assert calls == [
        (f"{opa_front.OPA_URL}/v1/data/{opa_front.DECISION_PATH}", {"input": {"r": 1}}, {"X-Request-ID": "x"})
    ]


@pytest.mark.parametrize("answer", [{}, {"result": "true"}, {"result": 1}, ["result"]])
def test_decide_refuses_non_boolean_results(monkeypatch: pytest.MonkeyPatch, answer: Any) -> None:
    """An undefined or non-boolean result is an engine error (fail closed)."""
    monkeypatch.setattr(opa_front, "post_json", lambda *args: answer)
    with pytest.raises(common.UpstreamError, match="not a boolean"):
        opa_front.decide({}, {})


def test_main_serves_the_metadata_of_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """``main`` serves on ``SHIM_PORT`` with metadata from ``SHIM_BASE_URL``."""
    calls: list[tuple[int, Any, dict[str, str]]] = []
    monkeypatch.setattr(opa_front, "serve", lambda port, decide, metadata: calls.append((port, decide, metadata)))
    monkeypatch.setenv("SHIM_PORT", "9999")
    monkeypatch.setenv("SHIM_BASE_URL", "https://authz.example.org")
    opa_front.main()
    assert calls == [
        (
            9999,
            opa_front.decide,
            {
                "policy_decision_point": "https://authz.example.org",
                "access_evaluation_endpoint": "https://authz.example.org/access/v1/evaluation",
            },
        )
    ]

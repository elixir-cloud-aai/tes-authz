"""The mock TES's hook end to end, in process: mock issuer, recording stub and mock TES, no containers.

The conformance suites (``tests/conformance/``) run the same hook against
the compose services and every TES adapter; these tests cover the mock
TES's own code paths (AuthN, userinfo, the operations and their failure
modes, paging) without them.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from http.server import ThreadingHTTPServer
from typing import Any, ClassVar

import pytest

import issuer as issuer_module
from harness.oidc import OidcClient
from harness.stub import recording_pdp
from harness.stub_client import ALLOW, DENY, StubClient, rule
from harness.tes.mock import server

from ..conftest import http

TASK = {"name": "t", "executors": [{"image": "docker.io/library/alpine:3.20", "command": ["true"]}]}
"""A minimal valid task."""


def _serve(made: tuple[ThreadingHTTPServer, Any]) -> tuple[ThreadingHTTPServer, Any, str]:
    srv, state = made
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, state, f"http://127.0.0.1:{srv.server_address[1]}"


@pytest.fixture(scope="module")
def services() -> Iterator[tuple[str, OidcClient, str, StubClient]]:
    """An in-process mock issuer (issuers ``a`` and ``b``) and recording stub.

    Yields:
        The issuer's base URL and client, the stub's evaluation URL and client.
    """
    issuer, _, issuer_base = _serve(issuer_module.make_server(0, ["a", "b"], 1024, host="127.0.0.1"))
    stub, _, stub_base = _serve(recording_pdp.make_server(0, host="127.0.0.1"))
    yield issuer_base, OidcClient(issuer_base), stub_base + "/access/v1/evaluation", StubClient(stub_base)
    for srv in (issuer, stub):
        srv.shutdown()
        srv.server_close()


@dataclass
class Tes:
    """A started mock TES and the services around it.

    Attributes:
        url: The TES base URL.
        oidc: The mock issuer's client.
        issuer_base: The mock issuer's base URL.
        stub: The stub's client.
    """

    url: str
    oidc: OidcClient
    issuer_base: str
    stub: StubClient

    def token(self, sub: str, **options: Any) -> str:
        """Mint an access token at issuer ``a`` (or ``options["issuer"]``).

        Args:
            sub: The subject.
            **options: Further options of the issuer's control API.

        Returns:
            The token.
        """
        return str(self.oidc.mint(sub, base=self.issuer_base, **options)["access_token"])

    def call(self, method: str, path: str, sub: str | None, body: Any = None, **options: Any) -> tuple[int, Any]:
        """Call the TES with a fresh token.

        Args:
            method: HTTP method.
            path: Path below the base URL.
            sub: The caller's subject (``None``: no token).
            body: JSON body.
            **options: Token options.

        Returns:
            Status and body.
        """
        headers = {} if sub is None else {"Authorization": "Bearer " + self.token(sub, **options)}
        return http(method, self.url + path, body, headers)

    def create(self, sub: str, task: dict[str, Any] | None = None, **options: Any) -> str:
        """Create a task and return its ID.

        Args:
            sub: The caller.
            task: The task (default ``TASK``).
            **options: Token options.

        Returns:
            The task ID.
        """
        status, body = self.call("POST", "/tasks", sub, task or TASK, **options)
        assert status == 200, body
        return str(body["id"])


@pytest.fixture
def start(services: tuple[str, OidcClient, str, StubClient]) -> Iterator[Callable[..., Tes]]:
    """Start mock TESes against the in-process services; stop them after the test.

    Yields:
        A function from ``Settings`` fields (``pdp=True`` for the stub) to a started TES.
    """
    issuer_base, oidc, stub_url, stub = services
    oidc.reset()
    oidc.userinfo_behaviour()
    stub.reset()
    started: list[ThreadingHTTPServer] = []

    def _start(pdp: bool = False, **fields: Any) -> Tes:
        fields.setdefault("issuers", (issuer_base + "/a",))
        settings = server.Settings(pdp_url=stub_url if pdp else None, timeout=1, userinfo_timeout=1, **fields)
        srv, url = server.start(settings)
        started.append(srv)
        return Tes(url, oidc, issuer_base, stub)

    yield _start
    for srv in started:
        srv.shutdown()
        srv.server_close()


# Built-in owner rule, paging and the HTTP surface


def test_owner_rule_get_cancel_and_views(start: Callable[..., Tes]) -> None:
    """Owners get and cancel their tasks in both views; others get 404."""
    tes = start()
    task_id = tes.create("alice")
    assert tes.call("GET", f"/tasks/{task_id}", "alice") == (200, {"id": task_id, "state": "QUEUED"})
    status, full = tes.call("GET", f"/tasks/{task_id}?view=FULL", "alice")
    assert status == 200 and full["name"] == "t" and "_owner" not in full
    assert tes.call("GET", f"/tasks/{task_id}", "bob")[0] == 404
    assert tes.call("POST", f"/tasks/{task_id}:cancel", "bob")[0] == 404
    assert tes.call("POST", "/tasks/missing:cancel", "alice")[0] == 404
    assert tes.call("POST", f"/tasks/{task_id}:cancel", "alice") == (200, {})
    assert tes.call("GET", f"/tasks/{task_id}", "alice")[1]["state"] == "CANCELED"


def test_list_pages_with_scope_bound_tokens(start: Callable[..., Tes]) -> None:
    """Lists show own tasks only, page by keyset cursor; tokens of another scope or malformed ones are 400."""
    tes = start()
    first, second = tes.create("alice"), tes.create("alice")
    tes.create("bob")
    status, page = tes.call("GET", "/tasks?page_size=1", "alice")
    assert status == 200 and [t["id"] for t in page["tasks"]] == [first]
    status, rest = tes.call("GET", f"/tasks?page_size=1&page_token={page['next_page_token']}", "alice")
    assert [t["id"] for t in rest["tasks"]] == [second] and "next_page_token" not in rest
    assert tes.call("GET", "/tasks?page_token=all.0", "alice")[0] == 400
    assert tes.call("GET", "/tasks?page_token=own.x", "alice")[0] == 400


def test_http_surface(start: Callable[..., Tes]) -> None:
    """Service info is open; unknown paths are 404; bodies must be tasks with images."""
    tes = start(service_id="org.example.mock")
    assert http("GET", tes.url + "/service-info") == (200, {"id": "org.example.mock", "name": "mock TES"})
    assert tes.call("GET", "/other", "alice")[0] == 404
    assert tes.call("POST", "/other", "alice", {})[0] == 404
    assert tes.call("POST", "/tasks", "alice", [])[0] == 400
    assert tes.call("POST", "/tasks", "alice", {"executors": [{"image": 1}]})[0] == 400
    assert tes.call("POST", "/tasks", "alice", {"executors": "alpine"})[0] == 400


def test_create_ignores_server_fields(start: Callable[..., Tes]) -> None:
    """``id``, ``state``, ``creation_time`` and ``logs`` of a submitted task are ignored."""
    tes = start()
    task_id = tes.create("alice", {**TASK, "id": "mine", "state": "COMPLETE", "logs": []})
    _, task = tes.call("GET", f"/tasks/{task_id}?view=FULL", "alice")
    assert task_id != "mine" and task["state"] == "QUEUED" and "logs" not in task


def test_tasks_without_an_exact_owner_count_as_missing() -> None:
    """A stored task without an owner is neither found nor listed under ``all``."""
    hook = server.Hook(server.Settings(), server.Store())
    hook.store.tasks["x"] = {"id": "x", "state": "QUEUED", "_owner": ""}
    hook.store.order["x"] = 0
    with pytest.raises(server.HttpError):
        hook.get(server.Principal({}, owner_id=""), "x", "MINIMAL")
    assert not hook._in_scope("all", server.Principal({}, owner_id="a"), hook.store.tasks["x"])


# AuthN


def test_tokens_are_required_and_validated(start: Callable[..., Tes]) -> None:
    """No token, malformed tokens, unpinned issuers and wrong audiences are 401."""
    tes = start()
    assert tes.call("GET", "/tasks", None)[0] == 401
    assert http("GET", tes.url + "/tasks", headers={"Authorization": "Basic x"})[0] == 401
    assert http("GET", tes.url + "/tasks", headers={"Authorization": "Bearer not-a-jwt"})[0] == 401
    assert tes.call("GET", "/tasks", "alice", issuer="b")[0] == 401
    assert tes.call("GET", "/tasks", "alice", aud="other")[0] == 401
    assert tes.call("GET", "/tasks", "alice", key="unpublished")[0] == 401


def test_rotated_keys_are_refetched(start: Callable[..., Tes]) -> None:
    """A token signed with a key that isn't in the cached JWKS makes the TES refetch it once."""
    tes = start()
    assert tes.call("GET", "/tasks", "alice")[0] == 200
    tes.oidc.rotate("a")
    assert tes.call("GET", "/tasks", "alice")[0] == 200


def test_several_issuers_qualify_owners(start: Callable[..., Tes]) -> None:
    """With more than one issuer, the same ``sub`` of two issuers are two owners."""
    base = start().issuer_base
    tes = start(issuers=(base + "/a", base + "/b"))
    task_id = tes.create("alice")
    assert tes.call("GET", f"/tasks/{task_id}", "alice")[0] == 200
    assert tes.call("GET", f"/tasks/{task_id}", "alice", issuer="b")[0] == 404


def test_no_pinned_issuer_refuses_every_token(start: Callable[..., Tes]) -> None:
    """Without pinned issuers, every request with a token is 401."""
    assert start(issuers=()).call("GET", "/tasks", "alice")[0] == 401


# Userinfo


def test_userinfo_is_cached_and_feeds_claims(start: Callable[..., Tes]) -> None:
    """Userinfo is fetched once per token; its claims reach the decision service and the claim rule."""
    tes = start(
        pdp=True, userinfo=True, claims=("groups", "org.unit", "missing"), rule_name="groups", rule_values=("g",)
    )
    tes.stub.script(default=ALLOW)
    token = tes.token(
        "alice", userinfo={"groups": "g", "org": {"unit": "u"}}, scope="openid tes", claims={"azp": "web"}
    )
    headers = {"Authorization": "Bearer " + token}
    assert http("POST", tes.url + "/tasks", TASK, headers)[0] == 200
    assert http("GET", tes.url + "/tasks", headers=headers)[0] == 200
    assert len([c for c in tes.oidc.userinfo_calls() if c.get("sub") == "alice"]) == 1
    subject = tes.stub.requests()[0]["body"]["subject"]
    assert subject["properties"]["claims"] == {"groups": "g", "org.unit": "u"}
    assert subject["properties"]["scope"] == ["openid", "tes"]
    assert subject["properties"]["client_id"] == "web"


def test_userinfo_cache_is_bounded(start: Callable[..., Tes], monkeypatch: pytest.MonkeyPatch) -> None:
    """Beyond ``USERINFO_CACHE_SIZE`` answers, the oldest is dropped."""
    monkeypatch.setattr(server, "USERINFO_CACHE_SIZE", 1)
    tes = start(userinfo=True)
    alice = {"Authorization": "Bearer " + tes.token("alice")}
    bob = {"Authorization": "Bearer " + tes.token("bob")}
    for headers in (alice, bob, alice):
        assert http("GET", tes.url + "/tasks", None, headers)[0] == 200
    # Bob's answer pushed Alice's out, so hers is fetched again
    assert len([c for c in tes.oidc.userinfo_calls() if c.get("sub") == "alice"]) == 2


@pytest.mark.parametrize(
    "behaviour",
    [{"mode": "jwt"}, {"status": 500}, {"sub": "mallory"}],
    ids=["signed", "error", "other-sub"],
)
def test_userinfo_failures_are_401(start: Callable[..., Tes], behaviour: dict[str, Any]) -> None:
    """Signed userinfo, errors and another subject's userinfo are 401."""
    tes = start(userinfo=True)
    tes.oidc.userinfo_behaviour(default={"mode": "json", **behaviour})
    assert tes.call("GET", "/tasks", "alice")[0] == 401


def _auth(monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any]) -> server.OidcAuth:
    """Build an ``OidcAuth`` whose documents come from ``answers`` by URL suffix.

    Args:
        monkeypatch: The fixture.
        answers: URL suffix to the decoded document.

    Returns:
        The AuthN of issuer ``https://iss``.
    """

    def get_json(url: str, timeout: float, content_types: tuple[str, ...], token: str | None = None) -> Any:
        return next(value for suffix, value in answers.items() if url.endswith(suffix))

    monkeypatch.setattr(server, "_get_json", get_json)
    return server.OidcAuth(server.Settings(issuers=("https://iss",)))


@pytest.mark.parametrize(
    "answers",
    [
        {"openid-configuration": {"issuer": "https://other"}},
        {"openid-configuration": {"issuer": "https://iss", "jwks_uri": "https://iss/jwks"}, "jwks": []},
    ],
    ids=["issuer-mismatch", "jwks-not-object"],
)
def test_bad_discovery_and_jwks_are_401(monkeypatch: pytest.MonkeyPatch, answers: dict[str, Any]) -> None:
    """A discovery document of another issuer, or a JWKS that is no object, fails AuthN."""
    auth = _auth(monkeypatch, answers)
    with pytest.raises(server.UnauthorizedError):
        auth._jwks("https://iss", refresh=False)


def test_missing_userinfo_endpoint_is_401(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without a userinfo endpoint in discovery, userinfo fails AuthN."""
    auth = _auth(monkeypatch, {"openid-configuration": {"issuer": "https://iss"}})
    with pytest.raises(server.UnauthorizedError):
        auth._userinfo("https://iss", "token", {"sub": "alice", "exp": 0})


def test_get_json_refuses_other_statuses(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 2xx answer other than 200 is refused like an error."""

    class Response:
        status = 204
        headers: ClassVar[dict[str, str]] = {"Content-Type": "application/json"}

        def __enter__(self) -> Any:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    monkeypatch.setattr(server.urllib.request, "urlopen", lambda request, timeout: Response())
    with pytest.raises(server.UnauthorizedError):
        server._get_json("https://iss/x", 1, ("application/json",), token="t")


# The decision service


def test_create_asks_with_the_task_projection(start: Callable[..., Tes]) -> None:
    """CreateTask sends the fixed projection: credentials stripped, unknown fields dropped."""
    tes = start(pdp=True)
    tes.stub.script(default=ALLOW)
    task = {
        **TASK,
        "tags": {"k": "v"},
        "volumes": ["/v"],
        "resources": {"cpu_cores": 1, "secret": "x"},
        "inputs": [
            {"path": "/in", "url": "https://user:pass@host/in", "content": "c"},
            {"path": "/odd", "url": "https://a?b@c/p"},
            "not an object",
        ],
        "outputs": [{"path": "/out", "type": "FILE"}],
    }
    tes.create("alice", task)
    projection = tes.stub.requests()[0]["body"]["resource"]["properties"]["task"]
    assert projection == {
        "name": "t",
        "tags": {"k": "v"},
        "volumes": ["/v"],
        "resources": {"cpu_cores": 1},
        "executors": [{"image": "docker.io/library/alpine:3.20"}],
        "inputs": [{"path": "/in", "url": "https://host/in"}, {"path": "/odd"}],
        "outputs": [{"path": "/out", "type": "FILE"}],
    }


def test_create_deny_is_403(start: Callable[..., Tes]) -> None:
    """A denied CreateTask is 403 and stores nothing."""
    tes = start(pdp=True)
    tes.stub.script(default=DENY)
    assert tes.call("POST", "/tasks", "alice", TASK)[0] == 403
    assert tes.call("GET", "/tasks", "alice")[1] == {"tasks": []}


@pytest.mark.parametrize(
    ("claims", "allowed"),
    [
        ({"realm": {"groups": ["urn:p:x"]}}, True),
        ({"realm": {"groups": "g"}}, True),
        ({"realm": {"groups": ["other"]}}, False),
        ({"realm": {"groups": [1]}}, False),
        ({"realm": "flat"}, False),
        ({}, False),
    ],
)
def test_claim_rule_gates_create(start: Callable[..., Tes], claims: dict[str, Any], allowed: bool) -> None:
    """The built-in claim rule (dotted name, values or prefixes) gates CreateTask only."""
    tes = start(rule_name="realm.groups", rule_values=("g",), rule_prefixes=("urn:p:",))
    assert tes.call("POST", "/tasks", "alice", TASK, claims=claims)[0] == (200 if allowed else 403)
    assert tes.call("GET", "/tasks", "alice", claims=claims)[0] == 200


@pytest.mark.parametrize(
    "response",
    [
        {"status": 500},
        {"status": 204},
        {"raw": "not json"},
        {"body": {"decision": "yes"}},
        {"close": True},
    ],
    ids=["error", "not-200", "not-json", "not-boolean", "closed"],
)
def test_failed_decisions_fail_closed(start: Callable[..., Tes], response: dict[str, Any]) -> None:
    """Every kind of failed decision is 503 for CreateTask."""
    tes = start(pdp=True)
    tes.stub.script(default=response)
    assert tes.call("POST", "/tasks", "alice", TASK)[0] == 503


def test_switched_on_get_and_cancel(start: Callable[..., Tes]) -> None:
    """Switched on, the decision service decides get and cancel, also for other owners and missing tasks."""
    tes = start(pdp=True, operations=("create", "get", "cancel"))
    tes.stub.script(default=ALLOW)
    task_id = tes.create("alice")
    assert tes.call("GET", f"/tasks/{task_id}", "bob")[0] == 200
    assert tes.call("GET", "/tasks/missing", "bob")[0] == 404
    assert tes.call("POST", "/tasks/missing:cancel", "bob")[0] == 404
    missing = [r["body"]["resource"] for r in tes.stub.requests() if r["body"]["resource"]["id"] == "missing"]
    assert missing[0]["properties"] == {}
    tes.stub.script(rules=[rule(ALLOW, action="GetTask")], default=DENY)
    assert tes.call("POST", f"/tasks/{task_id}:cancel", "bob")[0] == 403
    tes.stub.script(default=DENY)
    assert tes.call("POST", f"/tasks/{task_id}:cancel", "bob")[0] == 404
    assert tes.call("GET", f"/tasks/{task_id}", "alice")[0] == 404


def test_owner_rule_cancel_deny_of_an_unreadable_task_is_404(start: Callable[..., Tes]) -> None:
    """Not switched on, a cancel the owner rule denies is 404 for non-owners (the task isn't readable)."""
    tes = start(pdp=True)
    tes.stub.script(default=ALLOW)
    task_id = tes.create("alice")
    assert tes.call("POST", f"/tasks/{task_id}:cancel", "bob")[0] == 404


@pytest.mark.parametrize("operation", ["get", "cancel"])
def test_failed_task_decisions(start: Callable[..., Tes], operation: str) -> None:
    """Failing closed is 503; failing open falls back to the owner rule."""
    closed = start(pdp=True, operations=("create", operation))
    opened = start(pdp=True, operations=("create", operation), failure={operation: "open"})
    closed.stub.script(default=ALLOW)
    ids = {tes.url: tes.create("alice") for tes in (closed, opened)}
    closed.stub.script(default={"status": 500})
    method, suffix = ("GET", "") if operation == "get" else ("POST", ":cancel")
    assert closed.call(method, f"/tasks/{ids[closed.url]}{suffix}", "alice")[0] == 503
    assert opened.call(method, f"/tasks/{ids[opened.url]}{suffix}", "alice")[0] == 200
    assert opened.call(method, f"/tasks/{ids[opened.url]}{suffix}", "bob")[0] == 404


@pytest.mark.parametrize(
    ("answer", "status", "owners"),
    [
        ({"decision": True, "context": {"tes": {"list_scope": "all"}}}, 200, {"alice", "bob"}),
        ({"decision": True}, 200, {"alice"}),
        ({"decision": False}, 200, set()),
        ({"decision": True, "context": {"tes": {"list_scope": "some"}}}, 503, None),
    ],
    ids=["all", "own", "none", "unknown"],
)
def test_switched_on_list_scopes(
    start: Callable[..., Tes], answer: dict[str, Any], status: int, owners: set[str] | None
) -> None:
    """Switched on, the answer's list scope decides what ListTasks shows."""
    tes = start(pdp=True, operations=("create", "list"))
    tes.stub.script(default=ALLOW)
    created = {tes.create("alice"): "alice", tes.create("bob"): "bob"}
    tes.stub.script(default={"status": 200, "body": answer})
    got_status, page = tes.call("GET", "/tasks", "alice")
    assert got_status == status
    if owners is not None:
        assert {created[t["id"]] for t in page["tasks"]} == owners


def test_page_tokens_carry_the_list_scope(start: Callable[..., Tes]) -> None:
    """A page of the ``all`` scope gives an ``all`` page token, which the ``all`` scope accepts."""
    tes = start(pdp=True, operations=("create", "list"))
    tes.stub.script(default=ALLOW)
    created = {tes.create("alice"), tes.create("bob")}
    tes.stub.script(default={"status": 200, "body": {"decision": True, "context": {"tes": {"list_scope": "all"}}}})
    page = tes.call("GET", "/tasks?page_size=1", "alice")[1]
    assert page["next_page_token"].startswith("all.")
    rest = tes.call("GET", f"/tasks?page_size=1&page_token={page['next_page_token']}", "alice")[1]
    assert len(page["tasks"]) == len(rest["tasks"]) == 1 and "next_page_token" not in rest
    assert {page["tasks"][0]["id"], rest["tasks"][0]["id"]} == created


def test_failed_list_decisions(start: Callable[..., Tes]) -> None:
    """A failed ListTasks decision is 503 failing closed, the own scope failing open."""
    closed = start(pdp=True, operations=("create", "list"))
    opened = start(pdp=True, operations=("create", "list"), failure={"list": "open"})
    closed.stub.script(default=ALLOW)
    task_id = opened.create("alice")
    closed.stub.script(default={"status": 500})
    assert closed.call("GET", "/tasks", "alice")[0] == 503
    assert opened.call("GET", "/tasks", "alice") == (200, {"tasks": [{"id": task_id, "state": "QUEUED"}]})


def test_subject_without_client_or_scope() -> None:
    """Tokens without ``azp``, ``client_id`` or ``scope`` give a subject without them."""
    hook = server.Hook(server.Settings(), server.Store())
    subject = hook.subject(server.Principal({"iss": "i", "sub": "s", "scope": ["a"]}, owner_id="s"))
    assert subject == {"type": "user", "id": "s", "properties": {"iss": "i", "sub": "s", "scope": ["a"], "claims": {}}}
    bare = hook.subject(server.Principal({"sub": "s"}, owner_id="s"))
    assert bare["properties"] == {"sub": "s", "claims": {}}

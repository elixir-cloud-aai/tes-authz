"""Unit tests of the generic shim steps and the OpenFGA request mapping."""

from __future__ import annotations

import importlib.util
import json
import logging
import socket
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import common
import openfga_shim
from harness.golden import load_cases

from ...conftest import http
from ...helpers.loopback import LoopbackServer, QuietHandler
from ...helpers.prefixes import MALFORMED_PREFIXES, PREFIX_FIELDS, with_prefixes
from ...helpers.service_clients import MALFORMED_SERVICE_CLIENTS

ROOT = Path(__file__).resolve().parents[3]
NO_CLIENT = {"iss": "", "sub": "", "client_id": ""}
"""The shim's ``iss``, ``sub`` and ``client_id`` parameters when the subject has none."""
URL_CASES = json.loads((ROOT / "harness" / "golden" / "url-stripping.json").read_text())
POLICY = json.loads((ROOT / "service" / "reference-policy.json").read_text())


@pytest.mark.parametrize("case", URL_CASES, ids=[c["input"] for c in URL_CASES])
def test_strip_url(case):
    """The URL stripping rule gives the golden result for each case."""
    assert common.strip_url(case["input"]) == case["expected"]


def test_expand_prefixes():
    """Prefix expansion adds the delimiter-terminated prefixes."""
    assert common.expand_prefixes(["a:b:c#x"]) == ["a:", "a:b:", "a:b:c#x"]
    assert common.expand_prefixes(["/vo/sub"], delimiters="/") == ["/", "/vo/", "/vo/sub"]
    assert common.expand_prefixes([]) == []


def _startswith_member(values, prefixes, entitlements):
    return any(e in values or any(e.startswith(p) for p in prefixes) for e in entitlements)


def _expanded_member(values, prefixes, entitlements, delimiters=":"):
    expanded = set(common.expand_prefixes(entitlements, delimiters))
    return bool(expanded & (set(values) | set(prefixes)))


def _golden_entitlement_sets():
    sets = []
    for case in load_cases():
        claims = case.request.get("subject", {}).get("properties", {}).get("claims", {})
        if isinstance(claims, dict):
            sets.append(common.string_list(claims.get(POLICY["entitlement_claim"])))
    return sets


def test_prefix_expansion_matches_startswith_for_delimited_prefixes():
    """Spec claim: expansion equals startswith when prefixes end in a delimiter."""
    values, prefixes = POLICY["members"]["values"], POLICY["members"]["prefixes"]
    assert all(p.endswith(":") for p in prefixes)
    for ents in _golden_entitlement_sets():
        assert _startswith_member(values, prefixes, ents) == _expanded_member(values, prefixes, ents)


def test_reference_policy_has_no_admins():
    """Owner only (spec section 7): the reference policy data has no admin group."""
    assert "admins" not in POLICY


@pytest.fixture(scope="module")
def openfga_setup() -> ModuleType:
    """Load ``harness/openfga/setup.py`` once (it is a script, not a package module).

    Returns:
        The loaded module.
    """
    spec = importlib.util.spec_from_file_location("openfga_setup", ROOT / "harness" / "openfga" / "setup.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_openfga_setup_refuses_admins(openfga_setup):
    """The OpenFGA setup job refuses policy data that still has ``admins`` (upgrade notes)."""
    setup = openfga_setup
    setup.check_policy(POLICY)
    with pytest.raises(SystemExit, match="has 'admins'"):
        setup.check_policy({**POLICY, "admins": {"values": ["urn:a"], "prefixes": []}})


def test_openfga_setup_tuples_are_owner_only(openfga_setup):
    """No admin tuples and no tuples on ``all``; the ``own`` lister is unconditioned."""
    tuples = openfga_setup.tuples_for(POLICY)
    assert not any(t["object"].endswith("/all") for t in tuples)
    assert {t["relation"] for t in tuples} == {"creator", "service_client", "image_ok", "lister", "owner"}
    assert all("condition" not in t for t in tuples if t["relation"] == "lister")


def test_openfga_setup_service_client_tuple(openfga_setup):
    """Listed service clients become one ``listed_client`` tuple per service, pairs joined by one space."""
    clients = [t for t in openfga_setup.tuples_for(POLICY) if t["relation"] == "service_client"]
    assert len(clients) == len(POLICY["services"])
    expected = [f"{c['iss']} {c['client_id']}" for c in POLICY["service_clients"]]
    assert all(t["condition"] == {"name": "listed_client", "context": {"allowed_clients": expected}} for t in clients)
    without = {k: v for k, v in POLICY.items() if k != "service_clients"}
    empty = [t for t in openfga_setup.tuples_for(without) if t["relation"] == "service_client"]
    assert all(t["condition"]["context"] == {"allowed_clients": []} for t in empty)
    openfga_setup.check_policy(without)
    openfga_setup.check_policy({**POLICY, "service_clients": []})


def test_openfga_self_check_walks_the_service_clients(openfga_setup):
    """The self-check subject is an unlisted client, so ``listed_client`` compares against every pair."""
    service = POLICY["services"][0]
    cases = openfga_setup.worst_cases(POLICY, service)
    assert [c["action"]["name"] for c in cases] == ["ListTasks", "CreateTask", "CreateTask"]
    member = (POLICY["members"]["values"] + POLICY["members"]["prefixes"])[-1]
    non_member = cases[-1]["subject"]["properties"]["claims"][POLICY["entitlement_claim"]]
    assert member not in non_member and len(non_member) == openfga_setup.MAX_LIST_ITEMS
    for case in cases:
        props = case["subject"]["properties"]
        assert props["sub"] == props["client_id"]
        assert {"iss": props["iss"], "client_id": props["client_id"]} not in POLICY["service_clients"]
        mapped = openfga_shim.to_openfga(case, {"entitlements": POLICY["entitlement_claim"]})
        assert mapped["subject"]["properties"]["client_id"] == props["client_id"]


def test_openfga_self_check_client_is_never_listed(openfga_setup):
    """The self-check client stays unlisted even when the data lists the obvious candidates."""
    listed = [{"iss": "self-check", "client_id": f"self-check-{i}"} for i in range(3)]
    case = openfga_setup.worst_cases({**POLICY, "service_clients": listed}, POLICY["services"][0])[-1]
    props = case["subject"]["properties"]
    assert {"iss": props["iss"], "client_id": props["client_id"]} not in listed


@pytest.mark.parametrize("clients", MALFORMED_SERVICE_CLIENTS.values(), ids=MALFORMED_SERVICE_CLIENTS.keys())
def test_openfga_setup_refuses_malformed_service_clients(openfga_setup, clients):
    """Malformed ``service_clients`` stop the setup job (OPA denies every request for the same data)."""
    with pytest.raises(SystemExit, match="malformed 'service_clients'"):
        openfga_setup.check_policy({**POLICY, "service_clients": clients})


@pytest.mark.parametrize("field", PREFIX_FIELDS)
@pytest.mark.parametrize("prefixes", MALFORMED_PREFIXES.values(), ids=MALFORMED_PREFIXES.keys())
def test_openfga_setup_refuses_malformed_prefixes(openfga_setup, field, prefixes):
    """Empty, non-string or non-list prefixes stop the setup job (OPA denies every request for the same data)."""
    with pytest.raises(SystemExit, match=f"{field} must be a list of non-empty strings"):
        openfga_setup.check_policy(with_prefixes(POLICY, field, prefixes))


@pytest.mark.parametrize(
    ("data", "field"),
    [
        ({k: v for k, v in POLICY.items() if k != "image_prefixes"}, "image_prefixes"),
        ({**POLICY, "members": {"values": POLICY["members"]["values"]}}, "members.prefixes"),
        ({**POLICY, "members": []}, "members.prefixes"),
    ],
    ids=["no-image-prefixes", "no-member-prefixes", "members-not-object"],
)
def test_openfga_setup_requires_prefix_lists(openfga_setup, data, field):
    """The setup job needs both prefix lists (``[]`` for none) and names a missing one."""
    with pytest.raises(SystemExit, match=f"{field} must be a list of non-empty strings"):
        openfga_setup.check_policy(data)


def test_prefix_expansion_differs_for_undelimited_prefix():
    """Spec claim: a prefix without a trailing delimiter decides differently."""
    ents = ["urn:g:vo2#x"]
    assert _startswith_member([], ["urn:g:vo"], ents) is True
    assert _expanded_member([], ["urn:g:vo"], ents) is False


def test_string_list():
    """Claim values normalise to lists of strings."""
    assert common.string_list("a") == ["a"]
    assert common.string_list(["a", 1, None, "b"]) == ["a", "b"]
    assert common.string_list(None) == []
    assert common.string_list({"a": 1}) == []


def test_encode_id():
    """Unsafe identifiers become fixed-length hashes; safe ones stay."""
    assert common.encode_id("tes-authz-test") == "tes-authz-test"
    for odd in ("https://iss|sub", "x" * 300, "h-abc", "a b", ""):
        encoded = common.encode_id(odd)
        assert encoded.startswith("h-") and len(encoded) == 66


def _valid():
    return {
        "subject": {"type": "user", "id": "u"},
        "action": {"name": "GetTask"},
        "resource": {"type": "tes_task", "id": "t"},
        "context": {"tes": {"profile": "tes-authzen/1", "service_id": "s"}},
    }


def test_validate_accepts_profile_request():
    """A minimal profile request passes validation."""
    common.validate_request(_valid())


@pytest.mark.parametrize("profile", ["tes-authzen/1", "tes-authzen/2", "tes-authzen/3"])
def test_validate_accepts_every_profile(profile):
    """Requests in profile /1, /2 and /3 pass validation."""
    req = _valid()
    req["context"]["tes"]["profile"] = profile
    common.validate_request(req)


def test_validate_accepts_profile_2_subject_properties():
    """The /2 subject and task properties are accepted (spec section 12)."""
    req = _valid()
    req["context"]["tes"]["profile"] = "tes-authzen/2"
    req["subject"]["properties"] = {
        "via": "apikey",
        "credential_id": "key-1",
        "key_age": 60,
        "snapshot_age": 60,
        "actor": {"iss": "https://iss", "sub": "proxy"},
    }
    req["resource"]["properties"] = {"owner": "u", "groups": ["lab-alpha"]}
    common.validate_request(req)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("subject", "type"), "client"),
        (("subject", "id"), ""),
        (("action", "name"), "DeleteTask"),
        (("resource", "type"), "tes_service"),
        (("resource", "id"), ""),
        (("resource", "properties"), "x"),
        (("context", "tes"), {"profile": "tes-authzen/4", "service_id": "s"}),
        (("context", "tes"), {"profile": "tes-authzen", "service_id": "s"}),
        (("context", "tes"), {"profile": ["tes-authzen/1"], "service_id": "s"}),
        (("context", "tes"), {"profile": "tes-authzen/1"}),
    ],
)
def test_validate_rejects(path, value):
    """Each contract violation is rejected."""
    req = _valid()
    req[path[0]][path[1]] = value
    with pytest.raises(common.ContractError):
        common.validate_request(req)


@pytest.mark.parametrize("action", ["RevokeApiKeys", "ListApiKeys", "GetTask", "ListTasks"])
def test_validate_rejects_poiesis_api_keys(action):
    """The Poiesis-only resource type poiesis_api_keys is not part of the profile."""
    req = _valid()
    req["context"]["tes"]["profile"] = "tes-authzen/2"
    req["action"] = {"name": action, "properties": {}}
    req["resource"] = {"type": "poiesis_api_keys", "id": "u"}
    with pytest.raises(common.ContractError):
        common.validate_request(req)


def test_validate_rejects_unknown_set():
    """Task set IDs other than own/all are rejected."""
    req = _valid()
    req["resource"] = {"type": "tes_task_set", "id": "group:x"}
    with pytest.raises(common.ContractError):
        common.validate_request(req)


@pytest.mark.parametrize("profile", ["tes-authzen/1", "tes-authzen/2"])
def test_validate_accepts_all_set_before_profile_3(profile):
    """Under /1 and /2, 'all' is in the vocabulary (the reference policy denies it)."""
    req = _valid()
    req["context"]["tes"]["profile"] = profile
    req["action"] = {"name": "ListTasks", "properties": {"view": "MINIMAL"}}
    req["resource"] = {"type": "tes_task_set", "id": "all"}
    common.validate_request(req)


@pytest.mark.parametrize("action", ["ListTasks", "CreateTask"])
def test_validate_rejects_all_set_in_profile_3(action):
    """Profile /3 removes tes_task_set:all from the vocabulary (spec section 13)."""
    req = _valid()
    req["context"]["tes"]["profile"] = "tes-authzen/3"
    req["action"] = {"name": action, "properties": {}}
    req["resource"] = {"type": "tes_task_set", "id": "all"}
    with pytest.raises(common.ContractError, match="unknown task set"):
        common.validate_request(req)


def test_openfga_mapping_always_passes_condition_parameters():
    """Review 2, finding 3: owner and subject ID are never missing."""
    req = _valid()
    out = openfga_shim.to_openfga(req, {"entitlements": "eduperson_entitlement"})
    assert out["subject"]["properties"] == {"id": "u", **NO_CLIENT, "entitlements": []}
    # No task projection: one empty image, which no allowlist prefix matches.
    assert out["resource"] == {"type": "tes_service", "id": "s", "properties": {"owner": "", "images": [""]}}
    assert out["subject"]["id"].startswith("h-")
    assert "context" not in out


def test_openfga_mapping_ignores_profile_2_properties():
    """The /2 subject and task properties never reach OpenFGA."""
    claims = {"eduperson_entitlement": ["urn:a"]}
    plain = _valid()
    plain["subject"]["properties"] = {"claims": claims}
    plain["resource"]["properties"] = {"owner": "u"}
    extended = _valid()
    extended["context"]["tes"]["profile"] = "tes-authzen/2"
    extended["subject"]["properties"] = {
        "claims": claims,
        "via": "apikey",
        "credential_id": "key-1",
        "key_age": 60,
        "snapshot_age": 60,
        "actor": {"iss": "https://iss", "sub": "proxy"},
    }
    extended["resource"]["properties"] = {"owner": "u", "groups": ["lab-alpha"]}
    claim_map = {"entitlements": "eduperson_entitlement"}
    out = openfga_shim.to_openfga(extended, claim_map)
    plain_out = openfga_shim.to_openfga(plain, claim_map)
    assert out["subject"]["properties"] == plain_out["subject"]["properties"]
    assert out["subject"]["properties"] == {"id": "u", **NO_CLIENT, "entitlements": ["urn:a"]}
    assert out["resource"] == plain_out["resource"]
    assert out["action"] == plain_out["action"]


def test_openfga_mapping_ignores_actor():
    """The shim ignores ``actor``: a delegated token maps like its subject (no ``delegated`` parameter)."""
    req = _valid()
    req["subject"]["properties"] = {"actor": {"iss": "https://iss", "sub": "proxy"}}
    assert openfga_shim.to_openfga(req, {})["subject"]["properties"] == {"id": "u", **NO_CLIENT}


def test_openfga_mapping_passes_service_client_identity():
    """``iss``, ``sub`` and ``client_id`` reach the ``listed_client`` condition; other types become ``""``."""
    req = _valid()
    req["subject"]["properties"] = {"iss": "https://iss", "sub": "c1", "client_id": "c1", "scope": ["openid"]}
    props = openfga_shim.to_openfga(req, {})["subject"]["properties"]
    assert props == {"id": "u", "iss": "https://iss", "sub": "c1", "client_id": "c1"}
    req["subject"]["properties"] = {"iss": ["https://iss"], "sub": 1, "client_id": None}
    assert openfga_shim.to_openfga(req, {})["subject"]["properties"] == {"id": "u", **NO_CLIENT}


def test_openfga_mapping_task_set_and_claims():
    """Task sets are service-scoped; images and claims are flattened."""
    req = _valid()
    req["subject"]["properties"] = {"claims": {"eduperson_entitlement": "urn:a"}}
    req["action"]["name"] = "CreateTask"
    req["resource"] = {
        "type": "tes_task_set",
        "id": "own",
        "properties": {"task": {"executors": [{"image": "i"}, {"x": 1}]}},
    }
    out = openfga_shim.to_openfga(req, {"entitlements": "eduperson_entitlement"})
    assert out["resource"]["id"] == "s/own"
    assert out["resource"]["properties"]["images"] == ["i", ""]
    assert out["subject"]["properties"]["entitlements"] == ["urn:a"]


def test_parse_claim_map():
    """FGA_CLAIMS parses into parameter-to-claim pairs."""
    assert openfga_shim.parse_claim_map("a=x, b=https://e.org/g") == {"a": "x", "b": "https://e.org/g"}
    with pytest.raises(ValueError):
        openfga_shim.parse_claim_map("bad")


def test_parse_claim_map_rejects_reserved_parameters():
    """Claims can't overwrite the shim's own subject parameters (``id``, ``iss``, ``sub``, ``client_id``)."""
    for param in ("id", "iss", "sub", "client_id"):
        with pytest.raises(ValueError):
            openfga_shim.parse_claim_map(f"{param}=x")
    assert openfga_shim.parse_claim_map("delegated=x") == {"delegated": "x"}


def _create(profile: str, owner: object = None) -> dict[str, Any]:
    req = _valid()
    req["context"]["tes"]["profile"] = profile
    req["action"] = {"name": "CreateTask", "properties": {}}
    props: dict[str, Any] = {"task": {"executors": [{"image": "docker.io/library/alpine"}]}}
    if owner is not None:
        props["owner"] = owner
    req["resource"] = {"type": "tes_task_set", "id": "own", "properties": props}
    return req


def test_validate_accepts_owner_on_create_in_profile_3() -> None:
    """Profile /3: CreateTask names the caller as owner (spec section 13)."""
    common.validate_request(_create("tes-authzen/3", owner="u"))


@pytest.mark.parametrize("owner", [None, "someone-else", "", 42])
def test_validate_rejects_create_without_the_caller_as_owner_in_profile_3(owner: object) -> None:
    """Profile /3: a CreateTask without the caller as owner is a contract error."""
    with pytest.raises(common.ContractError, match="owner"):
        common.validate_request(_create("tes-authzen/3", owner=owner))


@pytest.mark.parametrize("profile", ["tes-authzen/1", "tes-authzen/2"])
def test_validate_accepts_create_without_owner_before_profile_3(profile: str) -> None:
    """Profiles /1 and /2 have no owner on CreateTask."""
    common.validate_request(_create(profile))


VALID_REQUEST = {
    "subject": {"type": "user", "id": "u"},
    "action": {"name": "GetTask"},
    "resource": {"type": "tes_task", "id": "t1", "properties": {"owner": "u"}},
    "context": {"tes": {"profile": "tes-authzen/1", "service_id": "org.example.tes"}},
}
"""A request that passes contract validation; the handler tests need only its shape."""


@pytest.fixture
def shim() -> Iterator[tuple[str, int, list[dict[str, str]]]]:
    """Serve ``common.make_handler`` on a loopback port.

    Yields:
        The host, the port and the headers the decision function received.
    """
    forwarded: list[dict[str, str]] = []

    def decide(request: dict[str, Any], headers: dict[str, str]) -> bool:
        forwarded.append(headers)
        return True

    server = ThreadingHTTPServer(("127.0.0.1", 0), common.make_handler(decide, {}))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "127.0.0.1", server.server_address[1], forwarded
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _post_raw(host: str, port: int, request_id_line: bytes) -> tuple[bytes, list[bytes]]:
    """Send an evaluation request with a raw ``X-Request-ID`` header line.

    A raw socket is needed because ``http.client`` refuses folded or
    line-broken header values on the client side.

    Args:
        host: The shim's host.
        port: The shim's port.
        request_id_line: The raw header line(s), without the final CRLF;
            empty for no ``X-Request-ID`` header.

    Returns:
        The status line and the raw response header lines.
    """
    body = json.dumps(VALID_REQUEST).encode()
    head = b"POST /access/v1/evaluation HTTP/1.1\r\nHost: shim\r\nContent-Type: application/json\r\n"
    head += f"Content-Length: {len(body)}\r\nConnection: close\r\n".encode()
    if request_id_line:
        head += request_id_line + b"\r\n"
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall(head + b"\r\n" + body)
        response = b""
        while chunk := sock.recv(65536):
            response += chunk
    header_block = response.split(b"\r\n\r\n", 1)[0]
    status, *lines = header_block.split(b"\r\n")
    return status, lines


def _request_ids(lines: list[bytes]) -> list[bytes]:
    """Return the values of the ``X-Request-ID`` response headers.

    Args:
        lines: Raw response header lines.

    Returns:
        The header values, in order.
    """
    return [line.split(b":", 1)[1].strip() for line in lines if line.lower().startswith(b"x-request-id:")]


@pytest.mark.parametrize(
    "value",
    [
        "abc-123",
        "tes-authz.findings_2",
        "A" * common.REQUEST_ID_MAX_LENGTH,
        "123e4567-e89b-12d3-a456-426614174000",
    ],
)
def test_valid_request_id_accepts_short_tokens(value: str) -> None:
    """A short token of letters, digits, dot, underscore and hyphen is kept."""
    assert common.valid_request_id(value) == value


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "abc\r\nSet-Cookie: x=1",
        "abc\n",
        "abc\r",
        "first\r\n second",
        "with space",
        "colon:value",
        "A" * (common.REQUEST_ID_MAX_LENGTH + 1),
        "ünïcode",
        "١٢٣",
    ],
)
def test_valid_request_id_replaces_other_values(value: str | None) -> None:
    """Anything else (absent, empty, line breaks, other characters, too long) gets a fresh ID."""
    generated = common.valid_request_id(value)
    assert generated != value
    assert common.REQUEST_ID_PATTERN.fullmatch(generated)


@pytest.mark.parametrize("value", [" abc", "abc ", "\tabc\t"])
def test_valid_request_id_strips_surrounding_whitespace(value: str) -> None:
    """Spaces and tabs around a valid ID are not part of it (RFC 9110, section 5.5)."""
    assert common.valid_request_id(value) == "abc"


def test_valid_request_id_is_fresh_each_time() -> None:
    """Generated IDs differ between requests."""
    assert common.valid_request_id(None) != common.valid_request_id(None)


def test_shim_echoes_a_valid_request_id(shim: tuple[str, int, list[dict[str, str]]]) -> None:
    """A valid client ID is echoed and forwarded to the engine unchanged."""
    host, port, forwarded = shim
    status, lines = _post_raw(host, port, b"X-Request-ID: client-id-1")
    assert b" 200 " in status
    assert _request_ids(lines) == [b"client-id-1"]
    assert forwarded == [{"X-Request-ID": "client-id-1"}]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(b"X-Request-ID: first\r\n Set-Cookie: injected=1", id="folded"),
        pytest.param(b"X-Request-ID: first\r\n\tSet-Cookie: injected=1", id="folded-tab"),
        pytest.param(b"X-Request-ID: " + b"A" * (common.REQUEST_ID_MAX_LENGTH + 1), id="over-long"),
        pytest.param(b"X-Request-ID: has space", id="space"),
        pytest.param(b"", id="absent"),
    ],
)
def test_shim_replaces_an_invalid_request_id(shim: tuple[str, int, list[dict[str, str]]], line: bytes) -> None:
    """A folded, over-long, malformed or absent ID is replaced by one fresh, valid ID."""
    host, port, forwarded = shim
    status, lines = _post_raw(host, port, line)
    assert b" 200 " in status
    assert not any(raw.lower().startswith(b"set-cookie") for raw in lines)
    assert not any(raw[:1] in (b" ", b"\t") for raw in lines), "no folded response header"
    ids = _request_ids(lines)
    assert len(ids) == 1
    assert common.REQUEST_ID_PATTERN.fullmatch(ids[0].decode())
    assert b"first" not in ids[0] and b"has" not in ids[0]
    assert forwarded == [{"X-Request-ID": ids[0].decode()}]


def test_shim_replacement_ids_are_fresh_per_request(shim: tuple[str, int, list[dict[str, str]]]) -> None:
    """Each request with an invalid or missing ID gets its own replacement ID."""
    host, port, forwarded = shim
    ids = [_request_ids(_post_raw(host, port, line)[1])[0] for line in (b"X-Request-ID: has space", b"", b"")]
    assert len(set(ids)) == len(ids)
    assert [f["X-Request-ID"] for f in forwarded] == [i.decode() for i in ids]


@pytest.mark.parametrize("request_body", [None, [], "request"])
def test_validate_rejects_non_objects(request_body: Any) -> None:
    """A request that is not a JSON object is a contract error."""
    with pytest.raises(common.ContractError, match="not a JSON object"):
        common.validate_request(request_body)


def test_validate_rejects_lone_surrogates() -> None:
    """Strings that are not valid UTF-8 (lone surrogates) are a contract error."""
    request = json.loads(json.dumps(VALID_REQUEST))
    request["resource"]["id"] = "t\ud800"
    with pytest.raises(common.ContractError, match="UTF-8"):
        common.validate_request(request)


def _shim_url(shim: tuple[str, int, list[dict[str, str]]]) -> str:
    host, port, _ = shim
    return f"http://{host}:{port}"


@pytest.mark.parametrize(
    ("path", "status", "body"),
    [
        ("/.well-known/authzen-configuration", 200, {}),
        ("/health", 200, {"status": "ok"}),
        ("/other", 404, {"error": "not found"}),
    ],
)
def test_shim_get_endpoints(
    shim: tuple[str, int, list[dict[str, str]]], path: str, status: int, body: dict[str, Any]
) -> None:
    """The shim serves its metadata and health check, and 404 elsewhere."""
    assert http("GET", _shim_url(shim) + path) == (status, body)


def test_shim_post_to_another_path_is_404(shim: tuple[str, int, list[dict[str, str]]]) -> None:
    """Only the evaluation endpoint accepts POST."""
    assert http("POST", _shim_url(shim) + "/access/v1/evaluations", VALID_REQUEST)[0] == 404


def _raw_post(shim: tuple[str, int, list[dict[str, str]]], head: bytes, body: bytes = b"") -> bytes:
    """Send a raw evaluation request and return the status line.

    Args:
        shim: The shim fixture.
        head: The header lines after the request line, each ending in CRLF.
        body: The request body.

    Returns:
        The status line.
    """
    host, port, _ = shim
    request = b"POST /access/v1/evaluation HTTP/1.1\r\nHost: shim\r\nConnection: close\r\n" + head + b"\r\n" + body
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall(request)
        response = b""
        while chunk := sock.recv(65536):
            response += chunk
    return response.split(b"\r\n", 1)[0]


@pytest.mark.parametrize(
    ("head", "body", "status"),
    [
        (b"", b"", b"411"),
        (b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n", b"{}", b"411"),
        (b"Content-Length: x\r\n", b"", b"400"),
        (b"Content-Length: -1\r\n", b"", b"400"),
        (f"Content-Length: {common.MAX_BODY_BYTES + 1}\r\n".encode(), b"", b"400"),
        (b"Content-Length: 3\r\n", b"{x}", b"400"),
    ],
    ids=["no-length", "chunked", "bad-length", "negative-length", "too-long", "not-json"],
)
def test_shim_refuses_malformed_bodies(
    shim: tuple[str, int, list[dict[str, str]]], head: bytes, body: bytes, status: bytes
) -> None:
    """Bodies without a usable length, too long or not JSON are refused."""
    assert status in _raw_post(shim, head, body)


FORGED_LINE = "INFO:tes-authz-shim:decision=True action=CancelTask resource=tes_task:t2 request_id=x"
"""Text of a caller that looks like a line of the decision log."""


@pytest.mark.parametrize(
    ("resource_id", "logged"),
    [
        ("t1", '"t1"'),
        (f"t1\r\n{FORGED_LINE}", rf'"t1\r\n{FORGED_LINE}"'),
        ("t1\x85\u2028\x1b[2K", r'"t1\u0085\u2028\u001b[2K"'),
        ("t1 request_id=x", '"t1 request_id=x"'),
        ('t1" request_id=x', r'"t1\" request_id=x"'),
    ],
    ids=["plain", "line-break", "other-controls", "space", "quote"],
)
def test_shim_logs_a_decision_in_one_line(
    shim: tuple[str, int, list[dict[str, str]]], caplog: pytest.LogCaptureFixture, resource_id: str, logged: str
) -> None:
    """A caller's resource ID can't add or split lines of the decision log; quotes mark where it ends."""
    caplog.set_level(logging.INFO, logger="tes-authz-shim")
    request = {**VALID_REQUEST, "resource": {"type": "tes_task", "id": resource_id}}
    assert http("POST", _shim_url(shim) + "/access/v1/evaluation", request) == (200, {"decision": True})
    assert len(caplog.text.splitlines()) == 1
    assert caplog.messages[0].startswith(f"decision=True action=GetTask resource=tes_task:{logged} request_id=")


def test_shim_escapes_control_characters_in_the_access_log(
    shim: tuple[str, int, list[dict[str, str]]], caplog: pytest.LogCaptureFixture
) -> None:
    """A client's request line can't split the access log (level ``DEBUG``) either."""
    caplog.set_level(logging.DEBUG, logger="tes-authz-shim")
    host, port, _ = shim
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall(f"GET /\r{FORGED_LINE}\x0b HTTP/1.1\r\n\r\n".encode())
        while sock.recv(65536):
            pass
    assert rf'"GET /\r{FORGED_LINE}\x0b HTTP/1.1" 400 -' in caplog.messages
    assert len(caplog.text.splitlines()) == len(caplog.messages)


def test_shim_denies_contract_violations(shim: tuple[str, int, list[dict[str, str]]]) -> None:
    """A request that breaks the profile is a deny, not an error; the engine isn't asked."""
    _, _, forwarded = shim
    assert http("POST", _shim_url(shim) + "/access/v1/evaluation", {"subject": {}}) == (200, {"decision": False})
    assert forwarded == []


@pytest.mark.parametrize(
    ("error", "status", "body", "logged"),
    [
        (common.UpstreamError(f"down\n{FORGED_LINE}"), 502, {"error": "decision engine error"}, "engine error: down"),
        (RuntimeError(f"bug\n{FORGED_LINE}"), 500, {"error": "shim error"}, "RuntimeError: bug"),
    ],
)
def test_shim_maps_decision_errors(
    caplog: pytest.LogCaptureFixture, error: Exception, status: int, body: dict[str, str], logged: str
) -> None:
    """An engine failure is 502 (the TES fails closed); any other failure is 500. Each logs one line."""

    def decide(request: dict[str, Any], headers: dict[str, str]) -> bool:
        raise error

    server = ThreadingHTTPServer(("127.0.0.1", 0), common.make_handler(decide, {}))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/access/v1/evaluation"
        assert http("POST", url, VALID_REQUEST) == (status, body)
        assert rf"{logged}\n{FORGED_LINE}" in caplog.text
        assert len(caplog.text.splitlines()) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class _JsonServer(LoopbackServer):
    """A loopback server that answers every POST with a fixed status and body."""

    def __init__(self, status: int, body: bytes) -> None:
        """Start the server.

        Args:
            status: The status of every answer.
            body: The body of every answer.
        """

        class Handler(QuietHandler):
            def do_POST(self) -> None:  # noqa: N802 (http.server's name)
                self.rfile.read(min(int(self.headers["Content-Length"]), common.MAX_BODY_BYTES))
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        super().__init__(Handler)
        self.url = f"{self.base}/"


def test_post_json_returns_the_decoded_answer() -> None:
    """A 2xx JSON answer is decoded; extra headers are sent."""
    upstream = _JsonServer(200, b'{"result": true}')
    try:
        assert common.post_json(upstream.url, {}, 5, {"X-Request-ID": "r"}) == {"result": True}
    finally:
        upstream.close()


@pytest.mark.parametrize(
    ("status", "body", "message"),
    [(500, b"boom", "upstream status 500: boom"), (200, b"not json", "upstream failure")],
)
def test_post_json_raises_upstream_errors(status: int, body: bytes, message: str) -> None:
    """Non-2xx statuses and non-JSON bodies become ``UpstreamError``."""
    upstream = _JsonServer(status, body)
    try:
        with pytest.raises(common.UpstreamError, match=message):
            common.post_json(upstream.url, {}, 5)
    finally:
        upstream.close()


def test_post_json_raises_on_connection_errors() -> None:
    """A refused connection becomes ``UpstreamError``."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with pytest.raises(common.UpstreamError, match="upstream failure"):
        common.post_json(f"http://127.0.0.1:{port}/", {}, 5)


def test_serve_listens_on_all_interfaces(monkeypatch: pytest.MonkeyPatch) -> None:
    """``serve`` binds the given port on all interfaces and serves until stopped."""
    calls: list[Any] = []

    class FakeServer:
        def __init__(self, address: tuple[str, int], handler: type) -> None:
            calls.append(address)

        def serve_forever(self) -> None:
            calls.append("serving")

    monkeypatch.setattr(common, "ThreadingHTTPServer", FakeServer)
    common.serve(8080, lambda request, headers: True, {})
    assert calls == [("0.0.0.0", 8080), "serving"]

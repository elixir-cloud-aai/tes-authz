"""The OPA policy with unusual policy data.

An ``admins`` key, malformed or missing ``service_clients``, and empty or
non-string prefixes.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from ..helpers.prefixes import MALFORMED_PREFIXES, PREFIX_FIELDS, with_prefixes
from ..helpers.service_clients import LISTED_PAIR, MALFORMED_SERVICE_CLIENTS

ROOT = Path(__file__).resolve().parents[2]
POLICY = json.loads((ROOT / "service" / "reference-policy.json").read_text())
OPA = yaml.safe_load((ROOT / "docker-compose.yaml").read_text())["services"]["opa"]["image"]
"""The OPA image of ``docker-compose.yaml``."""

pytestmark = [
    pytest.mark.services,
    pytest.mark.skipif(shutil.which("docker") is None, reason="docker not available"),
]

OWN_TASK = {
    "subject": {"type": "user", "id": "u1"},
    "action": {"name": "GetTask", "properties": {"view": "MINIMAL"}},
    "resource": {"type": "tes_task", "id": "t1", "properties": {"owner": "u1", "state": "QUEUED", "tags": {}}},
    "context": {"tes": {"profile": "tes-authzen/3", "service_id": "tes-authz-test"}},
}


LISTED_CREATE = {
    "subject": {
        "type": "user",
        "id": "c1",
        "properties": {"iss": "https://iss.example.org/", "sub": "c1", "client_id": "c1", "claims": {}},
    },
    "action": {"name": "CreateTask", "properties": {}},
    "resource": {
        "type": "tes_task_set",
        "id": "own",
        "properties": {"owner": "c1", "task": {"executors": [{"image": "docker.io/library/alpine:3.20"}]}},
    },
    "context": {"tes": {"profile": "tes-authzen/3", "service_id": "tes-authz-test"}},
}
"""CreateTask by service client ``c1`` of ``https://iss.example.org/``."""

LISTED = [LISTED_PAIR]


def _create(entitlements: list[str]) -> dict:
    """Build a CreateTask request by user ``u1`` with the given entitlements.

    Args:
        entitlements: The values of the entitlement claim.

    Returns:
        The AuthZEN request, with an image that the reference data allows.
    """
    claims = {POLICY["entitlement_claim"]: entitlements}
    return {
        "subject": {"type": "user", "id": "u1", "properties": {"claims": claims}},
        "action": {"name": "CreateTask", "properties": {}},
        "resource": {
            "type": "tes_task_set",
            "id": "own",
            "properties": {"owner": "u1", "task": {"executors": [{"image": "docker.io/library/alpine:3.20"}]}},
        },
        "context": {"tes": {"profile": "tes-authzen/3", "service_id": "tes-authz-test"}},
    }


MEMBER_CREATE = _create([POLICY["members"]["prefixes"][0] + "sub"])
"""CreateTask by a member through a prefix of the reference policy data."""

NON_MEMBER_CREATE = _create(["urn:other:group"])
"""CreateTask by a caller without the entitlement."""


def _allow(data: dict, tmp_path: Path, request: dict = OWN_TASK) -> bool:
    """Evaluate ``data.tes.authz.allow`` for a request with the given policy data.

    Args:
        data: The policy data (``data.tes_authz``).
        tmp_path: A directory for the data and input files.
        request: The AuthZEN request (default ``OWN_TASK``).

    Returns:
        The decision.
    """
    (tmp_path / "data.json").write_text(json.dumps({"tes_authz": data}))
    (tmp_path / "input.json").write_text(json.dumps(request))
    result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{ROOT / 'service' / 'policy'}:/policy:ro",
            "-v",
            f"{tmp_path}:/in:ro",
            OPA,
            "eval",
            "--format=raw",
            "--data=/policy",
            "--data=/in/data.json",
            "--input=/in/input.json",
            "data.tes.authz.allow",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return bool(json.loads(result.stdout))


def test_leftover_admins_deny_everything(tmp_path):
    """An ``admins`` key in the data denies even an owner's own task (fail closed)."""
    tmp_path.chmod(0o755)
    assert _allow(POLICY, tmp_path) is True
    assert _allow({**POLICY, "admins": {"values": ["urn:a"], "prefixes": []}}, tmp_path) is False


def test_service_clients_are_optional(tmp_path):
    """Without ``service_clients`` nobody is a listed client, and everything else decides as before."""
    tmp_path.chmod(0o755)
    without = {k: v for k, v in POLICY.items() if k != "service_clients"}
    assert _allow(without, tmp_path) is True
    assert _allow(without, tmp_path, LISTED_CREATE) is False
    assert _allow({**POLICY, "service_clients": []}, tmp_path) is True
    assert _allow({**POLICY, "service_clients": []}, tmp_path, LISTED_CREATE) is False
    assert _allow({**POLICY, "service_clients": LISTED}, tmp_path, LISTED_CREATE) is True


@pytest.mark.parametrize("clients", MALFORMED_SERVICE_CLIENTS.values(), ids=MALFORMED_SERVICE_CLIENTS.keys())
def test_malformed_service_clients_deny_everything(tmp_path, clients):
    """A malformed ``service_clients`` list denies every request, as the OpenFGA setup job refuses it."""
    tmp_path.chmod(0o755)
    data = {**POLICY, "service_clients": clients}
    assert _allow(data, tmp_path) is False
    assert _allow(data, tmp_path, LISTED_CREATE) is False


@pytest.mark.parametrize("field", PREFIX_FIELDS)
@pytest.mark.parametrize("prefixes", MALFORMED_PREFIXES.values(), ids=MALFORMED_PREFIXES.keys())
def test_malformed_prefixes_deny_everything(tmp_path, field, prefixes):
    """An empty or non-string prefix denies every request instead of matching everything (#28)."""
    tmp_path.chmod(0o755)
    data = with_prefixes(POLICY, field, prefixes)
    assert _allow(data, tmp_path) is False
    assert _allow(data, tmp_path, MEMBER_CREATE) is False
    assert _allow(data, tmp_path, NON_MEMBER_CREATE) is False


def test_prefixes_are_optional(tmp_path):
    """Without ``members.prefixes`` only exact values count; empty lists are fine too."""
    tmp_path.chmod(0o755)
    assert _allow(POLICY, tmp_path, MEMBER_CREATE) is True
    assert _allow(POLICY, tmp_path, NON_MEMBER_CREATE) is False
    without = {**POLICY, "members": {"values": POLICY["members"]["values"]}}
    for data in (without, with_prefixes(POLICY, "members.prefixes", [])):
        assert _allow(data, tmp_path) is True
        assert _allow(data, tmp_path, MEMBER_CREATE) is False
    assert _allow(with_prefixes(POLICY, "image_prefixes", []), tmp_path, MEMBER_CREATE) is True

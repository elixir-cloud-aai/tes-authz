"""Shared malformed prefix lists for the OPA policy, entry point and OpenFGA setup tests."""

from __future__ import annotations

from typing import Any

MALFORMED_PREFIXES: dict[str, Any] = {
    "empty": ["urn:x:", ""],
    "only-empty": [""],
    "number": ["urn:x:", 7],
    "null": ["urn:x:", None],
    "nested-list": [["urn:x:"]],
    "string": "urn:x:",
    "empty-string": "",
    "object": {"a": ""},
    "null-list": None,
}
"""Malformed values of ``members.prefixes`` and ``image_prefixes``.

An empty prefix matches every entitlement or image (``startswith``), and a
non-list could hide one (Rego iterates the values of an object). OPA denies
every request for any of them, the entry point of the image refuses to
start, and the OpenFGA setup job refuses them.
"""

PREFIX_FIELDS = ("members.prefixes", "image_prefixes")
"""The prefix lists of the policy data."""


def with_prefixes(policy: dict[str, Any], field: str, prefixes: Any) -> dict[str, Any]:
    """Return a copy of the policy data with one prefix list replaced.

    Args:
        policy: The policy data.
        field: One of ``PREFIX_FIELDS``.
        prefixes: The new value of the field.

    Returns:
        The changed copy; ``policy`` is left as it is.
    """
    if field == "members.prefixes":
        return {**policy, "members": {**policy["members"], "prefixes": prefixes}}
    return {**policy, field: prefixes}

"""Checks of the golden files themselves."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import common
import harness.golden as golden
from harness.golden import golden_dirs, load_cases

ROOT = Path(__file__).resolve().parents[3]


def test_generated_golden_files_are_up_to_date():
    """The committed golden files equal the generator output."""
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_golden.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout


def test_every_golden_case_has_an_expectation():
    """Every golden request has a reference-policy expectation."""
    missing = [c.name for c in load_cases() if "reference_policy" not in c.expect]
    assert not missing, f"no reference_policy expectation: {missing} (add them to harness/golden/expectations.json)"


def test_allowed_cases_follow_the_profile():
    """Every request the policy allows is a valid profile request."""
    for case in load_cases():
        if case.expect.get("reference_policy"):
            common.validate_request(case.request)


def test_allowed_cases_are_owner_only():
    """Owner only (spec section 3): no allowed case reaches another owner's task or a set other than ``own``."""
    for case in load_cases():
        if not case.expect.get("reference_policy"):
            continue
        resource, subject_id = case.request["resource"], case.request["subject"]["id"]
        if resource["type"] == "tes_task":
            owner = resource.get("properties", {}).get("owner")
            assert isinstance(owner, str) and owner and owner == subject_id, case.name
        else:
            assert resource["id"] == "own", case.name


def test_tes_recordings_are_read_by_default(monkeypatch):
    """The recordings in `harness/golden/<tes>/` are replayed without any setting."""
    monkeypatch.delenv("TES_AUTHZ_GOLDEN_DIRS", raising=False)
    dirs = golden_dirs()
    assert dirs[0] == ROOT / "harness" / "golden" / "requests"
    assert ROOT / "harness" / "golden" / "poiesis" in dirs
    assert ROOT / "harness" / "golden" / "hook" not in dirs
    names = {c.name for c in load_cases()}
    assert "harness/golden/poiesis/create" in names
    assert not any(name.startswith("harness/golden/hook") for name in names)


def test_golden_dirs_setting_adds_directories(monkeypatch, tmp_path):
    """`TES_AUTHZ_GOLDEN_DIRS` adds directories to the repository's own."""
    shutil.copy(ROOT / "harness" / "golden" / "poiesis" / "get-other.json", tmp_path / "extra.json")
    monkeypatch.setenv("TES_AUTHZ_GOLDEN_DIRS", f"{tmp_path}::{ROOT / 'harness' / 'golden' / 'poiesis'}")
    dirs = golden_dirs()
    assert dirs[-1] == tmp_path
    assert dirs.count(ROOT / "harness" / "golden" / "poiesis") == 1
    names = {c.name for c in load_cases()}
    assert "harness/golden/poiesis/create" in names
    assert f"{str(tmp_path.resolve()).lstrip('/')}/extra" in names


def test_golden_dirs_setting_accepts_relative_paths(monkeypatch, tmp_path):
    """Relative paths in `TES_AUTHZ_GOLDEN_DIRS` resolve against the current directory."""
    (tmp_path / "sub").mkdir()
    shutil.copy(ROOT / "harness" / "golden" / "poiesis" / "get-other.json", tmp_path / "sub" / "extra.json")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TES_AUTHZ_GOLDEN_DIRS", "./sub:sub")
    dirs = golden_dirs()
    assert [d for d in dirs if d.resolve() == (tmp_path / "sub").resolve()] == [Path("sub")]
    assert f"{str((tmp_path / 'sub').resolve()).lstrip('/')}/extra" in {c.name for c in load_cases()}


def test_golden_dirs_setting_rejects_missing_directories(monkeypatch, tmp_path):
    """A missing directory in `TES_AUTHZ_GOLDEN_DIRS` fails instead of shrinking the corpus."""
    missing = tmp_path / "missing"
    monkeypatch.setenv("TES_AUTHZ_GOLDEN_DIRS", str(missing))
    with pytest.raises(ValueError, match=f"no directory {re.escape(str(missing))}"):
        golden_dirs()


def test_external_recordings_load_without_golden_dir(monkeypatch, tmp_path):
    """Without a `harness/golden/` directory, the external recordings still load, hidden files skipped."""
    extra = tmp_path / "extra"
    (extra / ".hidden").mkdir(parents=True)
    shutil.copy(ROOT / "harness" / "golden" / "poiesis" / "get-other.json", extra / "case.json")
    shutil.copy(ROOT / "harness" / "golden" / "poiesis" / "get-other.json", extra / ".hidden" / "case.json")
    monkeypatch.setattr(golden, "GOLDEN_ROOT", tmp_path / "golden")
    monkeypatch.setattr(golden, "LOCAL_DIR", tmp_path / "golden" / "requests")
    monkeypatch.setenv("TES_AUTHZ_GOLDEN_DIRS", str(extra))
    assert golden_dirs() == [extra]
    label = str(extra.resolve()).lstrip("/")
    assert [c.name for c in load_cases()] == [f"{label}/case"]


@pytest.mark.parametrize("inside", [False, True])
def test_golden_dirs_setting_rejects_overlapping_directories(monkeypatch, tmp_path, inside):
    """A directory containing, or inside, one already read would read cases twice."""
    root = tmp_path / "golden"
    (root / "requests" / "sub").mkdir(parents=True)
    monkeypatch.setattr(golden, "GOLDEN_ROOT", root)
    monkeypatch.setattr(golden, "LOCAL_DIR", root / "requests")
    monkeypatch.setenv("TES_AUTHZ_GOLDEN_DIRS", str(root / "requests" / "sub" if inside else root))
    with pytest.raises(ValueError, match="read already"):
        golden_dirs()


def test_hidden_and_linked_non_recordings_are_skipped(monkeypatch, tmp_path):
    """Hidden directories, `__pycache__` and links to `hook/` under `harness/golden/` are no recordings."""
    root = tmp_path / "golden"
    for name in ("requests", "hook", "poiesis", ".ipynb_checkpoints", "__pycache__"):
        (root / name).mkdir(parents=True)
    os.symlink(root / "hook", root / "linked")
    monkeypatch.setattr(golden, "GOLDEN_ROOT", root)
    monkeypatch.setattr(golden, "LOCAL_DIR", root / "requests")
    monkeypatch.delenv("TES_AUTHZ_GOLDEN_DIRS", raising=False)
    assert golden.golden_dirs() == [root / "requests", root / "poiesis"]


def test_poiesis_url_stripping_matches_the_shared_cases():
    """Poiesis recorded exactly the shared URL stripping cases (spec §3.3)."""
    recorded = json.loads((ROOT / "harness" / "golden" / "poiesis" / "url-stripping.json").read_text())
    assert recorded == json.loads((ROOT / "harness" / "golden" / "url-stripping.json").read_text())


REQUEST = {"subject": {"type": "user", "id": "u"}, "action": {"name": "GetTask"}, "resource": {"id": "t"}}
"""A bare golden request (no ``request`` wrapper)."""


@pytest.fixture
def golden_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Point the golden module at an empty tree under ``tmp_path``.

    Returns:
        The golden root (``<tmp>/harness/golden``), with an empty ``requests/``.
    """
    root = tmp_path / "harness" / "golden"
    (root / "requests").mkdir(parents=True)
    monkeypatch.setattr(golden, "SERVICE_ROOT", tmp_path)
    monkeypatch.setattr(golden, "GOLDEN_ROOT", root)
    monkeypatch.setattr(golden, "LOCAL_DIR", root / "requests")
    monkeypatch.setattr(golden, "EXPECTATIONS", root / "expectations.json")
    monkeypatch.delenv("TES_AUTHZ_GOLDEN_DIRS", raising=False)
    return root


def test_bare_requests_and_sidecar_expectations_load(golden_root: Path) -> None:
    """Bare requests load; the sidecar fills expectations the file doesn't set; other JSON is skipped."""
    requests = golden_root / "requests"
    (requests / "bare.json").write_text(json.dumps(REQUEST))
    (requests / "wrapped.json").write_text(
        json.dumps({"request": REQUEST, "expect": {"a": {"decision": True}}, "case": 7, "description": "d"})
    )
    (requests / "list.json").write_text("[]")
    (requests / "other.json").write_text('{"not": "a request"}')
    (golden_root / "expectations.json").write_text(
        json.dumps(
            {"bare": {"a": {"decision": False}}, "wrapped": {"a": {"decision": False}, "b": {"decision": False}}}
        )
    )
    cases = load_cases()
    assert [(c.name, c.expect, c.case, c.description) for c in cases] == [
        ("bare", {"a": False}, "", ""),
        ("wrapped", {"a": True, "b": False}, "7", "d"),
    ]
    assert cases[0].request == REQUEST


@pytest.mark.parametrize("value", [True, {}, {"decision": "true"}])
def test_expectations_need_a_boolean_decision(golden_root: Path, value: Any) -> None:
    """An expectation without a boolean ``decision`` is refused."""
    (golden_root / "requests" / "case.json").write_text(json.dumps({"request": REQUEST, "expect": {"p": value}}))
    with pytest.raises(ValueError, match="needs a boolean 'decision'"):
        load_cases()


def test_duplicate_case_names_are_refused(golden_root: Path) -> None:
    """Two files that give the same case name are refused."""
    (golden_root / "rec").mkdir()
    (golden_root / "rec" / "x.json").write_text(json.dumps(REQUEST))
    local = golden_root / "requests" / "harness" / "golden" / "rec"
    local.mkdir(parents=True)
    (local / "x.json").write_text(json.dumps(REQUEST))
    with pytest.raises(ValueError, match="duplicate golden case 'harness/golden/rec/x'"):
        load_cases()


def test_instantiate_fills_and_drops_placeholders() -> None:
    """Placeholders take their fixture values; ``None`` drops the key; unknown ones stay."""
    template = {"a": "{{owner}}", "b": ["{{owner}}", 1, "{x}"], "c": "{{gone}}", "d": "{{unknown}}"}
    assert golden.instantiate(template, {"owner": "u1", "gone": None}) == {
        "a": "u1",
        "b": ["u1", 1, "{x}"],
        "d": "{{unknown}}",
    }
    assert template["a"] == "{{owner}}"


@pytest.mark.parametrize(
    ("expected", "actual", "differences"),
    [
        ({"a": 1, "b": [1, 2]}, {"a": 1, "b": [1, 2]}, []),
        ({"a": 1}, {}, ["$.a: missing"]),
        ({}, {"a": 1}, ["$.a: unexpected 1"]),
        ({"a": [1]}, {"a": [1, 2]}, ["$.a: length 2 != 1"]),
        ([1, {"x": 2}], [1, {"x": 3}], ["$[1].x: 3 != 2"]),
        ({"t": golden.MASK}, {"t": "anything"}, []),
        ("a", "b", ["$: 'b' != 'a'"]),
    ],
)
def test_diff(expected: Any, actual: Any, differences: list[str]) -> None:
    """The diff names missing, unexpected and different values by JSON path; masks match anything."""
    assert golden.diff(expected, actual) == differences

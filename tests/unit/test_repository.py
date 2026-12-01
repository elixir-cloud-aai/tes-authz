"""Checks of the repository's release and community setup."""

import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]

GITHUB_CONTRIBUTING_DIRS = (".", "docs", ".github")
"""Directories where GitHub picks up a contributing guide."""

CHECK_RELEASE = "elixir-cloud-aai/.github/actions/check-release@"
"""The shared action that checks the release tag and commit."""

CODECOV_ACTION = "codecov/codecov-action@"
"""The action that uploads the coverage report to Codecov."""

UPLOAD_IF = "${{ !cancelled() && hashFiles('coverage.xml') != '' }}"
"""When CI uploads the coverage: whenever `make coverage` wrote the report."""

FAIL_IF_ERROR = "${{ github.event_name == 'push' && github.repository_owner == 'elixir-cloud-aai' }}"
"""When an upload error fails CI: only on pushes in the organisation's repository."""


def test_check_release_keeps_its_default_branch() -> None:
    """The release workflow accepts only commits on `main` (check-release's default).

    The organisation's branch policy is `dev` + `main`: `main` points to the
    latest release and is fast-forwarded before tagging, so the `branch`
    input of `check-release` keeps its default.
    """
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text())
    steps = [
        step
        for job in workflow["jobs"].values()
        for step in job.get("steps", [])
        if step.get("uses", "").startswith(CHECK_RELEASE)
    ]
    assert steps, "release.yml runs the shared check-release action"
    for step in steps:
        assert "branch" not in step.get("with", {}), "don't override check-release's branch (default: main)"


def test_no_contributing_guide_overrides_the_organisations() -> None:
    """GitHub shows the organisation's contributing guide, not a page of this repository.

    GitHub takes `CONTRIBUTING.md` (any case, also `.txt` or without
    extension) from the root, `docs/` or `.github/` as the repository's
    guide, which would override the organisation's.
    """
    found = [
        path.relative_to(ROOT).as_posix()
        for directory in GITHUB_CONTRIBUTING_DIRS
        for path in (ROOT / directory).iterdir()
        if path.is_file() and path.name.lower().split(".")[0] == "contributing"
    ]
    assert not found, f"move {found} out of the way (e.g. docs/contributing/index.md)"


def test_ci_uploads_unit_test_coverage_fork_safe() -> None:
    """CI's `test` job measures coverage and uploads it to Codecov, failing only upstream.

    Forks and Dependabot get no Codecov token, so an upload error may fail
    the run only on pushes in the organisation's repository. A guard against
    dropping the upload or its fork-safety condition, not a test of Codecov.
    """
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    steps = workflow["jobs"]["test"]["steps"]
    uploads = [step for step in steps if step.get("uses", "").startswith(CODECOV_ACTION)]
    assert len(uploads) == 1, "the test job uploads the coverage once"
    # Also when the coverage is below `fail_under`, so that Codecov shows it
    assert uploads[0]["if"] == UPLOAD_IF
    upload = uploads[0]["with"]
    assert upload["files"] == "./coverage.xml"
    assert upload["token"] == "${{ secrets.CODECOV_TOKEN }}"
    assert upload["fail_ci_if_error"] == FAIL_IF_ERROR
    assert any("make coverage" in step.get("run", "") for step in steps)


def test_codecov_targets_follow_fail_under() -> None:
    """Codecov's targets are the minimum coverage that `pyproject.toml` enforces."""
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    fail_under = pyproject["tool"]["coverage"]["report"]["fail_under"]
    codecov = yaml.safe_load((ROOT / "codecov.yml").read_text())
    for status in ("project", "patch"):
        assert codecov["coverage"]["status"][status]["default"]["target"] == f"{fail_under}%"


def test_coverage_measures_python_subprocesses() -> None:
    """Coverage follows the Python processes that the unit tests start (e.g. `service/opa_service.py`)."""
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert "subprocess" in pyproject["tool"]["coverage"]["run"]["patch"]
    makefile = (ROOT / "Makefile").read_text()
    recipe = makefile.split("\ncoverage:\n", 1)[1].split("\n\n", 1)[0]
    # Combined before reporting; the XML is written before the threshold
    # check, so that CI uploads it also below `fail_under`
    commands = [line.strip() for line in recipe.splitlines()]
    assert commands.index("uv run coverage combine") < commands.index("uv run coverage xml --fail-under=0")
    assert commands.index("uv run coverage xml --fail-under=0") < commands.index("uv run coverage report")

# Contributing

Contributions are welcome! See the organisation's [contributing
guide][contributing] and mind our [code of conduct][code-of-conduct].

- Branch from `dev` and open pull requests against it. Pull request titles
  follow [Conventional Commits](https://www.conventionalcommits.org/) and have
  at most 50 characters (checked in CI), as they become the commit messages of
  squash merges.
- Install the dependencies with `uv sync`, then the commit hooks with `uv run
  pre-commit install` (they run ruff, mypy and ast-grep from `.venv`, plus
  semgrep, gitleaks on the staged changes and actionlint). The hook
  environments live in `~/.cache/pre-commit`, outside the checkout.
- CI (the gate `CI passed` must pass) runs these checks; to run them all
  locally:

  ```sh
  uv lock --check                       # lock matches pyproject.toml
  make lint                             # ruff and mypy
  uv run pre-commit run --all-files     # all hooks on all files (incl. the project rules below)
  uv run pre-commit run --all-files --hook-stage manual gitleaks-all  # secrets in the whole checkout
  make unit                             # tests without containers
  make coverage                         # the same under coverage, with the report and coverage.xml (fails below 100%)
  make test                             # everything, with the services (needs Docker; pulls the images of docker-compose.yaml)
  make kubernetes                       # deployment/ on the current kubectl context (needs a disposable cluster, e.g. kind)
  make image                            # build the image of Dockerfile and test a container of it (needs Docker)
  uv run --isolated --only-group docs mkdocs build --strict  # these docs (leaves .venv as is); fails on warnings
  ```

- The tests without containers cover all Python code (`service/`,
  `harness/`, `scripts/`) completely; `make coverage` and CI fail below 100%.
  New code comes with its tests. Code that drives external processes (the
  TES adapters, the Kubernetes probe) is tested against fakes of their
  commands (`tests/helpers/fake_commands.py`) and loopback servers
  (`tests/helpers/loopback.py`); only a line that can't be reached is
  excluded, with a comment saying why. "Without containers" means every test
  not marked `services`: the in-process tests in `tests/integration/` run in
  `make unit` and `make coverage` too and count towards the 100%.
- Documentation lives in `docs/` (MkDocs Material, `mkdocs.yml`), published
  on Read the Docs from `.readthedocs.yaml`. Changes to behaviour,
  configuration or the workflow update the docs in the same pull request.

## Releases

A release publishes the [container image](../image.md) (OPA, the front and the
policy of the tagged commit) and creates the GitHub release; the
specification and the rest of the tooling are versioned with it. Releases
are pre-releases until 1.0.0.

Features and fixes are merged into `dev`, the default branch. Branch `main`
only ever moves forward to commits of `dev` that are released, and the
release workflow (`.github/workflows/release.yml`) fails unless the tagged
commit is on `main`. Until the first release, the repository has no `main`:
the first `git push origin <sha>:refs/heads/main` below creates it (a bare
`<sha>:main` can't create a branch), and every later one fast-forwards it.

1. A release-prep pull request sets the version in `pyproject.toml` and the
   version and `date-released` in `CITATION.cff` (which Zenodo archives with
   each release), and adds the curated notes `docs/releases/<version>.md`
   (in the organisation's format; add them to the `nav` of `mkdocs.yml`, or
   the strict docs build fails). Each version, also each pre-release, needs
   its own such change. From then on, until the version is tagged, CI's
   "Release readiness" job checks what the release workflow will check
   before anything is published: the notes (present, no `TODO`, the
   organisation's format) and that every action of `elixir-cloud-aai/.github`
   is pinned to the commit of the release its comment names
   (`python scripts/check_action_pins.py`). Its findings, also checks it
   can't run (e.g. an unreachable tag or checker), are warnings on pull
   requests and in forks and fail CI on pushes to `dev`, which the release
   requires to pass. Once the version is tagged, the job checks only the tagged
   commit and skips later ones.
2. Once it is merged and CI passed for the push of its merge commit `<sha>`
   to `dev`, a maintainer releases version `X.Y.Z` from it in a new
   worktree (so that the checkout, which may have changes of its own, stays
   as it is), stopping at the first error and removing the worktree in any
   case (POSIX shell, e.g. Bash or Zsh):

    ```sh
    git fetch origin &&
    git worktree add --detach ../tes-authz-release <sha> &&
    (
      cd ../tes-authz-release &&
      git push origin <sha>:refs/heads/main &&  # fails unless it is a fast-forward
      git tag -s vX.Y.Z <sha> -m "vX.Y.Z" &&
      git push origin vX.Y.Z
    )
    git worktree remove ../tes-authz-release
    ```

    If the push to `main` is rejected, nothing is tagged: `main` has commits
    that `<sha>` lacks, so release from a commit of `dev` that contains them.
    If only the push of the tag failed, push it again (`git push origin
    vX.Y.Z`) instead of repeating the steps: `git tag -s` refuses to replace
    the existing tag. The tag needs a signature that GitHub verified (a GPG
    or SSH key registered as a signing key with your GitHub account), or the
    workflow fails before anything is built.

3. The workflow checks the tag, the commit (on `main`, CI passed for its
   push to `dev`), the versions and the notes, then builds the image and
   pushes it by digest, scans it (Trivy; fixable critical and high findings
   fail the release, `.trivyignore.yaml` lists the accepted ones), signs it,
   attests it and tags it `<version>`, and creates the GitHub release.
   Pushing and tagging the image need approval in the `release`
   environment.

The image build installs the Debian updates available at that time (see
[OS packages](../image.md#os-packages)), so a build of an unchanged commit, in
CI or in a release, can fail when the Debian archive changes: if a package
index can't be fetched (re-run later) or if an update is kept back (the
build lists it; decide on the package in a pull request, or bump the
Python image's digest once upstream has rebuilt it).

Released images and tags don't change: if a release fails after the image
was tagged, release a new patch version. To test the workflow in a fork,
set the fork's repository variable `DOCKERHUB_ORG` to a Docker Hub
organisation of your own first (the image goes to `elixircloud`
otherwise).

## Project rules

Beyond ruff (including its bandit rules, `S`), [semgrep](https://semgrep.dev/)
and [ast-grep](https://ast-grep.github.io/) check hazards specific to this
code base. Both run as pre-commit hooks, so on commit and in CI (`Lint`).

| Tool | Rule | Flags | Where |
|---|---|---|---|
| semgrep | `urlopen-without-timeout` | `urllib.request.urlopen()`, openers of `build_opener()` and `http.client` connections without a timeout, or with a timeout of `None` (a hanging engine or issuer would block the caller instead of failing closed) | everywhere |
| semgrep | `request-body-unbounded` | `self.rfile.read()` of a request body without a preceding comparison of its length with a maximum, or guarded only by a comparison with a number (`if length > 0:`); negative lengths are left to review | everywhere |
| semgrep | `credentials-or-subject-logged` | the `Authorization` header, values named as tokens (`token`, `auth_token`, `jwt`, `bearer`, ...), or the subject of an AuthZEN request (ID and claims) reaching a log call, `print()`, `sys.stderr.write()` or a handler's `log_message()`/`log_error()`; `hash_id()` sanitises (`encode_id()` keeps plain IDs, so it doesn't) | everywhere |
| semgrep | `yaml-unsafe-load` | PyYAML's full and unsafe loaders (shared with FOCA and trs-filer) | everywhere |
| ast-grep | `shim-policy-decision` | comparisons, `match` cases and `startswith()`/`endswith()` tests with action names, resource types or task set IDs (as literals, or `ACTIONS`, `RESOURCE_TYPES`, `TASK_SET_IDS`): shims translate, the engines decide | `service/` except `common.py`, `harness/openfga/openfga_shim.py` |
| ast-grep | `fail-open-except` | `except` and `finally` blocks that allow: `return True` (also in a tuple), `True` assigned to or passed as `decision`, `allow`, `allowed` or `result` | `service/`, `harness/openfga/openfga_shim.py`, `harness/stub/`, `harness/tes/mock/`, `harness/oidc/issuer.py`, `harness/oidc/minijose.py` |
| ast-grep | `decision-truthiness` | an engine's `decision` or `result` (lookups, or `decision`, `result`, `allowed` variables) read with `bool()`, `if`/`elif`/`while`, a conditional expression, `== True`, `!= False`, `is not False`, `and` or `or`, or denied only for `== False`/`is False` (only a boolean `true` allows) | `service/`, `harness/openfga/openfga_shim.py`, `harness/tes/mock/` |
| ast-grep | `unverified-token-claims` | `decode_unverified()` (also imported under another name), `jwt.get_unverified_header()`, `jwt.decode()` with `verify_signature` or `verify` false, and PyJWT's decoders imported by name | everywhere except `harness/oidc/minijose.py` and tests |
| ast-grep | `root-logger-call` | messages logged with the root logger (`logging.info()`, `logging.root`, `getLogger()` without a name or with `"root"`, functions imported from `logging`) | everywhere |

The rules live in `.semgrep/tes-authz.yml` and `.ast-grep/rules/`
(`sgconfig.yml`), with their tests in `.semgrep/tes-authz.py` and
`.ast-grep/rule-tests/` (they contain findings on purpose, so the semgrep scan
and Sourcery skip them). Add a rule together with test cases that it must and
must not flag, and run them:

```sh
uv run pre-commit run semgrep-test --all-files   # semgrep rule tests
uv run ast-grep test --skip-snapshot-tests       # ast-grep rule tests
uv run ast-grep scan                             # the ast-grep rules on the code
```

Suppress a finding only if it is a false positive or can't be avoided, with
a comment that gives the reason: `# ast-grep-ignore: <rule>` on the line
before the finding, `# nosemgrep: <rule>` on its first line. The rules
are syntactic and catch the common forms; their notes in the rule files say
what they don't detect.

[code-of-conduct]: <https://github.com/elixir-cloud-aai/.github/blob/main/CODE_OF_CONDUCT.md>
[contributing]: <https://github.com/elixir-cloud-aai/.github/blob/main/CONTRIBUTING.md>

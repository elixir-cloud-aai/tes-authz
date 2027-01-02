# Testing

The tests are grouped by level, in `tests/`:

| Directory | Level | Needs |
|---|---|---|
| `tests/unit/` | unit tests, mirroring the sources: `service/` (the decision service), `harness/` (the conformance harness), and repository checks at the top | nothing |
| `tests/integration/` | the engines, shims and mock OIDC issuer (marker `services`); in-process tests of the mock issuer and of the mock TES's hook (no marker) | the Docker Compose services (`make up`) for the `services` tests; nothing for the in-process ones |
| `tests/conformance/` | hook conformance (layer 1) and smoke (layer 3), per TES adapter (marker `services`) | the services and the TESes of `TES_AUTHZ_TES` |
| `tests/e2e/` | the image (`make image`) and the Kubernetes deployment (`make kubernetes`, marker `kubernetes`) | a container of the image, or a cluster |

Shared fakes and test data (`fake_opa.py`, `fake_commands.py`, `loopback.py`, `prefixes.py`, `service_clients.py`) are in `tests/helpers/`, fixtures in `tests/conftest.py`. The markers select what runs: `make unit` runs every test that needs no services (`-m "not services"`), so it also runs the in-process tests of `tests/integration/test_oidc_issuer.py` and `tests/integration/test_mock_tes.py` and the static checks of the Dockerfile and the manifest in `tests/e2e/`, and skips the end-to-end replays without a container or cluster. `make test` runs all of them against the services; `make image` and `make kubernetes` run the end-to-end tests.

Coverage is measured for the tests of `make unit`: `make coverage` runs them under [coverage.py](https://coverage.readthedocs.io/) (branch coverage of `service/`, `harness/` and `scripts/`, also in the Python processes the tests start, such as the decision service; settings in `pyproject.toml`), writes `coverage.xml` and prints the report; it fails below `fail_under`, 100%. Only lines that can't be reached are excluded, with a comment saying why; the `if __name__ == "__main__":` blocks are excluded as a whole, as they only call `main()`, which the tests call directly. Code that drives external processes (the TES adapters, the Kubernetes probe) is tested against fakes of their commands (`tests/helpers/fake_commands.py`) and loopback servers (`tests/helpers/loopback.py`). CI's `test` job ("Test") runs it and uploads `coverage.xml` to [Codecov](https://app.codecov.io/gh/elixir-cloud-aai/tes-authz), whose targets (`codecov.yml`) follow `fail_under`.

| Layer (spec [§8.1](specification.md#81-layers)) | File | What | Phase-1 result |
|---|---|---|---|
| unit | `tests/unit/service/test_common.py` | URL stripping (36 golden rows of the rule of spec [§3.3](specification.md#33-resources), steps 0 to 6 with 2b and 4b), prefix expansion vs `startswith`, validation of the three profiles (`all` only before `/3`, the caller as owner on `/3` `CreateTask`), OpenFGA mapping and setup (no `admins`, owner-only tuples, the `service_client` tuple, malformed `service_clients` refused; `iss`, `sub` and `client_id` always passed, the self-check covering a non-member create by a client that is never listed) | 101 pass |
| golden | `tests/unit/harness/test_golden.py` | golden files match the generator, every case has an expectation, allowed cases follow the profile and are owner only, which directories the harness reads (defaults, `TES_AUTHZ_GOLDEN_DIRS`, skipped and rejected directories), Poiesis's URL stripping cases equal `harness/golden/url-stripping.json` | 13 pass |
| mock TES settings | `tests/unit/harness/test_mock_settings.py` | the mock TES's startup checks for `authz.operations` and `authz.failure.*` (spec case 30) and the parsing of the list scope (§3.5), the logged fallback when failing open, tasks without an owner counted as missing, without services | 35 pass |
| 2: engine conformance | `tests/integration/test_engines.py` | 137 golden requests (131 generated + 6 recorded by Poiesis in `harness/golden/poiesis/`) × {OPA via front, OPA Data API, OpenFGA via shim} | 411 pass |
| findings | `tests/integration/test_findings.py`, `test_openfga_model.py`, `test_opa_policy.py` | engine behaviours the spec marked unverified (below), shim hardening, OPA denying everything with leftover `admins` data or a malformed `service_clients` list, and deciding as before without `service_clients`; OpenFGA refusing control characters in tuple context (F12) | 46 pass |
| 1: hook conformance | `tests/conformance/test_hook.py` | spec cases 2, 4b, 5 (the claim rule gates CreateTask only), 5b, 5c, 5d, 5e, 7, 7b, 8, 9 (by default a foreign task is 404 even when the PDP allows it, and the PDP isn't asked), 10, 10b (also with only `cancel` or only `get` switched on), 11, 11b (switched on and down: 503 for own, missing and foreign IDs alike), 11c (cancel parity), 11d (also when the second call fails), 12 (default and switched on: a plain allow lists own tasks only; `all` never asked), 13, 14 (a switched-on deny is an empty list; by default nothing is asked), 15 (×5 failure kinds on create, plus get, cancel and list), 16, 17, 18, 19, 22, 25 (by default an outage stops only create), 26 (switched on, the PDP may widen), 27 (a call per requested ID), 28 (list scopes `own`, `all`, `none`, deny, ×3 malformed; page tokens bound to the scope), 29 (fail open per operation: owner rule, also for the 403/404 choice of a denied cancel), 31 (a client-credentials token sends `iss` and `sub` = `client_id` and owns its tasks, nothing beyond), and the exact request shape of [§3.7](specification.md#37-exact-request-shape), against the stub; userinfo cases 6b, 20 (×5: `sub` mismatch, 500, dropped connection, timeout, `application/jwt`) and 21 for adapters with the `userinfo` feature | 63 pass (mock TES) |
| 3: smoke | `tests/conformance/test_smoke.py` | TES × {OPA, OpenFGA}: allow, deny, foreign get and cancel 404, missing get and cancel 404, own list; owner only: create needs the entitlement, owners keep get, list and cancel after losing it | 4 pass (mock TES) |
| OIDC: issuer | `tests/integration/test_oidc_issuer.py`, `tests/unit/harness/test_oidc_jose.py` | the mock issuer itself (in-process, plus one check of the compose service): discovery per host name, JWKS, rotation and retirement, opaque tokens, userinfo modes and failures, control API validation; RS256 cross-checked with PyJWT + `cryptography` in both directions | 73 pass |
| mock TES hook in process | `tests/integration/test_mock_tes.py` | the mock TES's hook against an in-process mock issuer and recording stub, without containers: AuthN failures and key refetch, several issuers, the userinfo cache and its bound, userinfo failures, the CreateTask request, the claim rule, failed decisions, switched-on get, cancel and list with list scopes, failing open and closed, keyset paging and page tokens bound to the scope | 42 pass |
| TES adapters | `tests/unit/harness/test_tes_adapters.py` | the Funnel, TESK, TESP and mock TES adapters against fakes of `docker`, `kubectl`, `funnel` and TESP's Python, alone on `PATH`, and loopback servers: configuration mapping, start, wait, stop and failure handling | 33 pass |
| scripts | `tests/unit/test_scripts.py` | `gen_golden.py` write and check modes (stale and outdated files), `k8s_probe.py` against loopback servers | 9 pass |
| OIDC: mock TES AuthN | `tests/conformance/test_mock_oidc.py` | the mock TES refuses `alg: none`, unpublished keys, wrong audience, expired tokens, another issuer, forged `iss`, unknown `kid`, opaque tokens; accepts tokens after a rotation (JWKS refetch); stamps `<iss>\|<sub>` owners when pinned to both issuers; no or unreachable issuer, wrong userinfo content type, userinfo cache TTL, LRU size and token expiry | 14 pass |
| docs | `tests/unit/test_readthedocs.py` | Read the Docs installs the version of uv that `uv.lock` locks and reshims asdf in `pre_create_environment` so the `uv` executable is found | 3 pass |
| request bodies | `tests/unit/harness/test_request_bodies.py` | the stub and the mock TES answer 413 for bodies over 1 MiB and 400 for negative or non-numeric lengths, without reading them, and read bodies of exactly 1 MiB (the stub records them); the mock TES answers 411 for chunked bodies (in-process) | 16 pass |
| kubernetes | `tests/e2e/test_kubernetes.py`, `scripts/test-kubernetes.sh` | the manifest of `deployment/` (static, with the unit tests): images pinned by digest with the tags of `docker-compose.yaml`, OPA on loopback only, Service and NetworkPolicy, hardening, ConfigMap sources; deployed to kind (`make kubernetes`, CI job `kubernetes`): the 137 golden requests through a port forward, a labelled client reaches the Service, an unlabelled one doesn't, neither reaches OPA on the pod IP | 7 + 137 pass (kind v0.33.0; `make unit` and `make test` collect the 137 `kubernetes` cases and skip them) |
| stack | `tests/unit/harness/test_stack.py` | per-worktree project and port block: defaults, base and overrides, project name check, the exports script, compose uses every port variable | 9 pass |

The hook suites (layers 1 and 3) expect the hook of `tes-authzen/3` (spec §3, §4.1, §5, §13): by default only `CreateTask` asks, with the caller as owner; switched-on operations (`HookConfig.operations`) ask for every ID and take the list scope from the answer; failure modes per operation (`HookConfig.failure`); no `all` request; the claim rule on `CreateTask` only. The phase-2 adapters (`TES_AUTHZ_TES=funnel`, `tesk`, `tesp`) run hooks built against the earlier contract and ignore `HookConfig.operations` and `failure`, so they fail these cases until their hooks are updated; the counts here are for the mock TES.

Total: 1123 passed and 274 skipped (`make test`, 2027-01-02, OPA 1.23.3, OpenFGA v1.23.1; the skipped ones are the 137 `kubernetes` cases, which `make kubernetes` runs, and the 137 golden replays of `tests/e2e/test_image.py`, which `make image` runs). The rules of semgrep and ast-grep have tests of their own, run by pre-commit (see [Contributing](contributing/index.md#project-rules)).

The golden requests cover spec cases 3, 4, 4b, 5, 5d, 6, 7, 9–14, 17, 27, 28 and 31, plus contract checks: missing or unknown profile (`tes-authzen/4`), unknown service, wrong subject type, unknown set or action. Profile `tes-authzen/2` (spec §12): create, get, list as member and admin, with the new subject properties (`via`, an API key with `credential_id`, `key_age` and `snapshot_age`, a delegated token's `actor`) and task `groups`, decided as under `/1` (a delegated token has its subject's powers; `actor: null` too); `poiesis_api_keys` is denied, with Poiesis's actions and with a TES action. Owner only (spec §3, §7): an admin entitlement reaches no foreign or ownerless task and no `all` list, under every profile; owners without a current entitlement keep get, cancel and their own list; profile `tes-authzen/3` (§13): create with the caller as owner, get, cancel and own list allowed (also without a current entitlement, for switched-on reads), a missing task (`properties: {}`) and a foreign one denied, `all` and a create without the caller as owner denied as contract errors. They also cover legacy tasks without an owner, issuer-qualified (`<iss>|<sub>`) and 600-character subject IDs, and task IDs containing `:#@`. Realistic sizes: 1024 entitlements with the match last, 1023 non-matching ones, 1024 executors (all allowed, or the last denied). Malformed projections (executors as object, string or null; entries without image; no task) are denied when an image allowlist is set. Service clients (case 31): a client listed in `service_clients` creates (under `/1`, `/3`, with an `<iss>|<sub>` owner, and as the subject of a delegated token) and gets, cancels and lists only its own tasks; denied are an unlisted client, another issuer, an issuer without its trailing `/`, a client ID in another case, a user token issued to the listed client (`sub` ≠ `client_id`), a missing `client_id` or `iss`, a `client_id` of the wrong type, a denied image, another owner on `/3`, the `all` set and an unknown service.

## Where golden requests come from

The harness reads golden requests from three places:

- `harness/golden/requests/`: `scripts/gen_golden.py` writes the spec's conformance cases there (`make golden`).
- `harness/golden/<tes>/`: requests a TES recorded in its own hook tests, every subdirectory of `harness/golden/` except `requests/`, `hook/`, `__pycache__/` and hidden ones (a new non-TES directory under `harness/golden/` must be added to `NOT_RECORDINGS` in `harness/golden/__init__.py`). The Poiesis hook tests recorded 6 requests (profile `tes-authzen/2`) and the URL stripping cases in `harness/golden/poiesis/` (see its `README.md`); they're replayed too, and agree with both engines.
- `TES_AUTHZ_GOLDEN_DIRS`: more directories (`:`-separated) with recordings kept outside this repository, read in addition to the two above (it no longer replaces them). Relative paths are relative to the current directory. A directory that does not exist is an error, so a typo can't shrink the corpus unnoticed, as is one that contains, or lies inside, a directory already read (such as `harness/golden/` itself) is an error. To replay fresh recordings of a TES that has a `harness/golden/<tes>/` directory here, update that directory rather than adding the fresh copy, which would be replayed next to the committed one.

The Poiesis recordings use Poiesis's service ID `org.ga4gh.poiesis`, which is therefore in the policy's `services`. The harness accepts two formats:

- the wrapper `{"name", "case", "description", "request", "expect": {"reference_policy": {"decision": bool}}}`;
- a bare AuthZEN request, whose expectation goes into `harness/golden/expectations.json` under `{"<label>/<file stem>": {"reference_policy": {"decision": bool}}}`, where the label is the directory relative to the repository root (e.g. `harness/golden/poiesis`), or its absolute path without the leading `/` for a directory outside the repository. A non-boolean `decision` or two files with the same name fail loading.

`test_every_golden_case_has_an_expectation` fails for files without one, so a new golden request can't go unchecked. Hook-side golden files (`harness/golden/hook/`) use placeholders such as `{{subject_id}}`, `{{iss}}` and `{{client_id}}`, which each TES adapter fills in.

## One stack per worktree

Each worktree can run its own stack next to the others. Two variables, read by `make`, `scripts/test.sh`, compose and the harness (`harness/stack.py`), select it:

| Variable | Default (main checkout) | Effect |
|---|---|---|
| `TES_AUTHZ_PROJECT` | `tes-authz` | compose project, container names `<project>-opa`, `<project>-oidc`, …, network `<project>_default` |
| `TES_AUTHZ_PORT_BASE` | `18080` | host ports: OpenFGA base+0, OPA +101, OPA front +110, OpenFGA shim +111, stub +112, OIDC +113 (so the defaults are 18080, 18181, 18190–18193) |

`TES_AUTHZ_<NAME>_PORT` (e.g. `TES_AUTHZ_OIDC_PORT`) still moves a single port. Keep port bases at least 200 apart. Export both variables in the shell that runs `make` and pytest, so that `make test`, `make up`/`make down` and a direct `pytest` all address the same stack. `make down` and the cleanup in `make test` remove only that project's containers. Never run `make test`, `make up` or `make down` in another worktree without these variables: the defaults address the main checkout's stack.

For example, with port bases 200 apart (`TES_AUTHZ_PORT_BASE` → OpenFGA, OPA, OPA front, OpenFGA shim, stub, OIDC):

| `TES_AUTHZ_PROJECT` | `TES_AUTHZ_PORT_BASE` | OpenFGA | OPA | OPA front | OpenFGA shim | stub | OIDC |
|---|---|---|---|---|---|---|---|
| `tes-authz` (default) | `18080` (default) | 18080 | 18181 | 18190 | 18191 | 18192 | 18193 |
| `tes-authz-tesk` | `18500` | 18500 | 18601 | 18610 | 18611 | 18612 | 18613 |
| `tes-authz-funnel` | `18700` | 18700 | 18801 | 18810 | 18811 | 18812 | 18813 |
| `tes-authz-tesp` | `18900` | 18900 | 19001 | 19010 | 19011 | 19012 | 19013 |

Bash:

```sh
export TES_AUTHZ_PROJECT=tes-authz-tesp TES_AUTHZ_PORT_BASE=18900
make test                      # or: make up / pytest … / make down
```

Fish:

```fish
set -x TES_AUTHZ_PROJECT tes-authz-tesp; set -x TES_AUTHZ_PORT_BASE 18900
make test
```

- A TES's own containers keep their `tes-authz-<tes>-*` names (e.g. `tes-authz-tesp-mongo`), and their host ports must stay outside the port blocks of all stacks. The blocks above leave out 18300–18499, as the TESP adapter's MongoDB uses 18303.
- Containerised TESes join `<project>_default` and reach the services by service name (`Engine.network_url`), and the issuer at `harness.oidc.NETWORK_BASE` (`http://<project>-oidc:8080`). Both follow the project automatically.
- Kind clusters attach the issuer with `docker network connect kind "$TES_AUTHZ_PROJECT-oidc"` (see [Adding a TES](adding-a-tes.md)).

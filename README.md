<!-- markdownlint-disable MD033 MD041 -- logo first; <picture> for dark mode -->
<a href="https://elixir-on.cloud/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo_elixir_on_cloud_night.png">
    <img src="docs/images/logo_elixir_on_cloud.png" alt="ELIXIR On-Cloud">
  </picture>
</a>
<!-- markdownlint-enable MD033 MD041 -->

# TES AuthZ

[![License][badge-license]][badge-url-license]
[![Build_status][badge-build-status]][badge-url-build-status]
[![Docs][badge-docs]][badge-url-docs]
[![Coverage][badge-coverage]][badge-url-coverage]
[![GitHub_tag][badge-github-tag]][badge-url-github-tag]
[![Docker_image][badge-docker]][badge-url-docker]
[![DOI][badge-doi]][badge-url-doi]

<!-- --8<-- [start:synopsis] -->
**`tes-authzen/1`** is a specification for authorizing requests to GA4GH Task
Execution Service (TES) implementations, brought to you by [ELIXIR
On-Cloud](https://elixir-on.cloud/): a TES asks an external decision service,
over [AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0.html),
whether a caller may create, read, list or cancel tasks, so that access
policy lives in one place instead of in every TES. The TES keeps
authentication, an owner stamped on every task and a thin hook; by default it
asks the decision service only on create and serves only the caller's own
tasks, and operators can hand further operations to the decision service.
The specification is a **draft** (draft 3, accepted for implementation on
2026-11-16; [source](https://github.com/elixir-cloud-aai/tes-authz/blob/dev/spec/tes-authzen-1.md)),
with the extensions `tes-authzen/2` and `/3`. Around it, this repository holds
reference tooling: an OPA decision service with the reference policy,
shipped as a container image with a Kubernetes manifest, an OpenFGA decision
service, and a conformance harness that TES implementations plug into (mock
OIDC issuer, recording stub, golden requests). The tooling shows that the
specification works with real engines and TES implementations; read the
specification first.
<!-- --8<-- [end:synopsis] -->

**Read the [documentation][docs]** for the specification, the reference
policy and its configuration, the container image, the deployment with the
manifest in [`deployment/`][deployment], adding a TES or an engine, testing,
the findings and the release notes.

Between releases, each push to `dev` that passes CI publishes a signed
[development image][dev-images] (`dev`, `sha-<commit>`), for testing only.

## Quick start

<!-- --8<-- [start:quick-start] -->
With [Git](https://git-scm.com/book/en/v2/Getting-Started-Installing-Git),
[Docker](https://docs.docker.com/get-docker/) with the [Compose
plugin](https://docs.docker.com/compose/install/) (version 2),
[uv](https://docs.astral.sh/uv/), Python 3, `make`, `curl` and
[jq](https://jqlang.org/) installed, clone the repository and start the decision services, the stub and
the mock OIDC issuer:

```bash
git clone https://github.com/elixir-cloud-aai/tes-authz.git
cd tes-authz
make up
```

The OPA decision service then answers AuthZEN evaluations at
`http://localhost:18190/access/v1/evaluation` (the OpenFGA one at port
18191); try it with one of the golden requests:

```bash
curl -s localhost:18190/access/v1/evaluation -d @<(jq .request harness/golden/requests/create-member-subgroup.json)
```

`make test` runs all checks and test suites against the services, and
`make down` stops and removes them. The services are a local test setup: the
engines' own APIs are published unauthenticated.
<!-- --8<-- [end:quick-start] -->

## Citation

<!-- --8<-- [start:citation] -->
If you use TES AuthZ, please cite it with its DOI
[10.5281/zenodo.24725457](https://doi.org/10.5281/zenodo.24725457), which
always resolves to the latest version on [Zenodo](https://zenodo.org/); the
Zenodo record lists the DOI of each version, too. The citation metadata is in
[`CITATION.cff`](https://github.com/elixir-cloud-aai/tes-authz/blob/dev/CITATION.cff):
on GitHub, "Cite this repository" in the sidebar of the repository formats it
as APA or BibTeX.
<!-- --8<-- [end:citation] -->

## Contributing

Contributions are welcome! See [Contributing][docs-contributing] in the
documentation and the organisation's [contributing guide][contributing], and
mind our [code of conduct][code-of-conduct].

[badge-build-status]: <https://github.com/elixir-cloud-aai/tes-authz/actions/workflows/ci.yml/badge.svg?branch=dev>
[badge-coverage]: <https://codecov.io/gh/elixir-cloud-aai/tes-authz/branch/dev/graph/badge.svg?branch=dev>
[badge-docker]: <https://img.shields.io/docker/v/elixircloud/tes-authz?sort=semver&label=image&color=C39BD3>
[badge-docs]: <https://img.shields.io/readthedocs/tes-authz>
[badge-doi]: <https://zenodo.org/badge/DOI/10.5281/zenodo.24725457.svg>
[badge-github-tag]: <https://img.shields.io/github/v/tag/elixir-cloud-aai/tes-authz?color=C39BD3>
[badge-license]: <https://img.shields.io/badge/license-Apache%202.0-blue.svg>
[badge-url-build-status]: <https://github.com/elixir-cloud-aai/tes-authz/actions/workflows/ci.yml?query=branch%3Adev>
[badge-url-coverage]: <https://codecov.io/gh/elixir-cloud-aai/tes-authz?branch=dev>
[badge-url-docker]: <https://hub.docker.com/r/elixircloud/tes-authz/tags>
[badge-url-docs]: <https://tes-authz.readthedocs.io/en/latest/>
[badge-url-doi]: <https://doi.org/10.5281/zenodo.24725457>
[badge-url-github-tag]: <https://github.com/elixir-cloud-aai/tes-authz/releases>
[badge-url-license]: <https://www.apache.org/licenses/LICENSE-2.0>
[code-of-conduct]: <https://github.com/elixir-cloud-aai/.github/blob/main/CODE_OF_CONDUCT.md>
[contributing]: <https://github.com/elixir-cloud-aai/.github/blob/main/CONTRIBUTING.md>
[deployment]: deployment/
[dev-images]: <https://tes-authz.readthedocs.io/en/latest/image/#development-images>
[docs]: <https://tes-authz.readthedocs.io/en/latest/>
[docs-contributing]: <https://tes-authz.readthedocs.io/en/latest/contributing/>

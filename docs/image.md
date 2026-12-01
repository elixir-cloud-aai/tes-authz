# Container image

The image `docker.io/elixircloud/tes-authz` is the OPA reference decision service in one container: OPA, the AuthZEN front (`service/opa_front.py`) and the reference policy (`service/policy/`) of the release it is built from. It holds no policy data and no settings: you mount your copy of the policy data and set the rest in the environment. It is meant to run next to a TES, e.g. as a sidecar of the TES API pod, or on its own, like the [Kubernetes manifest](operators.md#kubernetes).

Releases tag the image with the version (e.g. `0.1.0`, no `v`), sign it and attest its build provenance; nothing is tagged `latest`. The policy in an image is that of its release, so a new policy means a new image. To try the current state of `dev` between releases, use a [development image](#development-images), or build one from a checkout: `docker build -t tes-authz .`. The [release notes](releases/0.1.0.md) list what each release brings.

## Development images

Each push to `dev` whose tests and image scan pass publishes an image of that commit (the release readiness checks don't gate it), tagged `sha-<commit>` (the full commit SHA; set once and never moved, also on re-runs) and `dev` (moving: the newest published commit of `dev`), for testing the current head before a release, e.g. a TES chart with the decision service as a sidecar. Like release images, they are scanned before they are tagged, signed and attested (see [Verify an image](#verify-an-image)). They are unreleased: their policy and contract may change with the next commit, so don't run them in production, and pin a digest rather than the `dev` tag. Only a commit that is still the head of `dev` when its image is published moves `dev`; a newer commit moves it once its own run passes.

## What runs

The entry point (`service/opa_service.py`) checks that the policy data is a JSON object, starts OPA with the policy of the image and that data, waits until OPA is healthy, and then serves the front:

| Port | What | Reachable |
|---|---|---|
| 8080 (`TES_AUTHZ_PORT`) | AuthZEN front: `POST /access/v1/evaluation`, `GET /.well-known/authzen-configuration`, `GET /health` | on `TES_AUTHZ_HOST` (default all interfaces) |
| 8181 (`TES_AUTHZ_OPA_PORT`) | OPA's API, which answers only the front's decision query (`POST /v1/data/tes/authz/allow`, without query parameters such as `explain`, whose traces would show the data) and `GET /health`; everything else, such as changing or reading policy and data, gets `401` (OPA's `--authorization=basic` with `service/system/authz.rego`) | loopback only, which all containers of a pod share |

To look into the policy or the data of a running service, evaluate them with `opa eval` on your copy of the data and the policy of the release instead; OPA's API won't show them. (The [Kubernetes manifest](operators.md#kubernetes) and `docker-compose.yaml` run OPA without this API policy: there, OPA's loopback is not shared with a TES, and in compose its API is published for the tests on purpose.)

The front trusts its callers, as every decision service of the specification does: the claims in a request are those the TES took from a validated token. Only the TES may reach it: on loopback as a sidecar, or behind a NetworkPolicy as in the [Kubernetes manifest](operators.md#kubernetes).

If OPA exits, the service exits with status 1, so that the container is restarted. Unusable settings or policy data (also a prefix list with an empty or non-string prefix, see [the policy data](operators.md#kubernetes)), a taken port (of the front or of OPA) and a missing OPA make it exit with status 2. `SIGTERM` and `SIGINT` stop the front first, then OPA, with status 0. The process runs as `nobody` (65534:65534), writes nothing (the root file system can be read-only) and needs no capabilities. The image has no pip.

## Run it

```sh
version=<version>
cp service/reference-policy.json policy-data.json   # from the checkout of that version; edit your groups
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -v "$PWD/policy-data.json:/etc/tes-authz/data.json:ro" \
  "docker.io/elixircloud/tes-authz:$version"
curl -s http://127.0.0.1:8080/.well-known/authzen-configuration
```

The policy data follows the [reference policy](operators.md#reference-policy) of the same version: start from `service/reference-policy.json` of that release, not of another one.

## Settings

| Variable | Default | What |
|---|---|---|
| `TES_AUTHZ_DATA` | `/etc/tes-authz/data.json` | Policy data file (a JSON object), loaded as `data.tes_authz` whatever its name |
| `TES_AUTHZ_HOST` | `0.0.0.0` | Address of the front; `127.0.0.1` for a sidecar that only its own pod may reach |
| `TES_AUTHZ_PORT` | `8080` | Port of the front |
| `TES_AUTHZ_OPA_PORT` | `8181` | Loopback port of OPA; change it if the pod has another container on that port |
| `TES_AUTHZ_STARTUP_TIMEOUT` | `30` | Seconds to wait for OPA at start |
| `SHIM_BASE_URL` | `http://localhost:<port>` | Base URL advertised in `/.well-known/authzen-configuration`: the URL the TES uses |
| `SHIM_TIMEOUT` | `1.5` | Seconds the front waits for OPA per decision |
| `SHIM_MAX_BODY_BYTES` | `1048576` | Largest request body the front accepts |
| `SHIM_LOG_LEVEL` | `INFO` | Log level of the front |
| `TES_AUTHZ_POLICY` | `/opt/tes-authz/policy` | Policy directory; leave it, so that the image's policy is used |
| `TES_AUTHZ_SYSTEM_POLICY` | `/opt/tes-authz/system` | Policy of OPA's own API; leave it, so that OPA answers only the decision query and the health check |

The front's `OPA_URL` and `OPA_DECISION_PATH` are not used: the front always asks this OPA for `tes/authz/allow`.

## As a sidecar

In the pod of the TES API, the TES reaches the service on loopback, so no Service and no NetworkPolicy are needed for it. Containers of a pod share their ports: give the front a port that no other container of the pod uses (the TESK API listens on 8080, so the example uses 8090), and change `TES_AUTHZ_OPA_PORT` if another container uses 8181:

```yaml
- name: tes-authz
  image: docker.io/elixircloud/tes-authz:<version>@sha256:<digest>
  env:
    - name: TES_AUTHZ_HOST
      value: 127.0.0.1
    - name: TES_AUTHZ_PORT
      value: "8090"
    - name: SHIM_BASE_URL
      value: http://127.0.0.1:8090
  # The front listens on loopback, where kubelet's HTTP probes can't reach
  # it: probe the front and OPA from inside the container
  readinessProbe:
    exec:
      command:
        - python
        - -c
        - "import urllib.request as u; [u.urlopen(f'http://127.0.0.1:{p}/health', timeout=2) for p in (8090, 8181)]"
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: [ALL]}
  volumeMounts:
    - name: tes-authz-data   # a ConfigMap with key data.json
      mountPath: /etc/tes-authz
      readOnly: true
```

The TES fails closed (503) while the service isn't ready. The TES's decision service URL is then `http://127.0.0.1:8090/access/v1/evaluation`. A change of the policy data takes effect when the container restarts (restart the pod after changing the ConfigMap).

## OS packages

The image is built on a Python image pinned by digest, and the build installs the Debian updates available at that time, so an image has the fixes of OS packages even before the Python image is rebuilt with them. Rebuilds of the same commit may thus get newer OS packages. A release image is built once: pin the digest of its release, which the commands below verify. The build fails rather than leave updates out: if a package index can't be fetched, or if an update is kept back (e.g. as it would remove a package).

The [Kubernetes manifest](operators.md#kubernetes) runs the Python image as it is, without this upgrade: its OS packages are those of the digest it pins.

## Verify an image

Each release image is signed with Sigstore (keyless, by the release workflow) and has a GitHub build provenance attestation:

```sh
image=docker.io/elixircloud/tes-authz:<version>
cosign verify "$image" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/elixir-cloud-aai/tes-authz/\.github/workflows/release\.yml@refs/tags/v'
gh attestation verify "oci://$image" --repo elixir-cloud-aai/tes-authz
```

Pin the digest that these commands verified in your deployment.

A [development image](#development-images) is signed by CI instead, on a push to `dev`. As `dev` moves, resolve the tag to a digest first (with Docker's `buildx` and `jq`), then verify and pin that digest:

```sh
repo=docker.io/elixircloud/tes-authz
digest=$(docker buildx imagetools inspect "$repo:dev" --format '{{json .Manifest}}' | jq -r .digest)   # or :sha-<commit>
cosign verify "$repo@$digest" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/elixir-cloud-aai/tes-authz/.github/workflows/ci.yml@refs/heads/dev'
gh attestation verify "oci://$repo@$digest" --repo elixir-cloud-aai/tes-authz
```

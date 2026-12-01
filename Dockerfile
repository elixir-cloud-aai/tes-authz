# The OPA reference decision service of tes-authzen in one image: OPA (the
# static binary of the official image), the AuthZEN front
# (`service/opa_front.py`, `service/common.py`) and the reference policy
# (`service/policy/`) of the commit it is built from, started by
# `service/opa_service.py`. OPA listens on the container's loopback only and
# answers only the decision query and the health check
# (`service/system/authz.rego`); the front listens on port 8080. The
# policy DATA is not in the image: mount the operator's copy of
# `service/reference-policy.json` at `/etc/tes-authz/data.json` (or set
# `TES_AUTHZ_DATA`). See `docs/image.md`.
#
# The base images have the versions of `docker-compose.yaml` (which the tests
# check), pinned by index digest (`docker buildx imagetools inspect
# <image>`, first `Digest:`); bump the versions together with
# `docker-compose.yaml`. The digest of the Python image may be newer than the one
# in `deployment/tes-authz.yaml` (same tag, rebuilt with fixes).
# The OS packages are upgraded when the image is built (below), so an
# image may have newer packages than its Python image. Accepted scan
# findings are in `.trivyignore.yaml`.

FROM docker.io/openpolicyagent/opa:1.23.0-static@sha256:5eda3af02ff7b2c5f12bbf893a5bdebfde3adb8d6338e7fcf1f37d90b819e88d AS opa

FROM docker.io/library/python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# Install the Debian updates available at build time (e.g., from
# `trixie-security`), which the pinned Python image gets only once upstream
# rebuilds it and the digest above is bumped (e.g., libzstd1 for
# CVE-2026-124851 in 2026-11); rebuilds of the same commit may thus get
# newer OS packages (see `docs/image.md`). As in FOCA's `docker/Dockerfile`:
# the build fails if an index can't be fetched, which would otherwise leave
# the packages as they are, silently; updates that need new packages are
# installed, too (without recommended ones), instead of being kept back;
# configuration files modified in the base image keep their version, without
# a prompt; and the build fails if updates are still kept back (e.g., as
# they would remove packages, which needs a decision), listing them, instead
# of leaving them out silently, or if they can't be listed (the output of
# the simulation is kept first, as `sh` has no `pipefail`, so that a failing
# simulation is not taken for no updates)
RUN apt-get update --error-on=any && \
    DEBIAN_FRONTEND=noninteractive \
        apt-get upgrade -y --with-new-pkgs --no-install-recommends \
            -o Dpkg::Options::=--force-confdef \
            -o Dpkg::Options::=--force-confold && \
    simulation="$(apt-get -s dist-upgrade)" && \
    if printf '%s\n' "${simulation}" | grep '^Inst '; then \
        echo "Updates kept back (listed above), see Dockerfile" >&2; \
        exit 1; \
    fi && \
    rm -rf /var/lib/apt/lists/*

# The service is standard-library only: no installer in the image (pip
# would only widen what the image scan reports and what an attacker could
# use)
RUN python -m pip uninstall --yes --root-user-action=ignore pip \
    && ! python -c "import pip" 2>/dev/null

COPY --from=opa /opa /usr/local/bin/opa
COPY service/policy/ /opt/tes-authz/policy/
COPY service/system/ /opt/tes-authz/system/
COPY service/common.py service/opa_front.py service/opa_service.py /opt/tes-authz/

# The policy is checked when the image is built, so that an image never
# ships a policy that OPA would refuse at start
RUN opa check --strict /opt/tes-authz/policy /opt/tes-authz/system

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/tes-authz \
    TES_AUTHZ_POLICY=/opt/tes-authz/policy \
    TES_AUTHZ_SYSTEM_POLICY=/opt/tes-authz/system \
    TES_AUTHZ_DATA=/etc/tes-authz/data.json

WORKDIR /opt/tes-authz
# nobody, as in `docker-compose.yaml` and the Kubernetes manifest; numeric, so that
# `runAsNonRoot` can verify it
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["python", "/opt/tes-authz/opa_service.py"]

"""The adapters of the external TESes (Funnel, TESK, TESP), without the TESes.

The adapters drive processes and containers on the developer's machine. Here
fakes of their commands (``tests/helpers/fake_commands.py``), alone on
``PATH`` or named as the TES binary, and loopback servers stand in for them,
so that the configuration mapping, the process lifecycle and the failure
handling are tested without Funnel, TESK, TESP, Docker or Kubernetes.
"""

from __future__ import annotations

import json
import socket
import subprocess
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from harness.engines import ENGINES, STUB
from harness.oidc import AUDIENCE, CLIENT_ID
from harness.tes import HookConfig, Identity, RequiredClaim
from harness.tes.funnel import adapter as funnel
from harness.tes.mock import adapter as mock
from harness.tes.mock import server as mock_server
from harness.tes.tesk import adapter as tesk
from harness.tes.tesp import adapter as tesp

from ...helpers.fake_commands import SERVE, calls, install

ALICE = Identity("alice", {"scope": "openid"})
PROTES = Identity("protes", {"scope": "openid tes"}, client_credentials=True)
OTHER_CLIENT = Identity("other", {"scope": "openid"}, client_credentials=True)
RULE = RequiredClaim("groups", ("g1",), ("urn:p:",))


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class StatusServer:
    """A loopback server that answers every ``GET`` with one status."""

    def __init__(self, status: int, port: int = 0) -> None:
        """Start the server.

        Args:
            status: The status of every answer.
            port: The port (0 picks a free one).
        """

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                """Keep the test output quiet."""

            def do_GET(self) -> None:
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        """Stop the server."""
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


@pytest.fixture
def status_server() -> Iterator[Any]:
    """Start loopback servers with a given status; stop them after the test.

    Yields:
        A function from status (and optionally port) to a started ``StatusServer``.
    """
    servers: list[StatusServer] = []

    def start(status: int, port: int = 0) -> StatusServer:
        server = StatusServer(status, port)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


class FakeProcess:
    """A process stand-in for the waits and stops of the adapters."""

    def __init__(self, returncode: int | None = None, ignores_terminate: bool = False) -> None:
        """Create the process.

        Args:
            returncode: The exit status ``poll`` reports (``None``: running).
            ignores_terminate: Whether ``wait`` with a timeout times out.
        """
        self.returncode = returncode
        self.ignores_terminate = ignores_terminate
        self.calls: list[str] = []

    def poll(self) -> int | None:
        """Return the exit status, if any."""
        return self.returncode

    def terminate(self) -> None:
        """Record the termination."""
        self.calls.append("terminate")

    def kill(self) -> None:
        """Record the kill."""
        self.calls.append("kill")

    def wait(self, timeout: float | None = None) -> int:
        """Time out once if the process ignores ``SIGTERM``.

        Args:
            timeout: Seconds to wait.

        Returns:
            The exit status.

        Raises:
            subprocess.TimeoutExpired: If the process ignores ``SIGTERM``.
        """
        if timeout is not None and self.ignores_terminate:
            raise subprocess.TimeoutExpired("tes", timeout)
        return 0


class FakeOidc:
    """Records the tokens the adapters ask the mock issuer for."""

    def __init__(self) -> None:
        """Start with no calls."""
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def token_for(self, identity: Identity, **options: Any) -> str:
        """Record the call and return a token naming it.

        Args:
            identity: The identity.
            **options: The token options.

        Returns:
            A fake token.
        """
        self.calls.append((identity.sub, options))
        return f"token-{identity.sub}-{options.get('fmt', 'jwt')}"


@pytest.fixture
def fakes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Put an empty directory of fake commands alone on ``PATH``, with their log.

    Returns:
        The directory of the fakes.
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("FAKE_COMMANDS_LOG", str(tmp_path / "commands.jsonl"))
    return bin_dir


@pytest.mark.parametrize("module", [funnel, tesk, tesp])
def test_identity_mapping(module: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """Owner IDs and subject fixtures follow how each TES stamps owners."""
    adapter = module.ADAPTER
    owner = f"{module.ISSUER}|alice" if module is tesk else "alice"
    assert adapter.owner_id(ALICE) == owner
    fixtures = adapter.subject_fixtures(ALICE)
    assert fixtures["iss"] == module.ISSUER
    assert fixtures["client_id"] == (None if module is tesk else CLIENT_ID)
    assert adapter.subject_fixtures(PROTES)["client_id"] == "protes"


def test_funnel_and_tesp_mint_jwts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Funnel and TESP get JWTs from the mock issuer."""
    for module in (funnel, tesp):
        oidc = FakeOidc()
        monkeypatch.setattr(module, "OIDC", oidc)
        assert module.ADAPTER.token(ALICE) == "token-alice-jwt"
        assert oidc.calls == [("alice", {})]


def test_funnel_has_a_fixed_service_id() -> None:
    """Funnel reports its fixed service-info ID for the golden requests."""
    assert funnel.ADAPTER.subject_fixtures(ALICE)["service_id"] == "org.ga4gh.funnel"


# Funnel


def test_funnel_configuration_without_authz() -> None:
    """Without a decision service or claim rule, Funnel gets no AuthZ settings."""
    config = funnel.configuration(HookConfig(timeout=1.5, userinfo=True))
    server = config["Server"]
    assert server["Authz"] == {}
    assert server["OidcAuth"]["Timeout"] == "1.5s"
    assert server["OidcAuth"]["Userinfo"] == {"Enabled": True}
    assert server["OidcAuth"]["RequireAudience"] == AUDIENCE
    assert server["BasicAuth"] == [funnel.WORKER]


@pytest.mark.parametrize(("engine", "url"), [("stub", STUB.host_url), ("opa", ENGINES["opa"].host_url)])
def test_funnel_configuration_with_authz(engine: str, url: str) -> None:
    """The decision service and the claim rule map onto Funnel's ``Server.Authz``."""
    config = funnel.configuration(HookConfig(decision_service=engine, claims=("groups",), required_claim=RULE))
    assert config["Server"]["Authz"] == {
        "DecisionService": {"URL": url, "Timeout": "2.0s", "Claims": ["groups"]},
        "RequiredClaim": {"Name": "groups", "Values": ["g1"], "Prefixes": ["urn:p:"]},
    }


def test_funnel_start_and_stop(fakes: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Funnel starts from its binary with a fresh configuration, is waited for and stopped."""
    port = _free_port()
    binary = install(fakes, "funnel", SERVE)
    monkeypatch.setenv("FAKE_PORT", str(port))
    monkeypatch.setattr(funnel, "BINARY", str(binary))
    monkeypatch.setattr(funnel, "HTTP_PORT", port)
    monkeypatch.setattr(funnel, "STATE", tmp_path / "state")
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "stale").write_text("from an earlier run")
    adapter = funnel.Funnel()
    try:
        assert adapter.start(HookConfig()) == f"http://127.0.0.1:{port}/ga4gh/tes/v1"
        config_path = tmp_path / "state" / "funnel.config.yml"
        assert json.loads(config_path.read_text())["Server"]["HTTPPort"] == str(port)
        assert config_path.stat().st_mode & 0o777 == 0o600
        assert not (tmp_path / "state" / "stale").exists()
        assert calls(tmp_path / "commands.jsonl") == [[str(binary), "server", "run", "--config", str(config_path)]]
    finally:
        adapter.stop()
    assert adapter._process is None
    adapter.stop()


def test_funnel_stop_kills_a_process_that_ignores_sigterm() -> None:
    """Funnel is killed if it doesn't stop in time."""
    adapter = funnel.Funnel()
    process = FakeProcess(ignores_terminate=True)
    adapter._process = process  # type: ignore[assignment]
    adapter.stop()
    assert process.calls == ["terminate", "kill"]


def test_funnel_wait_fails_when_funnel_exits() -> None:
    """If Funnel exits during startup, the wait fails and names the log."""
    with pytest.raises(RuntimeError, match="Funnel exited with 3"):
        funnel._wait("http://127.0.0.1:1/", FakeProcess(returncode=3))  # type: ignore[arg-type]


def test_funnel_wait_times_out(status_server: Any) -> None:
    """Answers other than 200 don't count; the wait fails at the deadline."""
    server = status_server(204)
    with pytest.raises(RuntimeError, match="did not come up"):
        funnel._wait(f"http://127.0.0.1:{server.port}/", FakeProcess(), seconds=0.3)  # type: ignore[arg-type]


# TESK


@pytest.fixture
def tesk_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A TESK clone with a built jar and its service-info template.

    Returns:
        The clone directory.
    """
    clone = tmp_path / "tesk"
    (clone / "target").mkdir(parents=True)
    for name in ("tesk-1.0.jar", "tesk-1.1.jar", "tesk-1.1-plain.jar"):
        (clone / "target" / name).write_text("")
    resources = clone / "src" / "main" / "resources"
    resources.mkdir(parents=True)
    (resources / "service-info.yaml").write_text("id: 'tesk'\nname: TESK\n")
    monkeypatch.setattr(tesk, "TESK_DIR", clone)
    monkeypatch.setattr(tesk, "KUBECONFIG", tmp_path / "kubeconfig")
    return clone


DOCKER = """\
if sys.argv[1] == "inspect":
    print(os.environ.get("FAKE_DOCKER_RUNNING", "true"))
elif sys.argv[1] == "logs":
    print("TESK log line")
"""


def test_tesk_environment_without_authz() -> None:
    """The built-in model is TESK's claim rule on ``azp``; no decision service settings."""
    env = tesk.ADAPTER._environment(HookConfig(timeout=3))
    assert env["TESK_API_AUTHORISATION_CLAIM_VALUES"] == CLIENT_ID
    assert env["TESK_API_AUTH_OIDC_TIMEOUT"] == "3"
    assert env["TESK_API_AUTHORISATION_SERVICE_CLIENTS_CLIENT_IDS"] == "protes"
    assert not any(key.startswith(("TESK_API_AUTHZ_DECISION", "TESK_API_AUTHZ_REQUIRED")) for key in env)


def test_tesk_environment_with_authz() -> None:
    """Decision service, claim allowlist and claim rule map onto ``TESK_API_AUTHZ_*``."""
    env = tesk.ADAPTER._environment(
        HookConfig(decision_service="openfga", claims=("groups",), required_claim=RULE, timeout=1)
    )
    assert env["TESK_API_AUTHZ_DECISION_SERVICE_URL"] == ENGINES["openfga"].host_url
    assert env["TESK_API_AUTHZ_DECISION_SERVICE_TIMEOUT"] == "1"
    assert env["TESK_API_AUTHZ_DECISION_SERVICE_CLAIMS"] == '["groups"]'
    assert env["TESK_API_AUTHZ_REQUIRED_CLAIM_NAME"] == "groups"
    assert env["TESK_API_AUTHZ_REQUIRED_CLAIM_VALUES"] == '["g1"]'
    assert env["TESK_API_AUTHZ_REQUIRED_CLAIM_PREFIXES"] == '["urn:p:"]'


def test_tesk_environment_leaves_out_empty_lists() -> None:
    """Empty claim lists and rule values are not set (TESK's defaults apply)."""
    env = tesk.ADAPTER._environment(HookConfig(decision_service="stub", required_claim=RequiredClaim("groups")))
    assert env["TESK_API_AUTHZ_DECISION_SERVICE_URL"] == STUB.host_url
    assert "TESK_API_AUTHZ_DECISION_SERVICE_CLAIMS" not in env
    assert "TESK_API_AUTHZ_REQUIRED_CLAIM_VALUES" not in env
    assert "TESK_API_AUTHZ_REQUIRED_CLAIM_PREFIXES" not in env


def test_tesk_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    """Users get opaque tokens; listed service clients get JWTs; other clients opaque ones."""
    oidc = FakeOidc()
    monkeypatch.setattr(tesk, "OIDC", oidc)
    assert tesk.ADAPTER.token(ALICE) == "token-alice-opaque"
    assert tesk.ADAPTER.token(PROTES) == "token-protes-jwt"
    assert tesk.ADAPTER.token(OTHER_CLIENT) == "token-other-opaque"


def test_tesk_subject_fixtures_of_clients() -> None:
    """TESK sends client ID and scope only for listed service clients."""
    assert tesk.ADAPTER.subject_fixtures(PROTES) == {
        "iss": tesk.ISSUER,
        "client_id": "protes",
        "scope": ["openid", "tes"],
    }
    assert tesk.ADAPTER.subject_fixtures(OTHER_CLIENT)["client_id"] is None
    assert tesk.ADAPTER.subject_fixtures(ALICE)["scope"] is None


def test_tesk_start_and_stop(
    fakes: Path, tesk_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status_server: Any
) -> None:
    """TESK's jobs are cleared, its container is replaced and run with the configuration, then waited for."""
    install(fakes, "docker", DOCKER)
    install(fakes, "kubectl")
    server = status_server(200)
    monkeypatch.setattr(tesk, "PORT", server.port)
    base = tesk.ADAPTER.start(HookConfig(service_id="org.example.tesk"))
    assert base == f"http://127.0.0.1:{server.port}/ga4gh/tes/v1"
    service_info = tesk_dir / ".cache" / "harness" / "service-info.yaml"
    assert service_info.read_text() == "id: 'org.example.tesk'\nname: TESK\n"
    rm, kubectl, run, inspect = calls(tmp_path / "commands.jsonl")
    assert rm[1:] == ["rm", "-f", tesk.CONTAINER]
    assert kubectl[1:4] == ["--kubeconfig", str(tmp_path / "kubeconfig"), "-n"]
    assert run[1:3] == ["run", "-d"]
    assert f"{tesk_dir / 'target' / 'tesk-1.1.jar'}:/tesk/tesk.jar:ro" in run
    assert "TESK_API_SERVICE_INFO_LOCATION=file:/tesk/service-info.yaml" in run
    assert inspect[1] == "inspect"


def test_tesk_needs_a_jar(tesk_dir: Path) -> None:
    """Without a built jar, TESK can't start."""
    for jar in (tesk_dir / "target").glob("*.jar"):
        jar.unlink()
    with pytest.raises(RuntimeError, match="no TESK jar"):
        tesk._jar()


def test_tesk_wait_fails_when_the_container_exits(fakes: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """If the container stops, the wait fails with its last log lines."""
    install(fakes, "docker", DOCKER)
    monkeypatch.setenv("FAKE_DOCKER_RUNNING", "false")
    with pytest.raises(RuntimeError, match="TESK exited:\nTESK log line"):
        tesk._wait("http://127.0.0.1:1/")


def test_tesk_wait_times_out(fakes: Path, status_server: Any) -> None:
    """Answers other than 200 don't count; the wait fails at the deadline."""
    install(fakes, "docker", DOCKER)
    server = status_server(204)
    with pytest.raises(RuntimeError, match="did not come up"):
        tesk._wait(f"http://127.0.0.1:{server.port}/", seconds=0.3)


# TESP


def test_tesp_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """The configuration maps onto TESP's Dynaconf variables; stale ``TESP_API_*`` are dropped."""
    monkeypatch.setenv("TESP_API_STALE", "x")
    env = tesp.ADAPTER._environment(HookConfig(userinfo=True, service_id="org.example.tesp"))
    assert "TESP_API_STALE" not in env
    assert env["TESP_API_OAUTH__USERINFO__ENABLE"] == "true"
    assert env["TESP_API_SERVICE_INFO__ID"] == "org.example.tesp"
    assert not any(key.startswith("TESP_API_AUTHZ__") for key in env)
    assert tesp.ADAPTER._environment(HookConfig())["TESP_API_OAUTH__USERINFO__ENABLE"] == "false"


def test_tesp_environment_with_authz() -> None:
    """Decision service, claim allowlist and claim rule map onto ``TESP_API_AUTHZ__*``."""
    env = tesp.ADAPTER._environment(HookConfig(decision_service="stub", claims=("groups",), required_claim=RULE))
    assert env["TESP_API_AUTHZ__DECISION_SERVICE__URL"] == STUB.host_url
    assert env["TESP_API_AUTHZ__DECISION_SERVICE__CLAIMS"] == '["groups"]'
    assert env["TESP_API_AUTHZ__REQUIRED_CLAIM__VALUES"] == '["g1"]'
    assert env["TESP_API_AUTHZ__REQUIRED_CLAIM__PREFIXES"] == '["urn:p:"]'
    plain = tesp.ADAPTER._environment(HookConfig(decision_service="opa", required_claim=RequiredClaim("groups")))
    assert plain["TESP_API_AUTHZ__DECISION_SERVICE__URL"] == ENGINES["opa"].host_url
    assert plain["TESP_API_AUTHZ__REQUIRED_CLAIM__NAME"] == "groups"
    for key in ("DECISION_SERVICE__CLAIMS", "REQUIRED_CLAIM__VALUES", "REQUIRED_CLAIM__PREFIXES"):
        assert f"TESP_API_AUTHZ__{key}" not in plain


TESP_PYTHON = f"""\
if sys.argv[1] != "-c":
{"".join("    " + line + chr(10) for line in SERVE.splitlines())}"""


@pytest.fixture
def tesp_python(fakes: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> int:
    """TESP's interpreter as a fake that drops nothing and serves TESP.

    Returns:
        The port TESP serves on.
    """
    port = _free_port()
    monkeypatch.setattr(tesp, "PYTHON", str(install(fakes, "python", TESP_PYTHON)))
    monkeypatch.setattr(tesp, "TESP_DIR", tmp_path)
    monkeypatch.setattr(tesp, "PORT", port)
    monkeypatch.setenv("FAKE_PORT", str(port))
    return port


def test_tesp_start_holds_pulsar_and_stops(tesp_python: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TESP's database is dropped, TESP is started and waited for; a stalled Pulsar is held once."""
    monkeypatch.delenv("TES_AUTHZ_TESP_PULSAR", raising=False)
    hold_port = _free_port()
    monkeypatch.setattr(tesp, "HOLD_PORT", hold_port)
    adapter = tesp.Tesp()
    try:
        assert adapter.start(HookConfig()) == f"http://127.0.0.1:{tesp_python}/v1"
        hold = adapter._hold
        assert hold is not None
        with socket.create_connection(("127.0.0.1", hold_port), timeout=5) as pulsar:
            pulsar.settimeout(0.2)
            with pytest.raises(TimeoutError):
                pulsar.recv(1)
        adapter.start(HookConfig())
        assert adapter._hold is hold
    finally:
        adapter.stop()
        if adapter._hold is not None:
            adapter._hold._server.close()
    drop, serve, *_ = calls(tmp_path / "commands.jsonl")
    assert drop[1] == "-c" and "drop_database('tesp')" in drop[2]
    assert serve[1:4] == ["-m", "uvicorn", "tesp_api.tesp_api:app"]
    assert adapter._process is None


def test_tesp_start_with_a_real_pulsar(tesp_python: int, monkeypatch: pytest.MonkeyPatch) -> None:
    """With ``TES_AUTHZ_TESP_PULSAR`` set, no stalled Pulsar is held."""
    monkeypatch.setenv("TES_AUTHZ_TESP_PULSAR", "http://pulsar")
    adapter = tesp.Tesp()
    try:
        adapter.start(HookConfig())
    finally:
        adapter.stop()
    assert adapter._hold is None


def test_tesp_stop_kills_a_process_that_ignores_sigterm() -> None:
    """TESP is killed if it doesn't stop in time."""
    adapter = tesp.Tesp()
    process = FakeProcess(ignores_terminate=True)
    adapter._process = process  # type: ignore[assignment]
    adapter.stop()
    assert process.calls == ["terminate", "kill"]


def test_tesp_wait_fails(status_server: Any) -> None:
    """The wait fails if TESP exits, or at the deadline if it never answers 200."""
    with pytest.raises(RuntimeError, match="TESP exited with 1"):
        tesp._wait("http://127.0.0.1:1/", "TESP", FakeProcess(returncode=1))  # type: ignore[arg-type]
    server = status_server(204)
    with pytest.raises(RuntimeError, match="did not come up"):
        tesp._wait(f"http://127.0.0.1:{server.port}/", "TESP", seconds=0.3)


def test_waits_retry_refused_connections(fakes: Path) -> None:
    """Refused connections are retried until the deadline."""
    install(fakes, "docker", DOCKER)
    url = f"http://127.0.0.1:{_free_port()}/"
    with pytest.raises(RuntimeError, match="did not come up"):
        funnel._wait(url, FakeProcess(), seconds=0.3)  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="did not come up"):
        tesk._wait(url, seconds=0.3)
    with pytest.raises(RuntimeError, match="did not come up"):
        tesp._wait(url, "TESP", FakeProcess(), seconds=0.3)  # type: ignore[arg-type]


# Mock TES (in process)


@pytest.mark.parametrize(
    ("config", "pdp", "claim_rule"),
    [
        (HookConfig(), None, (None, (), ())),
        (HookConfig(decision_service="stub"), STUB.host_url, (None, (), ())),
        (
            HookConfig(decision_service="opa", required_claim=RULE),
            ENGINES["opa"].host_url,
            ("groups", ("g1",), ("urn:p:",)),
        ),
    ],
    ids=["builtin", "stub", "engine"],
)
def test_mock_start_maps_the_configuration(
    config: HookConfig, pdp: str | None, claim_rule: tuple[Any, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The hook configuration maps onto the mock TES's settings; a restart replaces the server."""
    started: list[Any] = []
    real_start = mock_server.start

    def start(settings: mock_server.Settings) -> Any:
        started.append(settings)
        return real_start(settings)

    monkeypatch.setattr(mock_server, "start", start)
    adapter = mock.MockTes()
    try:
        url = adapter.start(config)
        first = adapter._server
        adapter.start(config)
        assert adapter._server is not first
    finally:
        adapter.stop()
    assert adapter._server is None
    settings = started[0]
    assert settings.pdp_url == pdp
    assert (settings.rule_name, settings.rule_values, settings.rule_prefixes) == claim_rule
    assert settings.issuers == (mock.ISSUER,)
    assert url.endswith("/ga4gh/tes/v1")


def test_mock_identity_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    """The mock TES gets JWTs; owners are ``sub``; fixtures name issuer and client."""
    oidc = FakeOidc()
    monkeypatch.setattr(mock, "OIDC", oidc)
    assert mock.ADAPTER.token(ALICE) == "token-alice-jwt"
    assert mock.ADAPTER.owner_id(ALICE) == "alice"
    assert mock.ADAPTER.subject_fixtures(ALICE) == {"iss": mock.ISSUER, "client_id": CLIENT_ID}


def test_tesp_hold_stops_accepting_once_closed() -> None:
    """The stalled Pulsar's accept loop ends when its socket is closed."""
    hold = tesp._Hold(_free_port())
    hold._server.shutdown(socket.SHUT_RDWR)
    hold._server.close()
    hold._accept()
    assert hold._held == []

"""Exercise the shipped Hermes callback with synthetic credentials and no network."""

from __future__ import annotations

import base64
import contextvars
import importlib.util
import json
import os
import subprocess
import sys
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Barrier
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from jev_kit.errors import FailReason, ValidationError
from jev_kit.secrets import resolve_api_key, resolve_secret

ROOT = Path(__file__).resolve().parents[1]
API = "TYPESAFE_API_KEY"
COMMAND = "TYPESAFE_API_KEY_COMMAND"
HMAC = "JEV_KIT_HMAC_KEY_COMMAND"
BASE_URL = "JEV_KIT_BASE_URL"
DEFAULT_BASE = "https://api.typesafe.ai"
OPT_IN = "JEV_KIT_HERMES_SCOPED_API_KEY"


class Context:
    callback: Any

    def call(self, session: str = "session-1") -> dict[str, str] | None:
        result: dict[str, str] | None = self.callback(
            tool_name="terminal", args={"command": "rm -rf ./build"},
            task_id="prod", session_id=session,
        )
        return result

    def register_hook(self, event: str, callback: Any) -> None:
        assert event == "pre_tool_call"
        self.callback = callback


@dataclass
class Turn:
    session: str
    profile: str

    def home(self) -> str:
        return self.profile


class Host:
    def __init__(self, home: Path) -> None:
        self.home = str(home)
        self.sources: dict[str, dict[str, str]] = {}
        self.state = contextvars.ContextVar[SimpleNamespace]("test_hermes_state")

    @contextmanager
    def bind(self, profile: str, session: str, values: dict[str, str]) -> Iterator[None]:
        secret_home = None if profile == self.home else profile
        token = self.state.set(SimpleNamespace(
            scope=Turn(session, profile),
            secrets=SimpleNamespace(profile_home=secret_home, mapping=values),
        ))
        try:
            yield
        finally:
            self.state.reset(token)


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Host:
    monkeypatch.setenv(OPT_IN, "1")
    monkeypatch.setenv("JEV_KIT_HOOK_MODE", "enforce")
    monkeypatch.setenv("JEV_KIT_HOOK_QUESTION_SET_PATH", str(
        ROOT / "skills/jev-runtime/questions/tool-call-gate.json"
    ))
    monkeypatch.delenv("JEV_KIT_SIDELOG_PATH", raising=False)
    monkeypatch.delenv(API, raising=False)
    host = Host(tmp_path / "launch-profile")
    host.sources[host.home] = {API: "synthetic-scope"}
    monkeypatch.setitem(sys.modules, "agent", ModuleType("agent"))
    monkeypatch.setitem(sys.modules, "agent.secret_scope", SimpleNamespace(
        current_secret_scope=lambda: host.state.get().secrets.mapping,
    ))
    monkeypatch.setitem(sys.modules, "hermes_scope", SimpleNamespace(
        TurnScope=Turn, current_state=host.state.get,
    ))
    monkeypatch.setitem(sys.modules, "hermes_constants", SimpleNamespace(
        hermes_home_key=lambda path: str(Path(path).resolve()),
        get_routing_process_hermes_home=lambda: Path(host.home),
    ))
    monkeypatch.setitem(sys.modules, "hermes_cli.env_loader", SimpleNamespace(
        get_secret_source_values=lambda home: host.sources.get(str(home), {}),
    ))
    return host


@pytest.fixture
def scope(host: Host) -> Iterator[dict[str, str]]:
    values: dict[str, str] = {BASE_URL: DEFAULT_BASE}
    with host.bind(host.home, "session-1", values):
        yield values


def registered() -> Context:
    spec = importlib.util.spec_from_file_location(
        "scoped_jev_test_plugin", ROOT / "examples/hosts/hermes/jev-gate/__init__.py"
    )
    assert spec is not None and spec.loader is not None
    plugin = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(plugin)
    ctx = Context()
    plugin.register(ctx)
    return ctx


def call() -> dict[str, str] | None:
    return registered().call()


def test_scoped_callback_uses_only_selected_key(
    scope: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    scope.update({API: "synthetic-scope", HMAC: "test-signing-command"})
    monkeypatch.setenv(COMMAND, "ambient-legacy-command")
    monkeypatch.setenv(HMAC, "ambient-signing-command")
    monkeypatch.setenv("OP_SERVICE_ACCOUNT_TOKEN", "synthetic-bootstrap")
    monkeypatch.setenv("UNRELATED_API_KEY", "synthetic-unrelated")
    real_popen = subprocess.Popen
    seen: list[dict[str, str]] = []

    def child(argv: list[str], **kwargs: Any) -> Any:
        assert argv[1:] == ["-P", "-s", "-m", "jev_kit.cli"]
        env = kwargs["env"]
        seen.append(env)
        return real_popen([argv[0], "-c", (
            "import json, os, sys; r = sys.stdin.read(); "
            f"assert os.environ.get({API!r}) == 'synthetic-scope'; "
            f"assert 'synthetic-scope' not in r and {COMMAND!r} not in os.environ; "
            "print(json.dumps({'status': 'ok', 'records': [{"
            "'route': 'accept', 'label': 'no', 'allow_labels': ['no'], 'is_mock': False}]}))"
        )], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", child)
    assert call() is None
    assert len(seen) == 1
    assert seen[0][HMAC] == scope[HMAC]
    assert COMMAND not in seen[0]
    assert "OP_SERVICE_ACCOUNT_TOKEN" not in seen[0]
    assert "UNRELATED_API_KEY" not in seen[0]
    assert API not in os.environ
    assert os.environ[COMMAND] == "ambient-legacy-command"


def test_scoped_real_cli_preserves_custom_endpoint(
    scope: dict[str, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scope.update({
        API: "synthetic-scope",
        BASE_URL: "https://approved.example.invalid/custom",
        "JEV_KIT_ENDPOINT_ALLOWLIST": "approved.example.invalid",
        "JEV_KIT_SOURCE_ALLOWLIST": "agent_context",
        "JEV_KIT_HMAC_KEY": base64.urlsafe_b64encode(bytes(range(32))).decode("ascii"),
        "JEV_KIT_RECEIPTS_DIR": str(tmp_path / "scoped-receipts"),
        "JEV_KIT_ATTESTATION": str(tmp_path / "attestation.json"),
    })
    (tmp_path / "attestation.json").write_text(
        json.dumps({"inventory": True, "inventory_date": "2026-01-01", "dpa": True}),
        encoding="utf-8",
    )
    monkeypatch.setenv(BASE_URL, "https://ambient.example.invalid")
    monkeypatch.setenv("JEV_KIT_ENDPOINT_ALLOWLIST", "ambient.example.invalid")
    real_popen = subprocess.Popen
    # Execute the genuine CLI and engine. Replace only the final HTTP opener;
    # the audit hook refuses any socket activity even if the seam is bypassed.
    program = """
import runpy
import sys
from urllib.error import HTTPError
from jev_kit import transport

def offline(event, args):
    if event.startswith('socket.'):
        raise RuntimeError('test network blocked')

class Opener:
    def open(self, request, *, timeout):
        assert request.full_url == 'https://approved.example.invalid/custom/v1/systemone'
        assert request.get_header('Authorization') == 'Bearer synthetic-scope'
        assert b'synthetic-scope' not in request.data
        raise HTTPError(request.full_url, 401, 'fixture denied', None, None)

sys.addaudithook(offline)
transport._build_opener = Opener
runpy.run_module('jev_kit.cli', run_name='__main__')
"""

    def child(argv: list[str], **kwargs: Any) -> Any:
        assert argv[1:] == ["-P", "-s", "-m", "jev_kit.cli"]
        return real_popen([*argv[:3], "-c", program], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", child)
    result = call()
    assert result is not None and result["action"] == "approve"
    assert "(auth)" in result["message"]
    assert scope[API] not in str(result)
    receipts = list((tmp_path / "scoped-receipts").rglob("*.jsonl"))
    assert receipts
    assert all(scope[API] not in receipt.read_text(encoding="utf-8") for receipt in receipts)


@pytest.mark.parametrize("concurrent", [False, True])
def test_registered_callback_isolates_turns(
    concurrent: bool, host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = host.home + "-first"
    second = host.home + "-second"
    first_key, second_key = "synthetic-first", "synthetic-second"
    first_base = "https://first.example.invalid"
    second_base = "https://second.example.invalid"
    host.sources.update({first: {API: first_key}, second: {API: second_key}})
    ctx = registered()
    real_popen = subprocess.Popen
    seen: list[tuple[str, str]] = []
    rendezvous = Barrier(2) if concurrent else None

    def child(argv: list[str], **kwargs: Any) -> Any:
        if rendezvous is not None:
            rendezvous.wait(timeout=3)
        env = kwargs["env"]
        seen.append((env[API], env[BASE_URL]))
        return real_popen([argv[0], "-c", (
            "import sys; sys.stdin.read(); "
            "print('{\"status\":\"error\",\"reason\":\"auth\",\"records\":[]}')"
        )], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", child)

    def invoke(profile: str, session: str, key: str, base: str) -> None:
        with host.bind(profile, session, {API: key, BASE_URL: base}):
            result = ctx.call(session)
            assert result is not None and "(auth)" in result["message"]

    calls = [(first, "session-a", first_key, first_base),
             (second, "session-b", second_key, second_base)]
    if concurrent:
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = [pool.submit(invoke, *args) for args in calls]
            for task in pending:
                task.result()
    else:
        for args in calls:
            invoke(*args)
    assert sorted(seen) == [(first_key, first_base), (second_key, second_base)]
    result = ctx.call()
    assert result is not None and "(config)" in result["message"]
    assert len(seen) == 2


def test_opt_in_off_preserves_legacy_runner(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(OPT_IN)
    monkeypatch.setenv(COMMAND, "legacy-fixture-command")
    real_popen = subprocess.Popen
    seen: list[bool] = []

    def child(argv: list[str], **kwargs: Any) -> Any:
        assert argv[1:] == ["-m", "jev_kit.cli"]
        assert kwargs["env"][COMMAND] == "legacy-fixture-command"
        assert OPT_IN not in kwargs["env"]
        seen.append(True)
        return real_popen([argv[0], "-c", (
            "import sys; sys.stdin.read(); "
            "print('{\"status\":\"error\",\"reason\":\"auth\",\"records\":[]}')"
        )], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", child)
    result = call()
    assert result is not None and "(auth)" in result["message"]
    assert seen == [True]


@pytest.mark.parametrize("case", [
    "missing", "empty", "reference", "template", "placeholder", "both", "global",
    "no_turn", "wrong_session", "wrong_home", "missing_base", "blank_base",
])
def test_bad_scope_cannot_spawn_or_fallback(
    case: str, host: Host, scope: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(COMMAND, json.dumps([sys.executable, "-c", "print('synthetic-fallback')"]))
    monkeypatch.setenv(BASE_URL, "https://ambient.example.invalid/route")
    scope[API] = "synthetic-scope"
    state = host.state.get()
    if case == "missing":
        del scope[API]
    elif case == "empty":
        scope[API] = " "
    elif case == "reference":
        scope[API] = "op://fixture/item/field"
    elif case == "template":
        scope[API] = "${UNRESOLVED}"
        host.sources[host.home][API] = scope[API]
    elif case == "placeholder":
        scope[API] = "replace-me"
    elif case == "both":
        scope[COMMAND] = "scoped-legacy-command"
    elif case == "global":
        monkeypatch.setenv(API, "synthetic-global")
    elif case == "no_turn":
        state.scope = None
    elif case == "wrong_session":
        state.scope = Turn("another-session", host.home)
    elif case == "wrong_home":
        state.secrets.profile_home = host.home + "-other"
    elif case == "missing_base":
        del scope[BASE_URL]
    elif case == "blank_base":
        scope[BASE_URL] = " "
    started: list[bool] = []

    def unexpected(*args: Any, **kwargs: Any) -> Any:
        started.append(True)
        raise AssertionError("must not spawn")

    monkeypatch.setattr(subprocess, "Popen", unexpected)
    result = call()
    assert result is not None and result["action"] == "approve"
    assert "(config)" in result["message"]
    assert not started
    monkeypatch.setenv("JEV_KIT_HOOK_MODE", "shadow")
    assert call() is None
    assert not started


@pytest.mark.parametrize("reason", ["auth", "timeout"])
def test_worker_failure_is_redacted_and_does_not_retry(
    reason: str, scope: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    api_fixture = "synthetic-scope"
    scope[API] = api_fixture
    real_popen = subprocess.Popen
    attempts: list[bool] = []

    def failure(argv: list[str], **kwargs: Any) -> Any:
        attempts.append(True)
        program = (
            "import json, os, sys; sys.stdin.read(); "
            f"sys.stderr.write(os.environ[{API!r}]); "
            f"print(json.dumps({{'status': 'error', 'reason': {reason!r}, 'records': []}}))"
        )
        return real_popen([argv[0], "-c", program], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", failure)
    result = call()
    assert result is not None and result["action"] == "approve"
    assert f"({reason})" in result["message"]
    assert api_fixture not in str(result)
    assert len(attempts) == 1


def test_scoped_api_resolver_rejects_command_without_spawning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JEV_KIT_HERMES_SCOPED_API_KEY", "1")
    monkeypatch.delenv(API, raising=False)
    monkeypatch.setenv(COMMAND, json.dumps([sys.executable, "-c", "print('synthetic-key')"]))

    def unexpected(*args: Any, **kwargs: Any) -> Any:
        pytest.fail("API-key command must not run in scoped mode")

    monkeypatch.setattr(subprocess, "Popen", unexpected)
    with pytest.raises(ValidationError, match="scoped_api_key_command_not_allowed") as exc:
        resolve_api_key(timeout=2.0)
    assert exc.value.reason is FailReason.CONFIG


def test_scoped_worker_does_not_pass_api_key_to_signing_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JEV_KIT_HERMES_SCOPED_API_KEY", "1")
    monkeypatch.setenv(API, "synthetic-scope")
    monkeypatch.delenv("JEV_KIT_HMAC_KEY", raising=False)
    program = f"import os; assert {API!r} not in os.environ; print('synthetic-signature')"
    monkeypatch.setenv(HMAC, json.dumps([sys.executable, "-c", program]))
    assert resolve_secret("JEV_KIT_HMAC_KEY", HMAC, timeout=2.0) == "synthetic-signature"

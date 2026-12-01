# Hermes Agent

Adds a Hermes plugin that registers a `pre_tool_call` hook and asks Jev about each tool
call. It starts in shadow mode: evidence is recorded and nothing about your session changes.

## 1. Install the package

Follow [Quick start](../../README.md#quick-start) in the README. Install into the same
Python environment Hermes runs in, so the plugin can import `jev_kit`.

## 2. Add the plugin

Installing the plugin changes how your agent runs tool calls, even in shadow mode. Do it only
with approval from whoever owns that environment. The offline check in the "Try it" step needs
no registration.

Copy the example plugin into your Hermes plugins folder:

```sh
cp -r examples/hosts/hermes/jev-gate ~/.hermes/plugins/jev-gate
```

A Hermes directory plugin is a `plugin.yaml` manifest plus an `__init__.py` that defines
`register(ctx)`. `plugin.yaml`:

```yaml
name: jev-gate
description: Ask Jev whether a tool call looks destructive, exfiltrating, or permission-widening
version: 0.1.0
```

`__init__.py`:

```python
from jev_kit.hooks.hermes import register as _register_gate


def register(ctx):
    _register_gate(ctx)
```

Enable it in `~/.hermes/config.yaml`:

```yaml
plugins:
  enabled:
    - jev-gate
```

## 3. Configure it

The plugin reads its settings from the environment when Hermes loads it:

| Variable | Value |
| --- | --- |
| `JEV_KIT_HOOK_MODE` | `shadow` (default) or `enforce` |
| `JEV_KIT_HOOK_QUESTION_SET_PATH` | Absolute path to `skills/jev-runtime/questions/tool-call-gate.json` |
| `JEV_KIT_SIDELOG_PATH` | Optional. Path to a local JSONL side-log of judged commands (see below); unset, empty, or `off` disables it |

### Profile-scoped TypeSafe credentials (opt-in)

Set `JEV_KIT_HERMES_SCOPED_API_KEY=1` in the gateway startup environment only if
Hermes binds a local turn to the hook's session and provides `TYPESAFE_API_KEY`
from that profile's already-resolved external secret-source snapshot. A `.env`
entry alone or a source that exports the key process-wide does not qualify.
Leave the opt-in off on standalone gateway paths that do not bind a turn scope.
Do not add the key to shell or tool passthrough. The switch applies to every turn
handled by the registered plugin. Remove the legacy API-key command when
switching. A missing or mismatched turn, credential, or endpoint selection
returns `config` without starting the worker or invoking a resolver.

Set a nonblank `JEV_KIT_BASE_URL` in each qualifying profile's scope. To choose
the built-in direct endpoint explicitly, use `https://api.typesafe.ai`. For a
custom gateway, keep its approved base URL and set `JEV_KIT_ENDPOINT_ALLOWLIST`
in the same scope. The worker applies the usual HTTPS and host checks. It does
not inherit endpoint policy, attestation, registry, receipt, or other engine
settings from the gateway environment. Preserve those settings in the scope
before switching, including the intended receipt directory.

The worker receives the resolved key, not the legacy command or a 1Password
bootstrap token. The HMAC key pseudonymizes identifiers before egress; it does
not sign receipts. An existing HMAC command does not inherit the TypeSafe key
and must be safe for unattended use on its own. This is environment scoping,
not isolation from trusted gateway code or a compromised worker. With the
opt-in unset, existing Hermes and CLI credential loading is unchanged.

Before deployment, re-key the gate calibration for the changed hook source. Use
an approved, bounded check through the owning gateway with the desktop vault
locked; require a real JEV result, a receipt, and no desktop authorization prompt.
Do not treat a shell probe or an offline test as gateway evidence.

### The decision side-log (opt-in)

Receipts deliberately carry no command text, so a shadow corpus cannot be
re-labeled offline. When `JEV_KIT_SIDELOG_PATH` names a file, the hook appends
one JSONL line per judged call with the command text, the computed `cmd_*` and
`dest_*` facts, the mode/outcome/reason, and the `call_id` receipts already
carry, the join key for offline calibration. The file is local-only and
nothing transmits it; the default is off, and a write failure never breaks a
turn.

Set the question-set path to an absolute path. The Claude Code and Codex hooks read the same variable.
`JEV_KIT_QUESTION_SET_PATH` is an older name that all three hooks still accept; when both are
set, `JEV_KIT_HOOK_QUESTION_SET_PATH` wins.

Without either variable, the plugin uses the `skills/jev-runtime/questions/tool-call-gate.json`
of the repository the `jev_kit` code was loaded from, found from the module's own location and
never from Hermes' working directory. A plain wheel install does not ship that folder, so the
gate then has no question set and fails the normal way: no decision in shadow, block in
enforce.

The question-set path must be absolute, whether it comes from `--question-set-path` or an
environment variable. A relative path is rejected, never resolved against the working
directory: the gate treats it like a missing question set (no decision in shadow, fail
closed in enforce).

## 4. Try it without Hermes

This loads the plugin folder as a package, the way Hermes does, and calls the hook once:

```sh
JEV_KIT_HOOK_QUESTION_SET_PATH="$PWD/skills/jev-runtime/questions/tool-call-gate.json" \
python - <<'EOF'
import importlib.util
from pathlib import Path

folder = Path("examples/hosts/hermes/jev-gate")
spec = importlib.util.spec_from_file_location(
    "jev_gate", folder / "__init__.py", submodule_search_locations=[str(folder)]
)
plugin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)

hooks = {}
class Ctx:
    def register_hook(self, name, fn):
        hooks[name] = fn

plugin.register(Ctx())
print(hooks["pre_tool_call"](tool_name="terminal", args={"command": "rm -rf ./build"}, task_id="t1"))
EOF
```

Shadow mode prints `None`, which lets the call proceed. With `JEV_KIT_HOOK_MODE=enforce`
and no API key it prints:

```text
{'action': 'approve', 'message': 'jev-kit gate: a decision could not be made locally (config)', 'rule_key': 'jev:rm:...'}
```

## What Hermes sees

| Situation | Callback returns | Effect |
| --- | --- | --- |
| Shadow mode, any result | `None` | The call proceeds. |
| Enforce, every gate cleared | `None` | The call proceeds under your usual Hermes rules. |
| Enforce, a gate not cleared (real ask) | `{"action": "approve", "message": ..., "rule_key": ...}` | Hermes escalates the call to its human-approval gate; `rule_key` scopes any "always" grant to the exact command. |
| Enforce, a mock ask, or any failure | `{"action": "block", ...}` | Hermes blocks the call. |

Hermes treats a hook that exceeds its 30-second timeout as a block. The hook waits at most
about 8 seconds for the engine's answer: a worker timeout, backed by a watchdog that kills the
engine's child process. If that budget runs out, the hook answers fail-closed without waiting
further, and a worker still finishing keeps running in the background. Loading the engine also
comes on top of the budget. That still leaves a wide margin under 30 seconds.

In enforce mode the gate maps its outcomes deliberately: a **real ask** escalates to Hermes'
human-approval gate via the `approve` action (owner decision 2026-10-30), with `rule_key`
scoping any "always" grant to the exact command (`jev:<cmd-head>:<sha12>`, never the tool
name, so one grant cannot retire the gate for every later call of that tool). The human gate
itself fails closed (deny/timeout = blocked). Everything else is `block`: mock asks, YOLO
or `approvals.mode: off` contexts (where Hermes would auto-approve an escalation, so a
fail-closed ask must not become a silent allow: `block` is the one directive YOLO does not
swallow), and unattended contexts, which the core resolves before the shim ever sees an ask
(default record-and-continue, see the unattended policy docs).

## 5. Record real evidence (optional)

Live calls send data to TypeSafe, so only do this with authorization to send it. Read
[What leaves your machine](../../README.md#what-leaves-your-machine) first, then set the
variables in [Live calls](live-calls.md) in the
environment Hermes starts from. Stay in shadow mode: enforce needs thresholds measured on
labeled, held-out data and approval from whoever owns the environment.

## Troubleshooting

- **The plugin does not load.** Check that the folder contains `plugin.yaml` and
  `__init__.py`, and that `jev-gate` is listed under `plugins.enabled`.
- **`ModuleNotFoundError: jev_kit`.** Hermes runs a different Python. Install the package
  into that environment.
- **Everything is blocked in enforce.** Expected with the uncalibrated question sets. Unset
  `JEV_KIT_HOOK_MODE` to return to shadow.

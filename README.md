# Corax Shell Capability

Standalone Corax capability package for running local shell commands through the
Corax capability interface.

This repository contains only the capability package. It does not create or
modify Corax Core, Corax SDK, Corax Agent, a runtime, or an agent scaffold.

## Compatibility

- `agent-core` / `corax-core`: `>=0.1.0,<0.2.0`
- `agent-sdk` / `corax-sdk`: `0.1.x`
- Capability type: `tool`
- Entrypoint: `main:ShellCapability`

The implementation subclasses `agent_core.Capability`, returns
`agent_core.Result`, and uses the public `agent_sdk.capability` decorator plus
SDK manifest validation/loader APIs.

## Security Model

`shell` is declared as:

- `permission_level`: `dangerous`
- `risk_level`: `high`
- `side_effects`: `execute_code`

The capability also rejects direct references to secret material such as `.env`,
`~/.ssh`, common private key filenames, and environment-dump commands including
`env`, `printenv`, `export`, and `set`. Secret-looking stdout/stderr assignments
are redacted before being returned.

## Input

```json
{
  "operation": "run",
  "command": "printf 'hello\\n'",
  "cwd": ".",
  "timeout_seconds": 5
}
```

`operation` may be `run` or `validate`. `cwd` is optional and must point to an
existing directory. `timeout_seconds` is optional and capped at 30 seconds.

## Output

```json
{
  "operation": "run",
  "command": "printf 'hello\\n'",
  "exit_code": 0,
  "stdout": "hello\n",
  "stderr": "",
  "timed_out": false,
  "safe": true
}
```

## Test

Install dependencies, then run:

```bash
python -m unittest discover -s tests -v
```

The SDK validator accepts `capability.json`, and the SDK loader can instantiate
`main:ShellCapability` from this package directory.

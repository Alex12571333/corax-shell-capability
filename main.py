"""Corax Shell capability.

This package intentionally contains only a capability implementation. It uses
the public ``agent_core`` execution contract and the public ``agent_sdk``
manifest decorator, so a Corax Agent can install and load it without changes.
"""

from __future__ import annotations

import asyncio
import os
import re
import shlex
from pathlib import Path
from typing import Any

from agent_core import (
    CapabilityRequest,
    CoreError,
    ErrorCode,
    HealthStatus,
    PermissionLevel,
    Result,
    RiskLevel,
    SideEffect,
    ToolCapability,
)
from agent_core import schema as core_schema
from agent_sdk import tool

CAPABILITY_ID = "shell"
CAPABILITY_NAME = "Shell"
MAX_TIMEOUT_SECONDS = 30.0
MAX_OUTPUT_CHARS = 20000

INPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "operation": {"type": "string", "enum": ["run", "validate"]},
        "command": {"type": "string"},
        "cwd": {"type": "string"},
        "timeout_seconds": {"type": "number"},
    },
    "required": ["command"],
}

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "operation": {"type": "string"},
        "command": {"type": "string"},
        "exit_code": {"type": "integer"},
        "stdout": {"type": "string"},
        "stderr": {"type": "string"},
        "timed_out": {"type": "boolean"},
        "safe": {"type": "boolean"},
    },
    "required": ["operation", "command", "safe"],
}

_FORBIDDEN_PATH_PATTERNS = (
    re.compile(r"(^|[\s=:;|&<>])(?:~|\$HOME)?/?\.ssh(?:/|\b)"),
    re.compile(r"(^|[\s=:;|&<>])(?:\./|/)?\.env(?:\b|/)"),
    re.compile(r"\b(?:id_rsa|id_dsa|id_ecdsa|id_ed25519|known_hosts)\b"),
)

_SECRET_DUMP_COMMANDS = {
    "env",
    "export",
    "printenv",
    "set",
}

_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|AUTH)[A-Z0-9_]*)=([^\s]+)"
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)


def _fail(
    request: CapabilityRequest,
    code: ErrorCode,
    message: str,
    *,
    details: dict[str, Any] | None = None,
) -> Result:
    return Result.fail(
        CoreError(code=code, message=message, details=details or {}),
        session_id=request.session_id,
        task_id=request.task_id,
    )


def _redact_secrets(text: str) -> str:
    redacted = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    return _SECRET_ASSIGNMENT_RE.sub(r"\1=[REDACTED]", redacted)


def _trim_output(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    return text[:MAX_OUTPUT_CHARS] + "\n[output truncated]"


def _is_secret_dump(command: str) -> bool:
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        return False
    if not tokens:
        return False
    executable = Path(tokens[0]).name
    if executable in _SECRET_DUMP_COMMANDS:
        return True
    return any(token in ("$HOME/.ssh", "~/.ssh", ".env") for token in tokens)


def _security_errors(command: str, cwd: Path | None) -> list[str]:
    errors: list[str] = []
    if _is_secret_dump(command):
        errors.append("command may dump environment variables or secrets")
    for pattern in _FORBIDDEN_PATH_PATTERNS:
        if pattern.search(command):
            errors.append("command references forbidden secret material")
            break
    if cwd is not None:
        parts = set(cwd.parts)
        if ".ssh" in parts or ".env" in parts:
            errors.append("cwd points at forbidden secret material")
    return errors


def _resolve_cwd(raw_cwd: object) -> Path | None:
    if raw_cwd is None:
        return None
    if not isinstance(raw_cwd, str) or not raw_cwd.strip():
        raise ValueError("cwd must be a non-empty string when provided")
    expanded = Path(os.path.expanduser(raw_cwd)).resolve()
    if not expanded.is_dir():
        raise ValueError("cwd must point to an existing directory")
    return expanded


def _normalize_input(request: CapabilityRequest) -> tuple[str, str, Path | None, float]:
    errors = core_schema.validate(request.input, INPUT_SCHEMA)
    if errors:
        raise ValueError("; ".join(errors))

    operation = request.input.get("operation", "run")
    command = request.input["command"]
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string")

    timeout = request.input.get("timeout_seconds", MAX_TIMEOUT_SECONDS)
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool):
        raise ValueError("timeout_seconds must be a number")
    timeout = float(timeout)
    if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
        raise ValueError(f"timeout_seconds must be > 0 and <= {MAX_TIMEOUT_SECONDS:g}")

    return operation, command, _resolve_cwd(request.input.get("cwd")), timeout


@tool(
    id=CAPABILITY_ID,
    name=CAPABILITY_NAME,
    description=(
        "Run local shell commands through Corax with explicit dangerous "
        "permissions and secret-safety guardrails."
    ),
    version="1.0.0",
    author="Corax",
    license="MIT",
    tags=["shell", "tool"],
    permission_level=PermissionLevel.DANGEROUS,
    required_scopes=["system.shell"],
    risk_level=RiskLevel.HIGH,
    side_effects=[SideEffect.EXECUTE_CODE],
    input_schema=INPUT_SCHEMA,
    output_schema=OUTPUT_SCHEMA,
    entrypoint="main:ShellCapability",
    min_core_version="0.2.0",
)
class ShellCapability(ToolCapability):
    """Execute guarded local shell commands."""

    def __init__(self) -> None:
        self._executor: Any | None = None

    def bind_executor(self, executor: Any | None) -> None:
        """Bind a host-selected sandbox backend after extension loading."""

        self._executor = executor

    async def execute(self, request: CapabilityRequest) -> Result:
        try:
            operation, command, cwd, timeout = _normalize_input(request)
            security_errors = _security_errors(command, cwd)
            if security_errors:
                return _fail(
                    request,
                    ErrorCode.POLICY_DENIED,
                    "shell command rejected by capability security rules",
                    details={"errors": security_errors},
                )

            if operation == "validate":
                return Result.ok(
                    {
                        "operation": operation,
                        "command": command,
                        "safe": True,
                        "timed_out": False,
                    },
                    session_id=request.session_id,
                    task_id=request.task_id,
                )
            if operation != "run":
                return _fail(
                    request,
                    ErrorCode.INVALID_INPUT,
                    "unsupported shell operation",
                    details={"operation": operation},
                )
            return await self._run_command(request, command, cwd, timeout)
        except ValueError as exc:
            return _fail(request, ErrorCode.INVALID_INPUT, str(exc))
        except Exception:
            return _fail(
                request,
                ErrorCode.CAPABILITY_FAILED,
                "shell command failed before execution completed",
            )

    async def _run_command(
        self,
        request: CapabilityRequest,
        command: str,
        cwd: Path | None,
        timeout: float,
    ) -> Result:
        if self._executor is not None:
            outcome = await self._executor.execute(
                command,
                cwd=cwd,
                timeout=timeout,
            )
            return self._result_from_outcome(request, command, outcome)
        if os.getenv("CORAX_SHELL_REQUIRE_SANDBOX", "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }:
            return _fail(
                request,
                ErrorCode.DEPENDENCY_FAILED,
                "shell sandbox backend is unavailable",
            )
        process = await asyncio.create_subprocess_shell(
            command,
            cwd=str(cwd) if cwd is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        timed_out = False
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            timed_out = True
            process.kill()
            stdout_bytes, stderr_bytes = await process.communicate()

        return self._result_from_outcome(
            request,
            command,
            {
                "exit_code": process.returncode,
                "stdout": stdout_bytes.decode("utf-8", "replace"),
                "stderr": stderr_bytes.decode("utf-8", "replace"),
                "timed_out": timed_out,
            },
        )

    def _result_from_outcome(
        self,
        request: CapabilityRequest,
        command: str,
        outcome: dict[str, Any],
    ) -> Result:
        stdout = _trim_output(_redact_secrets(str(outcome.get("stdout", ""))))
        stderr = _trim_output(_redact_secrets(str(outcome.get("stderr", ""))))
        timed_out = bool(outcome.get("timed_out", False))
        payload = {
            "operation": "run",
            "command": command,
            "exit_code": int(outcome.get("exit_code", -1)),
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": timed_out,
            "safe": True,
        }
        if timed_out:
            return Result.fail(
                CoreError(
                    code=ErrorCode.CAPABILITY_TIMEOUT,
                    message="shell command timed out",
                    details=payload,
                    retryable=False,
                ),
                session_id=request.session_id,
                task_id=request.task_id,
            )
        return Result.ok(payload, session_id=request.session_id, task_id=request.task_id)

    async def health_check(self) -> HealthStatus:
        return HealthStatus.HEALTHY

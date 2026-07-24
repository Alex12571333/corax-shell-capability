from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from agent_core import (
    CapabilityRequest,
    ErrorCode,
    PermissionLevel,
    ResultStatus,
    RiskLevel,
    SideEffect,
    ToolCapability,
)
from agent_sdk import (
    ExtensionManifest,
    load_extension_instance,
    validate_extension_manifest,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def request(payload: dict) -> CapabilityRequest:
    return CapabilityRequest(
        task_id="task-1",
        session_id="session-1",
        input=payload,
    )


class ManifestTests(unittest.TestCase):
    def test_manifest_is_sdk_valid(self) -> None:
        manifest = ExtensionManifest.load(PROJECT_ROOT)
        result = validate_extension_manifest(manifest, core_version="0.2.0")

        self.assertTrue(result.ok, result.errors)
        self.assertEqual(manifest.id, "shell")
        self.assertEqual(manifest.name, "Shell")
        self.assertEqual(manifest.permission_level, PermissionLevel.DANGEROUS)
        self.assertEqual(manifest.risk_level, RiskLevel.HIGH)
        self.assertEqual(manifest.side_effects, (SideEffect.EXECUTE_CODE,))
        self.assertEqual(manifest.entrypoint, "main:ShellCapability")
        self.assertEqual(manifest.kind.value, "tool")

    def test_manifest_json_matches_required_package_identity(self) -> None:
        data = json.loads((PROJECT_ROOT / "extension.json").read_text())

        self.assertEqual(data["id"], "shell")
        self.assertEqual(data["name"], "Shell")
        self.assertEqual(data["version"], "1.0.0")
        self.assertEqual(data["author"], "Corax")
        self.assertEqual(data["license"], "MIT")
        self.assertEqual(data["kind"], "tool")
        self.assertEqual(data["compatibility"]["min_core_version"], "0.2.0")
        self.assertEqual(data["compatibility"]["sdk_version"], "0.2.0")


class LoaderTests(unittest.TestCase):
    def test_capability_loads_through_sdk_loader(self) -> None:
        manifest = ExtensionManifest.load(PROJECT_ROOT)
        capability = load_extension_instance(
            manifest, PROJECT_ROOT, core_version="0.2.0"
        )

        self.assertIsInstance(capability, ToolCapability)
        self.assertEqual(capability.id, "shell")
        self.assertEqual(capability.required_scopes, {"system.shell"})
        self.assertEqual(capability.side_effects, {SideEffect.EXECUTE_CODE})


class ExecutionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        manifest = ExtensionManifest.load(PROJECT_ROOT)
        self.capability = load_extension_instance(
            manifest, PROJECT_ROOT, core_version="0.2.0"
        )

    async def test_capability_execute_works(self) -> None:
        result = await self.capability.execute(
            request({"command": "printf 'hello\\n'", "timeout_seconds": 5})
        )

        self.assertEqual(result.status, ResultStatus.SUCCESS)
        self.assertEqual(result.payload["exit_code"], 0)
        self.assertEqual(result.payload["stdout"], "hello\n")
        self.assertFalse(result.payload["timed_out"])

    async def test_validate_operation_does_not_execute(self) -> None:
        result = await self.capability.execute(
            request({"operation": "validate", "command": "printf 'ok\\n'"})
        )

        self.assertEqual(result.status, ResultStatus.SUCCESS)
        self.assertEqual(result.payload["operation"], "validate")
        self.assertTrue(result.payload["safe"])
        self.assertNotIn("stdout", result.payload)

    async def test_bound_executor_replaces_host_process_and_keeps_redaction(self) -> None:
        class Backend:
            async def execute(self, command, *, cwd, timeout):
                return {
                    "exit_code": 0,
                    "stdout": "API_TOKEN=secret\n",
                    "stderr": "",
                    "timed_out": False,
                }

        self.capability.bind_executor(Backend())
        result = await self.capability.execute(
            request({"command": "printf ok", "timeout_seconds": 5})
        )

        self.assertEqual(result.status, ResultStatus.SUCCESS)
        self.assertEqual(result.payload["stdout"], "API_TOKEN=[REDACTED]\n")

    async def test_invalid_input_returns_result_fail(self) -> None:
        result = await self.capability.execute(request({"command": ""}))

        self.assertEqual(result.status, ResultStatus.ERROR)
        self.assertEqual(result.error.code, ErrorCode.INVALID_INPUT)

    async def test_schema_invalid_input_returns_result_fail(self) -> None:
        result = await self.capability.execute(request({"timeout_seconds": "fast"}))

        self.assertEqual(result.status, ResultStatus.ERROR)
        self.assertEqual(result.error.code, ErrorCode.INVALID_INPUT)
        self.assertIn("missing required property", result.error.message)

    async def test_security_rules_reject_env_dump(self) -> None:
        result = await self.capability.execute(request({"command": "printenv"}))

        self.assertEqual(result.status, ResultStatus.ERROR)
        self.assertEqual(result.error.code, ErrorCode.POLICY_DENIED)
        self.assertIn("security rules", result.error.message)

    async def test_security_rules_reject_secret_paths(self) -> None:
        result = await self.capability.execute(request({"command": "cat ~/.ssh/id_rsa"}))

        self.assertEqual(result.status, ResultStatus.ERROR)
        self.assertEqual(result.error.code, ErrorCode.POLICY_DENIED)

    async def test_secret_like_output_is_redacted(self) -> None:
        result = await self.capability.execute(
            request({"command": "printf 'API_TOKEN=abc123\\n'"})
        )

        self.assertEqual(result.status, ResultStatus.SUCCESS)
        self.assertEqual(result.payload["stdout"], "API_TOKEN=[REDACTED]\n")
        self.assertNotIn("abc123", result.payload["stdout"])

    async def test_no_raw_exceptions_leak(self) -> None:
        with patch.object(
            self.capability,
            "_run_command",
            AsyncMock(side_effect=RuntimeError("raw secret failure")),
        ):
            result = await self.capability.execute(request({"command": "printf ok"}))

        self.assertEqual(result.status, ResultStatus.ERROR)
        self.assertEqual(result.error.code, ErrorCode.CAPABILITY_FAILED)
        self.assertNotIn("raw secret failure", result.error.message)

    async def test_health_check(self) -> None:
        status = await self.capability.health_check()

        self.assertEqual(status.value, "healthy")


if __name__ == "__main__":
    unittest.main()

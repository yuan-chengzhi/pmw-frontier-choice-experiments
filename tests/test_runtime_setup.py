from __future__ import annotations

import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
from dataclasses import replace

from host.context_status import ContextThresholds
from host.pi_session import (
    EXPECTED_RUNTIME_POLICY_SETTINGS,
    FilePin,
    sha256_file,
    sha256_tree,
)
import host.runtime_setup as runtime_setup
from host.context_canary import APPARATUS_PATHS, context_apparatus_sha256
from host.runtime_setup import (
    EXPECTED_EXTENSION_COMMANDS,
    EXPECTED_REMOTE_ACTIONS,
    EXPECTED_TOOL_NAMES,
    GitSourcePin,
    PiRuntimeInputs,
    RuntimeSetupError,
    RuntimeSetupSpec,
    assemble_zero_model_runtime,
)
from host.tool_broker import ToolEndpoint
from host.verifier_runner import TargetVerifierBinding


def write_pin(
    path: Path,
    raw: bytes,
    *,
    owner_only: bool = False,
    executable: bool = False,
) -> FilePin:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    os.chmod(path, 0o600 if owner_only else (0o700 if executable else 0o644))
    return FilePin(path.resolve(), sha256_file(path), owner_only=owner_only)


def git(root: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["/usr/bin/git", "-C", str(root), *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        env={
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "GIT_AUTHOR_NAME": "fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        },
    )
    return completed.stdout.decode("ascii", errors="strict").strip()


def git_fixture(root: Path) -> GitSourcePin:
    root.mkdir()
    git(root, "init", "-q")
    (root / "bound.txt").write_text("fixture\n", encoding="utf-8")
    git(root, "add", "bound.txt")
    git(root, "commit", "-q", "-m", "fixture")
    return GitSourcePin(root.resolve(), git(root, "rev-parse", "HEAD"))


def oauth_credential_bytes(account_id: str = "acct-fixture") -> bytes:
    def encoded(value: object) -> str:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    access = ".".join((
        encoded({"alg": "none", "typ": "JWT"}),
        encoded({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": account_id,
            }
        }),
        "fixture-signature",
    ))
    return json.dumps(
        {
            "openai-codex": {
                "type": "oauth",
                "access": access,
                "refresh": "fixture-refresh-secret",
                "expires": 4_102_444_800_000,
                "accountId": account_id,
            }
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode() + b"\n"


class FakeWorld:
    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs
        self.life_ids = tuple(kwargs["life_ids"])


class FakeArtifactStore:
    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs
        self.root = Path(kwargs["root"])
        self.root.mkdir(mode=0o700)
        self.maximum_artifact_bytes = kwargs["maximum_artifact_bytes"]
        self.maximum_retained_bytes_per_life = kwargs[
            "maximum_retained_bytes_per_life"
        ]
        self.life_ids = tuple(sorted(kwargs["workspaces"]))

    def summary(self) -> dict[str, object]:
        return {
            "schema": "PMW_FRONTIER_ARTIFACT_RETENTION_SUMMARY_1",
            "status": "PASS",
            "accounting_basis": "LOGICAL_CAPTURED_PAYLOAD_BYTES_INCLUDING_DEDUPLICATES",
            "maximum_artifact_bytes_per_submission": self.maximum_artifact_bytes,
            "maximum_retained_bytes_per_life": self.maximum_retained_bytes_per_life,
            "integrity_audit": {
                "schema": "PMW_FRONTIER_ARTIFACT_INTEGRITY_AUDIT_1",
                "status": "PASS",
                "failure_codes": [],
                "failed_life_ids": [],
                "expected_receipt_count": 0,
                "validated_receipt_count": 0,
                "expected_object_count": 0,
                "validated_object_count": 0,
                "bounded_no_follow_validation": True,
            },
            "life_results": {
                life: {
                    "captured_payload_bytes_charged": 0,
                    "successful_capture_count": 0,
                    "maximum_retained_bytes": self.maximum_retained_bytes_per_life,
                    "integrity_status": "PASS",
                    "within_limit": True,
                }
                for life in self.life_ids
            },
        }


class FakeSearch:
    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs

    def web_search(self, **_kwargs: object) -> dict[str, object]:
        raise AssertionError("zero-model assembly must not search")


class FakeSafeWeb:
    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs


class FakeLongJobs:
    instances: list["FakeLongJobs"] = []

    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs
        self.limits = kwargs["limits"]
        self.life_ids = tuple(sorted(kwargs["workspaces"]))
        self.shutdown_called = False
        self.__class__.instances.append(self)

    def summary(self) -> dict[str, object]:
        return {
            "schema": "PMW_FRONTIER_LONG_JOB_RETENTION_SUMMARY_1",
            "maximum_output_bytes_per_job": self.limits.maximum_output_bytes,
            "maximum_retained_output_bytes_per_life": (
                self.limits.maximum_retained_output_bytes_per_life
            ),
            "life_results": {
                life: {
                    "retained_output_bytes": 0,
                    "job_count": 0,
                    "maximum_retained_output_bytes": (
                        self.limits.maximum_retained_output_bytes_per_life
                    ),
                    "cleanup_status": "PASS",
                    "cleanup_failure_job_ids": [],
                    "evidence_integrity_status": "PASS",
                    "evidence_integrity_failure_job_ids": [],
                    "within_limit": True,
                }
                for life in self.life_ids
            },
        }

    def shutdown(self) -> dict[str, object]:
        self.shutdown_called = True
        return self.summary()


class FakeVerifiers:
    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs
        self.bindings = {
            binding.target_id: binding for binding in kwargs["bindings"]
        }
        self.maximum_calls_per_life = kwargs["maximum_calls_per_life"]

    def summary(self, *, life_ids: tuple[str, ...]) -> dict[str, object]:
        maximum_output = runtime_setup.HOST_MAXIMUM_VERIFIER_OUTPUT_BYTES
        maximum_retained = self.maximum_calls_per_life * maximum_output
        return {
            "schema": "PMW_FRONTIER_VERIFIER_RETENTION_SUMMARY_1",
            "maximum_calls_per_life": self.maximum_calls_per_life,
            "maximum_output_bytes_per_call": maximum_output,
            "maximum_retained_logical_output_bytes_per_life": maximum_retained,
            "life_results": {
                life: {
                    "verifier_call_attempts": 0,
                    "retained_logical_output_bytes": 0,
                    "maximum_retained_logical_output_bytes": maximum_retained,
                    "apparatus_status": "PASS",
                    "apparatus_failure_codes": [],
                    "evidence_integrity_status": "PASS",
                    "evidence_integrity_failure_codes": [],
                    "within_limit": True,
                }
                for life in life_ids
            },
        }


class FakeAuthority:
    instances: list["FakeAuthority"] = []

    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs
        self.__class__.instances.append(self)

    def handlers_for(self, _life_id: str) -> dict[str, object]:
        return {
            name: (lambda _life, _arguments: {})
            for name in EXPECTED_REMOTE_ACTIONS
        }


class FakeBroker:
    instances: list["FakeBroker"] = []

    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs
        self.started = False
        self.stopped = False
        self.__class__.instances.append(self)

    def start(self) -> dict[str, ToolEndpoint]:
        self.started = True
        root = Path(self.kwargs["socket_root"])
        token = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=").decode()
        return {
            life_id: ToolEndpoint(
                life_id=life_id,
                socket_path=(root / f"{life_id}.sock").resolve(),
                channel_ref=f"channel/pmw-frontier/{life_id}",
                channel_token=token,
                allowed_actions=tuple(sorted(EXPECTED_REMOTE_ACTIONS)),
            )
            for life_id in self.kwargs["life_handlers"]
        }

    def stop(self) -> None:
        self.stopped = True


class AssemblyFixture:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.campaign_root = self.root / "campaign"
        self.campaign_root.mkdir()
        for relative in (
            "workspace-template/lakefile.lean",
            "extension/frontier-tools.ts",
            "extension/context-status.ts",
        ):
            path = self.campaign_root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture\n", encoding="utf-8")

        self.source_roots: dict[str, Path] = {}
        for name in runtime_setup.REQUIRED_SOURCE_NAMES:
            path = self.root / f"source-{name}"
            path.mkdir()
            self.source_roots[name] = path
        (self.source_roots["pi_lean_tools"] / "src").mkdir()

        pi_root = self.root / "pi"
        write_pin(pi_root / "dist" / "cli.js", b"// fixture pi\n")
        node = write_pin(self.root / "bin" / "node", b"node\n", executable=True)
        sandbox = write_pin(
            self.root / "bin" / "sandbox-exec", b"sandbox\n", executable=True
        )
        loogle = write_pin(
            self.root / "bin" / "loogle", b"loogle\n", executable=True
        )
        pi_config = self.root / "pi-config"
        settings = write_pin(
            pi_config / "settings.json",
            json.dumps(
                EXPECTED_RUNTIME_POLICY_SETTINGS,
                sort_keys=True,
                separators=(",", ":"),
            ).encode(),
            owner_only=True,
        )
        models = (
            write_pin(pi_config / "models-store.json", b"{}\n", owner_only=True),
            write_pin(
                pi_config / "models.json",
                json.dumps(
                    runtime_setup.EXPECTED_M02_MODELS_CONFIG,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode() + b"\n",
                owner_only=True,
            ),
        )
        credential = write_pin(
            pi_config / "auth.json", oauth_credential_bytes(), owner_only=True
        )
        self.receipt = write_pin(
            self.root / "authority" / "context.json",
            b'{"schema":"TEST_ONLY_NO_AUTHORITY"}\n',
            owner_only=True,
        )
        self.safety = write_pin(
            self.root / "authority" / "safety.json",
            b'{"schema":"TEST_ONLY_NO_AUTHORITY"}\n',
            owner_only=True,
        )
        self.extensions = tuple(
            write_pin(
                self.root / "pinned-extensions" / name,
                b"export default () => {};\n",
            )
            for name in ("context.ts", "frontier.ts", "lean.ts")
        )
        compute_root = self.campaign_root / ".compute-kit-runtime"
        (compute_root / "site-packages").mkdir(parents=True)
        compute_python = write_pin(
            compute_root / "bin" / "python3",
            b"#!/bin/sh\nexit 0\n",
            executable=True,
        )
        compute_manifest = write_pin(
            self.campaign_root / "compute-kit" / "manifest.json",
            b'{"fixture":true}\n',
        )
        self.compute_kit = runtime_setup.ComputeKit(
            campaign_root=self.campaign_root,
            root=compute_root,
            site_packages=compute_root / "site-packages",
            bin_path=compute_root / "bin",
            manifest=compute_manifest,
            python=compute_python,
            tree_sha256=sha256_tree(compute_root),
            kit_id="fixture-kit-v1",
            package_versions={"networkx": "fixture"},
        )
        packages = self.root / "packages"
        packages.mkdir()
        self.runtime = PiRuntimeInputs(
            node=node,
            pi_installation_root=pi_root,
            pi_installation_tree_sha256=sha256_tree(pi_root),
            settings=settings,
            models=models,
            credential=credential,
            pi_config_dir=pi_config,
            sandbox_exec=sandbox,
            loogle_bin=loogle,
            lean_package_source=packages,
            mathlib_commit="9" * 40,
        )
        self.campaign_pin = GitSourcePin(self.campaign_root, "8" * 40)
        self.run_root = self.root / "run"
        self.spec = RuntimeSetupSpec(
            campaign=self.campaign_pin,
            run_root=self.run_root,
            life_ids=("life-a", "life-b"),
            runtime=self.runtime,
            context_safety_manifest=self.safety,
        )
        self.source_pins = {
            name: GitSourcePin(path, str(index + 1) * 40)
            for index, (name, path) in enumerate(sorted(self.source_roots.items()))
        }
        self.campaign = runtime_setup._CampaignInputs(
            manifest={
                "experiment_id": "fixture-campaign",
                "runtime": {
                    "http_proxy": "http://127.0.0.1:7890",
                    "https_proxy": "http://127.0.0.1:7890",
                    "no_proxy": "127.0.0.1,localhost",
                    "tls_ca_bundle_path": "/etc/ssl/cert.pem",
                    "tls_ca_bundle_sha256": "9dae8d76e55cb08991f2b672d58999ea15560d910759c16b544f843bdffbb994",
                    "web_action_total_timeout_milliseconds": 180_000,
                    "submit_artifact_host_timeout_milliseconds": 510_000,
                    "broker_quiescence_timeout_milliseconds": 555_000,
                    "remote_action_deadlines_milliseconds": dict(
                        runtime_setup.FROZEN_REMOTE_ACTION_DEADLINES_MS
                    ),
                },
            },
            manifest_raw=b"{}",
            campaign_tree="7" * 40,
            source_pins=self.source_pins,
            source_records={},
        )
        bindings = tuple(
            TargetVerifierBinding(
                target_id=f"target-{index}",
                target_card_sha256=str(index) * 64,
                verifier_id=f"fixture.verifier{index}.v1",
                manifest_path=f"verifiers/{index}/manifest.json",
                manifest_sha256=str(index + 3) * 64,
                timeout_seconds=420,
                portfolio_role="audited_active",
                strict_stage="active",
                claim_scope="FULL_PROBLEM",
                formalization_level="executable_spec",
                verification_mode="fixture_exact",
                hard_gates_sha256="a" * 64,
            )
            for index in range(1, 4)
        )
        cards = tuple(
            {
                "target_id": binding.target_id,
                "target_card_sha256": binding.target_card_sha256,
                "target_card_ref": (
                    f"target-card/sha256/{binding.target_card_sha256}"
                ),
                "stage": "experimental_eligible",
                "portfolio_role": "audited_active",
                "strict_stage": "active",
                "hard_gates": {
                    "exact_target": "pass",
                    "open_status": "pass",
                    "reproducibility": "pass",
                    "valuable_partial_progress": "pass",
                    "verification_path": "pass",
                },
                "formalization_level": "executable_spec",
                "claim_scope": "FULL_PROBLEM",
                "verification_mode": "fixture_exact",
            }
            for binding in bindings
        )
        self.projection = runtime_setup._ProjectionInputs(
            sha256="6" * 64,
            cards=cards,
            bindings=bindings,
        )

    @staticmethod
    def prepare_workspaces(**kwargs: object):
        root = Path(kwargs["root"])
        root.mkdir(mode=0o700)
        workspaces: dict[str, Path] = {}
        for life_id in kwargs["life_ids"]:
            workspace = root / life_id
            workspace.mkdir(mode=0o700)
            for relative in ("artifacts", "scratch"):
                (workspace / relative).mkdir()
            workspaces[life_id] = workspace
        return workspaces, {
            "schema": "TEST_ONLY_WORKSPACE_FIXTURE",
            "package_names": [],
        }

    def patches(self) -> ExitStack:
        stack = ExitStack()
        stack.enter_context(mock.patch.object(runtime_setup, "PortfolioWorld", FakeWorld))
        stack.enter_context(
            mock.patch.object(
                runtime_setup, "prepare_workspaces", self.prepare_workspaces
            )
        )
        stack.enter_context(
            mock.patch.object(runtime_setup, "ArtifactStore", FakeArtifactStore)
        )
        stack.enter_context(
            mock.patch.object(runtime_setup, "PinnedSearchProvider", FakeSearch)
        )
        stack.enter_context(mock.patch.object(runtime_setup, "SafeWeb", FakeSafeWeb))
        stack.enter_context(
            mock.patch.object(runtime_setup, "LongJobManager", FakeLongJobs)
        )
        stack.enter_context(
            mock.patch.object(runtime_setup, "VerifierRunner", FakeVerifiers)
        )
        stack.enter_context(
            mock.patch.object(runtime_setup, "FrontierToolAuthority", FakeAuthority)
        )
        stack.enter_context(
            mock.patch.object(runtime_setup, "FrontierToolBroker", FakeBroker)
        )
        stack.enter_context(
            mock.patch.object(runtime_setup, "_load_campaign", return_value=self.campaign)
        )
        stack.enter_context(
            mock.patch.object(runtime_setup, "_load_projection", return_value=self.projection)
        )
        stack.enter_context(
            mock.patch.object(runtime_setup, "_validate_runtime_inputs")
        )
        stack.enter_context(
            mock.patch.object(
                runtime_setup,
                "_validate_context_safety",
                return_value=(ContextThresholds(280_000, 300_000, 325_000), self.receipt),
            )
        )
        stack.enter_context(
            mock.patch.object(
                runtime_setup, "_extension_pins", return_value=self.extensions
            )
        )
        stack.enter_context(
            mock.patch.object(
                runtime_setup, "load_compute_kit", return_value=self.compute_kit
            )
        )
        return stack


class RuntimeModelsPolicyTests(unittest.TestCase):
    @staticmethod
    def _copy_policy() -> dict[str, object]:
        return json.loads(json.dumps(runtime_setup.EXPECTED_M02_MODELS_CONFIG))

    @staticmethod
    def _pin(root: Path, value: object, ordinal: int) -> FilePin:
        return write_pin(
            root / f"models-{ordinal}.json",
            json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
            + b"\n",
            owner_only=True,
        )

    def test_exact_isolated_oauth_models_policy_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-models-policy-") as raw:
            pin = self._pin(
                Path(raw), runtime_setup.EXPECTED_M02_MODELS_CONFIG, 0
            )
            runtime_setup._validate_m02_models_config(pin)

    def test_models_policy_rejects_mapping_scope_context_and_api_key_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-models-drift-") as raw:
            root = Path(raw)
            mutations: list[tuple[str, object]] = []

            value = self._copy_policy()
            value["providers"]["openai-codex"]["apiKey"] = "forbidden"
            mutations.append(("api_key", value))

            value = self._copy_policy()
            del value["providers"]["openai-codex"]["modelOverrides"][
                "gpt-5.6-luna"
            ]
            mutations.append(("missing_luna", value))

            value = self._copy_policy()
            value["providers"]["openai-codex"]["modelOverrides"][
                "gpt-5.6-sol"
            ]["contextWindow"] = 371_999
            mutations.append(("wrong_context", value))

            value = self._copy_policy()
            value["providers"]["openai-codex"]["modelOverrides"][
                "gpt-5.6-sol"
            ]["thinkingLevelMap"] = {"max": "ultra"}
            mutations.append(("wrong_sol_mapping", value))

            value = self._copy_policy()
            value["providers"]["openai-codex"]["modelOverrides"][
                "gpt-5.6-terra"
            ]["thinkingLevelMap"] = {"max": "max"}
            mutations.append(("mapping_leaks_to_terra", value))

            value = self._copy_policy()
            value["providers"]["openai-codex"]["modelOverrides"][
                "gpt-5.6-sol"
            ]["extra"] = True
            mutations.append(("sol_extra_key", value))

            for ordinal, (label, value) in enumerate(mutations, start=1):
                with self.subTest(label=label), self.assertRaisesRegex(
                    RuntimeSetupError, "PI_RUNTIME_MODELS_POLICY_MISMATCH"
                ):
                    runtime_setup._validate_m02_models_config(
                        self._pin(root, value, ordinal)
                    )


class RuntimeAssemblyTests(unittest.TestCase):
    def setUp(self) -> None:
        FakeBroker.instances.clear()
        FakeLongJobs.instances.clear()
        FakeAuthority.instances.clear()

    def test_extension_order_puts_context_gate_before_transport_accounting(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-extension-order-") as raw:
            root = Path(raw).resolve()
            campaign_root = root / "campaign"
            lean_root = root / "pi-lean-tools"
            for path in (
                campaign_root / "extension" / "context-status.ts",
                campaign_root / "extension" / "frontier-tools.ts",
                lean_root / "extensions" / "lean-tools.ts",
            ):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(path.name, encoding="utf-8")
            campaign_pin = GitSourcePin(campaign_root, "1" * 40)
            lean_pin = GitSourcePin(lean_root, "2" * 40)
            campaign = runtime_setup._CampaignInputs(
                manifest={},
                manifest_raw=b"{}",
                campaign_tree="3" * 40,
                source_pins={"pi_lean_tools": lean_pin},
                source_records={},
            )

            def committed(source: GitSourcePin, relative: str, **_kwargs: object) -> bytes:
                return (source.root / relative).read_bytes()

            with mock.patch.object(
                runtime_setup, "_committed_file", side_effect=committed
            ):
                pins = runtime_setup._extension_pins(
                    mock.Mock(campaign=campaign_pin), campaign
                )

            self.assertEqual(
                [pin.path.name for pin in pins],
                ["context-status.ts", "frontier-tools.ts", "lean-tools.ts"],
            )

    def test_exact_dormant_assembly_and_read_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-setup-") as raw:
            fixture = AssemblyFixture(Path(raw))
            with fixture.patches():
                assembly = assemble_zero_model_runtime(fixture.spec)

            self.assertFalse(assembly.live_launch_authorized)
            self.assertEqual(assembly.model_calls, 0)
            self.assertEqual(assembly.network_calls, 0)
            self.assertEqual(
                assembly.eligible_target_ids,
                ("target-1", "target-2", "target-3"),
            )
            self.assertEqual(set(assembly.sessions), {"life-a", "life-b"})
            self.assertTrue(all(not session._started for session in assembly.sessions.values()))
            self.assertEqual(len(EXPECTED_TOOL_NAMES), 34)
            self.assertEqual(len(EXPECTED_EXTENSION_COMMANDS), 3)

            descriptors: list[int] = []
            for life_id, config in assembly.configs.items():
                self.assertEqual(config.expected_tool_names, EXPECTED_TOOL_NAMES)
                self.assertEqual(
                    config.required_extension_commands, EXPECTED_EXTENSION_COMMANDS
                )
                self.assertEqual(len(config.extensions), 3)
                self.assertEqual(
                    [pin.path.name for pin in config.extensions],
                    ["context.ts", "frontier.ts", "lean.ts"],
                )
                self.assertTrue(config.context_capability_trusted)
                self.assertEqual(config.context_window_tokens, 372_000)
                self.assertEqual(
                    config.context_thresholds,
                    ContextThresholds(280_000, 300_000, 325_000),
                )
                self.assertEqual(config.s0_phase_timeout_seconds, 1_200)
                self.assertEqual(config.s1_phase_timeout_seconds, 14_400)
                self.assertEqual(config.life_wall_timeout_seconds, 15_600)
                self.assertIn("--no-context-files", config.argv)
                self.assertIn("--no-builtin-tools", config.argv)
                self.assertEqual(len(config.pass_fds), 1)
                descriptor = config.pass_fds[0]
                descriptors.append(descriptor)
                os.fstat(descriptor)
                self.assertFalse(os.get_inheritable(descriptor))
                overlay = config.environment_overlay
                self.assertEqual(overlay["PMW_TOOL_TOKEN_FD"], str(descriptor))
                self.assertNotIn("channel_token", json.dumps(dict(overlay)))
                self.assertEqual(
                    overlay["PMW_TOOL_ALLOWLIST"], ",".join(EXPECTED_TOOL_NAMES)
                )
                self.assertEqual(
                    overlay["PMW_TOOL_OUTPUT_DIR"],
                    str(assembly.workspaces[life_id] / ".pmw-tool-output"),
                )
                self.assertEqual(
                    overlay["PMW_TOOL_OUTPUT_AUDIT_PATH"],
                    str(
                        assembly.run_root / "evidence" / life_id
                        / f"{life_id}.tool-output-capture.jsonl"
                    ),
                )
                self.assertTrue(
                    (assembly.workspaces[life_id] / ".pmw-tool-output").is_dir()
                )
                self.assertEqual(overlay["PMW_BASH_OUTPUT_CAP"], "1048576")
                self.assertEqual(
                    overlay["PMW_MAXIMUM_RETAINED_TOOL_OUTPUT_BYTES_PER_LIFE"],
                    "67108864",
                )
                self.assertEqual(
                    overlay["PMW_BASH_PROJECTION_BYTES_PER_STREAM"], "4096"
                )
                self.assertEqual(
                    overlay["PMW_TOOL_OUTPUT_READ_MAXIMUM_BYTES"], "16384"
                )
                self.assertEqual(
                    overlay["PMW_TOOL_RESULT_CONTEXT_MAXIMUM_BYTES"], "32768"
                )
                self.assertEqual(overlay["PI_LEAN_TOOLS_ROUTE_NEUTRAL"], "1")
                self.assertEqual(
                    overlay["PMW_COMPUTE_KIT_BIN"], str(fixture.compute_kit.bin_path)
                )
                self.assertEqual(
                    overlay["PMW_COMPUTE_KIT_SITE_PACKAGES"],
                    str(fixture.compute_kit.site_packages),
                )
                self.assertEqual(
                    overlay["PMW_COMPUTE_KIT_TREE_SHA256"],
                    fixture.compute_kit.tree_sha256,
                )
                self.assertEqual(overlay["HTTP_PROXY"], "http://127.0.0.1:7890")
                self.assertEqual(overlay["HTTPS_PROXY"], "http://127.0.0.1:7890")
                self.assertEqual(overlay["NO_PROXY"], "127.0.0.1,localhost")
                self.assertEqual(
                    overlay["PMW_PROVIDER_TRANSPORT_AUDIT_PATH"],
                    str(
                        assembly.run_root
                        / "evidence"
                        / life_id
                        / f"{life_id}.provider-transport.jsonl"
                    ),
                )
                self.assertEqual(
                    overlay["PMW_PROVIDER_REQUEST_ATTEMPT_CAP"], "516"
                )
                self.assertEqual(
                    overlay["PMW_EXPECTED_PROVIDER_REASONING_EFFORT"], "max"
                )
                self.assertEqual(
                    overlay["PMW_RUNTIME_CACHE_ROOT"],
                    str(assembly.runtime_cache_roots[life_id]),
                )
                self.assertEqual(config.provider_request_attempt_cap, 516)
                self.assertEqual(
                    overlay["PMW_PI_AUTH_FILE_PATH"],
                    str(fixture.runtime.credential.path),
                )
                self.assertEqual(
                    overlay["PMW_PI_AUTH_FILE_SHA256"],
                    fixture.runtime.credential.sha256,
                )
                for removed_direct_count_field in (
                    "PMW_INPUT_TOKEN_COUNT_AUDIT_PATH",
                    "PMW_INPUT_TOKEN_COUNT_REQUEST_CAP",
                    "PMW_INPUT_COUNT_TLS_CA_BUNDLE",
                    "PMW_INPUT_COUNT_TLS_CA_BUNDLE_SHA256",
                ):
                    self.assertNotIn(removed_direct_count_field, overlay)
                self.assertEqual(
                    overlay["PMW_PI_INSTALLATION_ROOT"],
                    str(fixture.runtime.pi_installation_root),
                )
                self.assertEqual(
                    overlay["PI_LEAN_TOOLS_STRIP_HOST_CONTROL_ENV"], "1"
                )
                profile = assembly.sandbox_profiles[life_id].read_text()
                self.assertIn("(deny network*)", profile)
                self.assertIn(str(Path.home().resolve()), profile)
                self.assertIn(str(fixture.campaign_root), profile)
                self.assertIn(str(assembly.workspaces[life_id]), profile)
                self.assertIn(str(assembly.runtime_cache_roots[life_id]), profile)
                self.assertIn(str(fixture.runtime.lean_package_source), profile)
                self.assertIn(str(fixture.runtime.loogle_bin.path.parent), profile)
                self.assertIn(str(fixture.compute_kit.root), profile)
                peer = "life-b" if life_id == "life-a" else "life-a"
                self.assertNotIn(str(assembly.workspaces[peer]), profile)
                self.assertNotIn(str(assembly.runtime_cache_roots[peer]), profile)

            broker = FakeBroker.instances[-1]
            jobs = FakeLongJobs.instances[-1]
            self.assertIs(jobs.kwargs["workspace_quota"], assembly.workspace_quota)
            self.assertIs(
                jobs.kwargs["runtime_cache_quota"], assembly.runtime_cache_quota
            )
            self.assertEqual(
                jobs.kwargs["runtime_cache_roots"], assembly.runtime_cache_roots
            )
            self.assertEqual(
                set(assembly.workspace_quota_initial_audits),
                {"life-a", "life-b"},
            )
            self.assertEqual(
                assembly.configs["life-a"].workspace_quota,
                assembly.workspace_quota,
            )
            self.assertEqual(
                set(assembly.runtime_cache_quota_initial_audits),
                {"life-a", "life-b"},
            )
            self.assertIs(
                assembly.configs["life-a"].runtime_cache_quota,
                assembly.runtime_cache_quota,
            )
            environments = jobs.kwargs["environments"]
            self.assertEqual(set(environments), {"life-a", "life-b"})
            for life_id, environment in environments.items():
                self.assertEqual(
                    environment["HOME"],
                    str(assembly.runtime_cache_roots[life_id] / "home"),
                )
                self.assertEqual(
                    environment["WORKSPACE"], str(assembly.workspaces[life_id])
                )
                self.assertNotIn("OPENAI_API_KEY", environment)
                self.assertEqual(
                    assembly.configs[life_id].environment_overlay[
                        "PMW_WORKSPACE_MAXIMUM_TOTAL_BYTES"
                    ],
                    str(4 * 1024**3),
                )
                self.assertEqual(
                    environment["PYTHONPATH"], str(fixture.compute_kit.site_packages)
                )
                self.assertTrue(
                    environment["PATH"].startswith(str(fixture.compute_kit.bin_path))
                )
            self.assertTrue(broker.started)
            assembly.close()
            self.assertTrue(broker.stopped)
            self.assertTrue(jobs.shutdown_called)
            settlement = assembly.run_root / "evidence" / "workspace-quota" / "settlement.json"
            self.assertTrue(settlement.is_file())
            cache_settlement = (
                assembly.run_root
                / "evidence"
                / "runtime-cache-quota"
                / "settlement.json"
            )
            self.assertTrue(cache_settlement.is_file())
            for descriptor in descriptors:
                with self.assertRaises(OSError):
                    os.fstat(descriptor)
            assembly.close()

    def test_eligible_target_filter_restricts_world_and_verifiers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-setup-") as raw:
            fixture = AssemblyFixture(Path(raw))
            selected = replace(
                fixture.spec,
                eligible_target_ids=("target-2",),
            )
            with fixture.patches():
                assembly = assemble_zero_model_runtime(selected)
            try:
                self.assertEqual(assembly.eligible_target_ids, ("target-2",))
                cards = assembly.world.kwargs["active_target_cards"]
                self.assertEqual(
                    [card["target_id"] for card in cards],
                    ["target-2"],
                )
                self.assertEqual(set(assembly.verifiers.bindings), {"target-2"})
                authority = FakeAuthority.instances[-1]
                self.assertEqual(authority.kwargs["fixed_target_id"], "target-2")
            finally:
                assembly.close()

    def test_workspace_failed_closed_settlement_propagates_from_runtime_close(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-setup-") as raw:
            fixture = AssemblyFixture(Path(raw))
            with fixture.patches():
                assembly = assemble_zero_model_runtime(fixture.spec)
            failed_workspace = {
                "schema": "PMW_FRONTIER_WORKSPACE_QUOTA_WAVE_SETTLEMENT_1",
                "life_results": {
                    life: {"status": "FAILED_CLOSED"}
                    for life in assembly.sessions
                },
            }
            with mock.patch.object(
                assembly.workspace_quota, "close", return_value=failed_workspace
            ):
                with self.assertRaisesRegex(
                    RuntimeSetupError, "RUNTIME_CLEANUP_FAILED"
                ):
                    assembly.close()
            self.assertEqual(
                assembly.resource_settlement["status"], "FAILED_CLOSED"
            )
            self.assertIn(
                "workspace-quota:FAILED_CLOSED",
                assembly.resource_settlement["failure_codes"],
            )

    def test_surface_drift_fails_before_creating_run_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-setup-") as raw:
            fixture = AssemblyFixture(Path(raw))
            drifted = frozenset(EXPECTED_REMOTE_ACTIONS - {"web_search"})
            with mock.patch.object(runtime_setup, "REMOTE_ACTIONS", drifted):
                with self.assertRaisesRegex(
                    RuntimeSetupError, "REMOTE_TOOL_SURFACE_DRIFT"
                ):
                    assemble_zero_model_runtime(fixture.spec)
            self.assertFalse(fixture.run_root.exists())

    def test_partial_assembly_failure_closes_tokens_and_host_services(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-runtime-setup-") as raw:
            fixture = AssemblyFixture(Path(raw))
            observed_fds: list[int] = []
            real_token_pipe = runtime_setup._token_pipe

            def recording_pipe(endpoint: ToolEndpoint):
                descriptor, cleanup = real_token_pipe(endpoint)
                observed_fds.append(descriptor)
                return descriptor, cleanup

            calls = 0

            class FailingSession:
                def __init__(self, _config: object) -> None:
                    nonlocal calls
                    calls += 1
                    if calls == 2:
                        raise RuntimeError("fixture failure")

            with fixture.patches() as stack:
                stack.enter_context(
                    mock.patch.object(runtime_setup, "_token_pipe", recording_pipe)
                )
                stack.enter_context(
                    mock.patch.object(
                        runtime_setup, "PersistentPiSession", FailingSession
                    )
                )
                with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                    assemble_zero_model_runtime(fixture.spec)
            self.assertEqual(len(observed_fds), 2)
            for descriptor in observed_fds:
                with self.assertRaises(OSError):
                    os.fstat(descriptor)
            self.assertTrue(FakeBroker.instances[-1].stopped)
            self.assertTrue(FakeLongJobs.instances[-1].shutdown_called)


class SourcePinTests(unittest.TestCase):
    def test_clean_exact_pin_passes_and_untracked_state_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-source-pin-") as raw:
            pin = git_fixture(Path(raw) / "source")
            tree = runtime_setup._audit_git_pin(pin, label="fixture")
            self.assertRegex(tree, r"^[0-9a-f]{40}$")
            (pin.root / "untracked.txt").write_text("drift\n", encoding="utf-8")
            with self.assertRaises(RuntimeSetupError) as raised:
                runtime_setup._audit_git_pin(pin, label="fixture")
            self.assertEqual(raised.exception.code, "SOURCE_PIN_DIRTY")


class ProjectionBindingTests(unittest.TestCase):
    def _frontier(self, root: Path):
        root.mkdir()
        git(root, "init", "-q")
        metadata: dict[int, dict[str, object]] = {}
        active_rows = []
        for index in range(1, 4):
            relative = f"verifiers/target-{index}/manifest.json"
            path = root / relative
            path.parent.mkdir(parents=True)
            checker_relative = f"verifiers/target-{index}/check.py"
            checker_raw = b"#!/usr/bin/env python3\nraise SystemExit(1)\n"
            checker_path = root / checker_relative
            checker_path.write_bytes(checker_raw)
            checker_path.chmod(0o755)
            source_artifacts = [{
                "path": checker_relative,
                "bytes": len(checker_raw),
                "sha256": hashlib.sha256(checker_raw).hexdigest(),
            }]
            raw = json.dumps({
                "binds_verification_mode": "fixture_exact",
                "fixture": index,
                "timeout_seconds": 420,
                "source_artifacts": source_artifacts,
            }, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            path.write_bytes(raw)
            candidate_relative = f"targets/target-{index}/candidate.schema.json"
            candidate_path = root / candidate_relative
            candidate_path.parent.mkdir(parents=True)
            candidate = {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": False,
            }
            candidate_raw = json.dumps(
                candidate, sort_keys=True, separators=(",", ":")
            ).encode() + b"\n"
            candidate_path.write_bytes(candidate_raw)
            candidate_binding = {
                "path": candidate_relative,
                "bytes": len(candidate_raw),
                "sha256": hashlib.sha256(candidate_raw).hexdigest(),
            }
            card_relative = f"targets/target-{index}/target-card.json"
            card = {
                "schema": "AMF_TARGET_CARD_1",
                "problem_id": f"target-{index}",
                "problem_card_sha256": "a" * 64,
                "canonical_statement": f"Fixture statement {index}.",
                "source_revision": "fixture-revision",
                "claim_scope": "FINITE_INSTANCE",
                "success_criterion": "Produce an exact fixture certificate.",
                "partial_progress_criterion": "Retain a bounded lemma.",
                "stop_conditions": ["Stop at the fixture limit."],
                "candidate_schema": candidate_binding,
                "verifier_id": f"fixture.target{index}.v1",
            }
            card_raw = json.dumps(
                card, sort_keys=True, separators=(",", ":")
            ).encode() + b"\n"
            (root / card_relative).write_bytes(card_raw)
            card_sha = hashlib.sha256(card_raw).hexdigest()
            metadata[index] = {
                "manifest_path": relative,
                "manifest_sha256": hashlib.sha256(raw).hexdigest(),
                "source_artifacts": source_artifacts,
                "candidate": candidate,
                "candidate_binding": candidate_binding,
                "card_sha256": card_sha,
            }
            active_rows.append({
                "problem_id": f"target-{index}",
                "problem_card_sha256": "a" * 64,
                "target_card": {
                    "path": card_relative,
                    "bytes": len(card_raw),
                    "sha256": card_sha,
                },
                "verification_mode": "fixture_exact",
                "verifier_id": f"fixture.target{index}.v1",
                "claim_scope": "FINITE_INSTANCE",
                "role": "audited_active",
                "strict_stage": "active",
                "formalization_level": "executable_spec",
                "hard_gates": {
                    "exact_target": "pass",
                    "open_status": "pass",
                    "reproducibility": "pass",
                    "valuable_partial_progress": "pass",
                    "verification_path": "pass",
                },
            })
        active = {
            "schema": "AMF_EXPERIMENTAL_PORTFOLIO_1",
            "source_schema_version": 1,
            "problem_card_schema": "AMF_PROBLEM_CARD_1",
            "as_of": "2026-08-14",
            "problem_catalog_sha256": "c" * 64,
            "verifier_registry_sha256": "d" * 64,
            "targets": active_rows,
            "summary": {
                "audited_active": 3,
                "experimental_active": 0,
                "total": 3,
                "verifier_regression_only": 0,
            },
        }
        active["portfolio_ref"] = "experimental-portfolio/sha256/" + hashlib.sha256(
            runtime_setup._canonical({
                "domain": "AMF_EXPERIMENTAL_PORTFOLIO_1", "value": active,
            })
        ).hexdigest()
        active_path = root / "data" / "experimental-portfolio.json"
        active_path.parent.mkdir()
        active_raw = json.dumps(
            active, sort_keys=True, separators=(",", ":")
        ).encode() + b"\n"
        active_path.write_bytes(active_raw)
        git(root, "add", ".")
        git(root, "commit", "-q", "-m", "frontier fixture")
        pin = GitSourcePin(root.resolve(), git(root, "rev-parse", "HEAD"))
        return pin, active_raw, metadata

    def _campaign_projection(
        self,
        root: Path,
        *,
        frontier: GitSourcePin,
        active_raw: bytes,
        metadata: dict[int, dict[str, object]],
        forbidden: bool,
    ) -> tuple[GitSourcePin, runtime_setup._CampaignInputs]:
        root.mkdir()
        git(root, "init", "-q")
        targets = []
        for index in range(1, 4):
            entry = metadata[index]
            baseline: dict[str, object] = {
                "evidence_tier": "AUDITED_ACTIVE_RECEIPTS_VALIDATED",
                "status_statement": "The fixture target remains open.",
                "baseline_facts": ["One neutral fixture fact."],
                "known_route_baselines": [],
                "verification_caveats": ["Timeout is inconclusive."],
                "provenance_caveats": ["Refresh novelty before publication."],
            }
            if forbidden and index == 1:
                baseline["recommendation"] = "fixture curator leak"
            card_sha = entry["card_sha256"]
            candidate_binding = entry["candidate_binding"]
            targets.append({
                "target_id": f"target-{index}",
                "portfolio_role": "audited_active",
                "strict_stage": "active",
                "hard_gates": {
                    "exact_target": "pass",
                    "open_status": "pass",
                    "reproducibility": "pass",
                    "valuable_partial_progress": "pass",
                    "verification_path": "pass",
                },
                "formalization_level": "executable_spec",
                "claim_scope": "FINITE_INSTANCE",
                "verification_mode": "fixture_exact",
                "problem_card_sha256": "a" * 64,
                "target_card_ref": f"target-card/sha256/{card_sha}",
                "target_card_sha256": card_sha,
                "canonical_statement": f"Fixture statement {index}.",
                "source_revision": "fixture-revision",
                "research_context": baseline,
                "success_condition": "Produce an exact fixture certificate.",
                "partial_success_conditions": ["Retain a bounded lemma."],
                "verification_contract": {
                    "kind": "EXACT_EXECUTABLE",
                    "verifier_id": f"fixture.target{index}.v1",
                    "manifest_path": entry["manifest_path"],
                    "manifest_sha256": entry["manifest_sha256"],
                    "registry_path": "data/verifiers.json",
                    "registry_sha256": "d" * 64,
                    "source_artifacts": entry["source_artifacts"],
                },
                "candidate_contract": {
                    "media_type": "application/schema+json",
                    "source_path": candidate_binding["path"],
                    "source_sha256": candidate_binding["sha256"],
                    "source_bytes": candidate_binding["bytes"],
                    "schema": entry["candidate"],
                },
                "budget_contract": {
                    "provenance": "CAMPAIGN_HOST_CONTRACT_NOT_AMF_RECEIPT",
                    "limits": dict(runtime_setup.FROZEN_BUDGET_LIMITS),
                    "maximum_artifact_bytes": 67_108_864,
                    "retain_failures": True,
                    "stop_conditions": list(runtime_setup.FROZEN_BUDGET_STOP_CONDITIONS),
                },
                "stop_conditions": ["Stop at the fixture limit."],
                "risks": ["Fixture-only risk."],
            })
        excluded = [
            "fit",
            "recommendation",
            "selection_note_zh",
        ]
        projection = {
            "schema": "PMW_NEUTRAL_EXPERIMENTAL_TARGET_PROJECTION_3",
            "campaign_id": "fixture-campaign",
            "source": {
                "repository": "agent-math-frontier",
                "git_commit": frontier.commit,
                "path": "data/experimental-portfolio.json",
                "sha256": hashlib.sha256(active_raw).hexdigest(),
                "problem_catalog_path": "data/problems.json",
                "problem_catalog_sha256": "c" * 64,
                "verifier_registry_path": "data/verifiers.json",
                "verifier_registry_sha256": "d" * 64,
                "audited_active_portfolio_path": "data/active-portfolio.json",
                "audited_active_portfolio_sha256": "e" * 64,
            },
            "selection_stage": "experimental_eligible",
            "projection_policy": "EXPERIMENTAL_ELIGIBLE_AGENT_NEUTRAL_V3_OAUTH",
            "ordering": "TARGET_ID_ASCENDING",
            "excluded_fields": excluded,
            "eligible_target_count": 3,
            "audited_active_count": 3,
            "experimental_active_count": 0,
            "targets": targets,
        }
        projection_path = root / "portfolio" / "eligible-targets.json"
        projection_path.parent.mkdir()
        projection_path.write_bytes(
            json.dumps(projection, sort_keys=True, separators=(",", ":")).encode()
            + b"\n"
        )
        git(root, "add", ".")
        git(root, "commit", "-q", "-m", "projection fixture")
        campaign_pin = GitSourcePin(root.resolve(), git(root, "rev-parse", "HEAD"))
        source_record = {
            "path": str(frontier.root),
            "git_commit": frontier.commit,
            "experimental_portfolio_path": "data/experimental-portfolio.json",
            "experimental_portfolio_sha256": hashlib.sha256(active_raw).hexdigest(),
            "experimental_portfolio_ref": json.loads(active_raw)["portfolio_ref"],
            "problems_path": "data/problems.json",
            "problems_sha256": "f" * 64,
            "problem_catalog_canonical_sha256": "c" * 64,
            "verifiers_path": "data/verifiers.json",
            "verifiers_sha256": "1" * 64,
            "verifier_registry_canonical_sha256": "d" * 64,
            "audited_active_portfolio_path": "data/active-portfolio.json",
            "audited_active_portfolio_sha256": "e" * 64,
        }
        campaign = runtime_setup._CampaignInputs(
            manifest={
                "experiment_id": "fixture-campaign",
                "portfolio": {
                    "projection_path": "portfolio/eligible-targets.json",
                    "required_target_count": 3,
                    "role_counts": {
                        "audited_active": 3,
                        "experimental_active": 0,
                    },
                    "agent_visible_excluded_fields": excluded,
                },
            },
            manifest_raw=b"{}",
            campaign_tree="1" * 40,
            source_pins={"agent_math_frontier": frontier},
            source_records={"agent_math_frontier": source_record},
        )
        return campaign_pin, campaign

    def test_active_projection_derives_exact_verifier_bindings_and_rejects_leaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-projection-setup-") as raw:
            root = Path(raw).resolve()
            frontier, active_raw, metadata = self._frontier(root / "frontier")
            pin, campaign = self._campaign_projection(
                root / "campaign-valid",
                frontier=frontier,
                active_raw=active_raw,
                metadata=metadata,
                forbidden=False,
            )
            result = runtime_setup._load_projection(
                campaign, mock.Mock(campaign=pin)
            )
            self.assertEqual(len(result.cards), 3)
            self.assertTrue(all(
                card["stage"] == "experimental_eligible"
                for card in result.cards
            ))
            self.assertEqual(
                [binding.target_id for binding in result.bindings],
                ["target-1", "target-2", "target-3"],
            )

            bad_pin, bad_campaign = self._campaign_projection(
                root / "campaign-bad",
                frontier=frontier,
                active_raw=active_raw,
                metadata=metadata,
                forbidden=True,
            )
            with self.assertRaises(RuntimeSetupError) as raised:
                runtime_setup._load_projection(
                    bad_campaign, mock.Mock(campaign=bad_pin)
                )
            self.assertEqual(raised.exception.code, "PORTFOLIO_NOT_NEUTRAL")

    def test_frozen_fourteen_target_projection_crosses_runtime_target_validation(self) -> None:
        campaign_root = Path(__file__).resolve().parents[1]
        projection = json.loads(
            (campaign_root / "portfolio" / "eligible-targets.json").read_bytes()
        )
        campaign = json.loads((campaign_root / "campaign.json").read_bytes())
        portfolio = campaign["portfolio"]
        self.assertEqual(
            portfolio["agent_visible_excluded_fields"],
            projection["excluded_fields"],
        )
        self.assertEqual(
            portfolio["required_target_count"],
            projection["eligible_target_count"],
        )
        self.assertEqual(
            portfolio["role_counts"],
            {
                "audited_active": projection["audited_active_count"],
                "experimental_active": projection["experimental_active_count"],
            },
        )
        source = projection["source"]
        frontier_root = Path(
            campaign["source_pins"]["agent_math_frontier"]["path"]
        )
        frontier = GitSourcePin(frontier_root, source["git_commit"])
        validated = [
            runtime_setup._validate_projection_target(target, frontier=frontier)
            for target in projection["targets"]
        ]
        self.assertEqual(len(validated), 14)
        self.assertEqual(
            {card["portfolio_role"] for card, _binding in validated},
            {"audited_active", "experimental_active"},
        )
        self.assertTrue(
            all(card["stage"] == "experimental_eligible" for card, _ in validated)
        )
        unknown_gate_target = json.loads(json.dumps(projection["targets"][0]))
        unknown_gate_target["hard_gates"]["open_status"] = "unknown"
        unknown_card, _unknown_binding = runtime_setup._validate_projection_target(
            unknown_gate_target, frontier=frontier
        )
        self.assertEqual(unknown_card["hard_gates"]["open_status"], "unknown")


class ContextSafetyTests(unittest.TestCase):
    def _fixture(self, root: Path):
        campaign_root = root / "campaign"
        for index, relative in enumerate(APPARATUS_PATHS):
            path = campaign_root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(f"context fixture {index}\n".encode("ascii"))
        credential = write_pin(
            root / "pi-config" / "auth.json",
            oauth_credential_bytes(),
            owner_only=True,
        )
        dummy = write_pin(root / "bin" / "dummy", b"dummy\n", executable=True)
        settings = write_pin(
            root / "pi-config" / "settings.json", b"{}\n", owner_only=True
        )
        models = (
            write_pin(root / "pi-config" / "models.json", b"{}\n", owner_only=True),
            write_pin(
                root / "pi-config" / "models-store.json", b"{}\n", owner_only=True
            ),
        )
        pi_root = root / "pi"
        (pi_root / "dist").mkdir(parents=True)
        (pi_root / "dist" / "cli.js").write_text("fixture\n")
        packages = root / "packages"
        packages.mkdir()
        runtime = PiRuntimeInputs(
            node=dummy,
            pi_installation_root=pi_root,
            pi_installation_tree_sha256="1" * 64,
            settings=settings,
            models=models,
            credential=credential,
            pi_config_dir=settings.path.parent,
            sandbox_exec=dummy,
            loogle_bin=dummy,
            lean_package_source=packages,
            mathlib_commit="1" * 40,
        )
        campaign_commit = "a" * 40
        campaign_tree = "b" * 40
        manifest_raw = b'{"fixture":"campaign"}\n'
        receipt_path = root / "authority" / "context.json"
        apparatus = runtime_setup._context_apparatus_sha256(campaign_root)
        self.assertEqual(apparatus, context_apparatus_sha256(campaign_root))
        oauth_identity = runtime_setup.openai_codex_credential_identity(
            runtime.pi_config_dir,
            minimum_validity_seconds=runtime_setup.OAUTH_MINIMUM_VALIDITY_SECONDS,
        )
        sentinels = [
            {
                "position": position,
                "expected_sha256": str(index) * 64,
                "observed_sha256": str(index) * 64,
                "exact": True,
            }
            for index, position in enumerate(
                ("TEN_PERCENT", "MIDDLE", "NINETY_PERCENT"), start=1
            )
        ]
        audit_rows = [
            {"kind": "extension_loaded"},
            {
                "kind": "before_provider_request",
                "provider_reasoning_effort": "max",
                "provider_reasoning_effort_validated": True,
            },
            {
                "kind": "raw_http_request",
                "request_id": 1,
                "method": "POST",
                "origin": "https://chatgpt.com",
                "path": "/backend-api/codex/responses",
                "query_present": False,
            },
            {"kind": "raw_http_send_headers", "request_id": 1},
            {
                "kind": "raw_http_response_headers",
                "request_id": 1,
                "status": 200,
            },
            {
                "kind": "raw_http_request",
                "request_id": 2,
                "method": "CONNECT",
                "origin": "http://127.0.0.1:7890",
                "path": "chatgpt.com:443",
                "query_present": False,
            },
            {"kind": "raw_http_send_headers", "request_id": 2},
            {
                "kind": "raw_http_request",
                "request_id": 3,
                "method": "CONNECT",
                "origin": "http://127.0.0.1:7890",
                "path": "chatgpt.com:443",
                "query_present": False,
            },
            {"kind": "raw_http_send_headers", "request_id": 3},
            {"kind": "after_provider_response", "status": 200},
        ]
        audit_raw = b"".join(
            json.dumps(
                {
                    "schema": "PMW_CANARY_TRANSPORT_AUDIT_EVENT_4",
                    "nonce_sha256": "7" * 64,
                    "sequence": sequence,
                    **row,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode() + b"\n"
            for sequence, row in enumerate(audit_rows, start=1)
        )
        audit_path = root / "authority" / "context-transport-audit.jsonl"
        audit_pin = write_pin(audit_path, audit_raw, owner_only=True)
        receipt = {
            "schema": "PMW_PI_CONTEXT_CAPABILITY_PROBE_6",
            "status": "PASS",
            "generated_at": "2026-08-14T00:00:00Z",
            "provider": runtime.provider,
            "model": runtime.model,
            "api": runtime.api,
            "base_url": runtime.base_url,
            "auth_type": "oauth",
            "account_id_sha256": oauth_identity.account_id_sha256,
            "pi_settings_sha256": settings.sha256,
            "node_file_sha256": dummy.sha256,
            "pi_installation_tree_sha256": runtime.pi_installation_tree_sha256,
            "pi_models_sha256": models[0].sha256,
            "pi_models_store_sha256": models[1].sha256,
            "transport_audit_extension_sha256": sha256_file(
                campaign_root / "extension" / "context-canary-audit.ts"
            ),
            "canary_consent_sha256": "5" * 64,
            "generation_transport": "PI_RPC_OPENAI_CODEX_OAUTH_SSE",
            "measurement_authority": "OPENAI_CODEX_PROVIDER_REPORTED_USAGE",
            "capability": runtime_setup.OAUTH_CONTEXT_CAPABILITY,
            "claim_scope": "OBSERVED_ACCEPTED_INPUT_LOWER_BOUND_ONLY",
            "one_million_context_claimed": False,
            "provider_evidence_sha256": "4" * 64,
            "apparatus_sha256": apparatus,
            "configured_context_window_tokens": runtime.context_window_tokens,
            "operational_input_cap_tokens": 325_000,
            "runtime_maximum_output_tokens": runtime.maximum_output_tokens,
            "probe_thinking_level": "max",
            "thinking_level_mapping": "PI_MAX_TO_PROVIDER_MAX_IDENTITY",
            "oauth_minimum_validity_seconds_at_preflight": (
                runtime_setup.OAUTH_MINIMUM_VALIDITY_SECONDS
            ),
            "oauth_refresh_during_canary": False,
            "observed_input_tokens": 350_000,
            "provider_reported_output_tokens": 12,
            "provider_reported_total_tokens": 350_012,
            "posthoc_output_token_limit": 512,
            "posthoc_output_token_limit_passed": True,
            "sentinel_count": 3,
            "all_sentinels_exact": True,
            "sentinels": sentinels,
            "input_token_count_request_count": 0,
            "model_call_count": 1,
            "provider_response_count": 1,
            "retry_count": 0,
            "tool_call_count": 0,
            "cache_read_tokens": 0,
            "cache_write_tokens": 0,
            "automatic_compaction": False,
            "session_reuse": False,
            "isolated_owner_only_cwd": True,
            "campaign_project_pi_absent": True,
            "transport_audit_schema": "PMW_CANARY_TRANSPORT_AUDIT_EVENT_4",
            "transport_audit_sha256": audit_pin.sha256,
            "before_provider_request_count": 1,
            "provider_reasoning_effort": "max",
            "provider_reasoning_effort_validated": True,
            "after_provider_response_count": 1,
            "raw_http_event_count": 7,
            "raw_http_request_count": 3,
            "provider_application_request_count": 1,
            "provider_application_send_headers_count": 1,
            "provider_application_response_headers_count": 1,
            "provider_application_response_status": 200,
            "provider_application_post_response_error_count": 0,
            "provider_application_method": "POST",
            "provider_application_origin": "https://chatgpt.com",
            "provider_application_path": "/backend-api/codex/responses",
            "proxy_connect_request_count": 2,
            "proxy_connect_send_headers_count": 2,
            "proxy_connect_response_headers_count": 0,
            "proxy_connect_request_error_count": 0,
            "proxy_connect_request_maximum": 8,
            "proxy_connect_method": "CONNECT",
            "proxy_connect_origin": "http://127.0.0.1:7890",
            "proxy_connect_path": "chatgpt.com:443",
            "disallowed_raw_http_request_count": 0,
            "campaign_state_unchanged": True,
            "campaign_git_head": campaign_commit,
            "campaign_git_tree": campaign_tree,
            "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
        }
        receipt_raw = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
        receipt_pin = write_pin(receipt_path, receipt_raw, owner_only=True)
        attempt = {
            "schema": "PMW_PI_CONTEXT_CAPABILITY_PROBE_ATTEMPT_6",
            "status": "PASS",
            "capability": runtime_setup.OAUTH_CONTEXT_CAPABILITY,
            "probe_thinking_level": "max",
            "provider_reasoning_effort": "max",
            "thinking_level_mapping": "PI_MAX_TO_PROVIDER_MAX_IDENTITY",
            "report_sha256": receipt_pin.sha256,
            "account_id_sha256": receipt["account_id_sha256"],
            "pi_settings_sha256": receipt["pi_settings_sha256"],
            "node_file_sha256": receipt["node_file_sha256"],
            "pi_installation_tree_sha256": receipt[
                "pi_installation_tree_sha256"
            ],
            "pi_models_sha256": receipt["pi_models_sha256"],
            "pi_models_store_sha256": receipt["pi_models_store_sha256"],
            "transport_audit_extension_sha256": receipt[
                "transport_audit_extension_sha256"
            ],
            "transport_audit_sha256": receipt["transport_audit_sha256"],
            "canary_consent_sha256": receipt["canary_consent_sha256"],
            "apparatus_sha256": apparatus,
            "campaign_git_head": campaign_commit,
            "campaign_git_tree": campaign_tree,
            "prompt_or_sentinel_material_persisted": False,
        }
        write_pin(
            receipt_path.with_name("context-attempt.json"),
            json.dumps(attempt, sort_keys=True, separators=(",", ":")).encode(),
            owner_only=True,
        )
        safety = {
            "schema": "PMW_CONTEXT_SAFETY_MANIFEST_1",
            "thresholds": {
                "checkpoint_tokens": 280_000,
                "finalize_tokens": 300_000,
                "hard_stop_tokens": 325_000,
            },
            "capability_receipt": {
                "path": str(receipt_path),
                "sha256": receipt_pin.sha256,
                "expected_capability": runtime_setup.OAUTH_CONTEXT_CAPABILITY,
            },
        }
        safety_pin = write_pin(
            root / "authority" / "safety.json",
            json.dumps(safety, sort_keys=True, separators=(",", ":")).encode(),
            owner_only=True,
        )
        campaign = runtime_setup._CampaignInputs(
            manifest={
                "runtime": {
                    "context_capability_receipt_path": str(receipt_path),
                    "context_capability_attempt_path": str(
                        receipt_path.with_name("context-attempt.json")
                    ),
                    "context_canary_transport_audit_path": str(audit_path),
                }
            },
            manifest_raw=manifest_raw,
            campaign_tree=campaign_tree,
            source_pins={},
            source_records={},
        )
        spec = RuntimeSetupSpec(
            campaign=GitSourcePin(campaign_root.resolve(), campaign_commit),
            run_root=root / "run",
            life_ids=("life-a",),
            runtime=runtime,
            context_safety_manifest=safety_pin,
        )
        return spec, campaign, receipt_path

    def test_full_trusted_binding_passes_and_byte_drift_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-context-setup-") as raw:
            spec, campaign, receipt_path = self._fixture(Path(raw).resolve())
            thresholds, receipt_pin = runtime_setup._validate_context_safety(
                spec, campaign
            )
            self.assertEqual(thresholds, ContextThresholds(280_000, 300_000, 325_000))
            self.assertEqual(receipt_pin.path, receipt_path)
            receipt_path.write_bytes(receipt_path.read_bytes() + b"\n")
            os.chmod(receipt_path, 0o600)
            with self.assertRaises(RuntimeSetupError):
                runtime_setup._validate_context_safety(spec, campaign)

    def test_context_attempt_uses_explicit_campaign_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-context-setup-") as raw:
            spec, campaign, _receipt_path = self._fixture(Path(raw).resolve())
            campaign.manifest["runtime"]["context_capability_attempt_path"] = str(
                Path(raw).resolve() / "authority" / "wrong-attempt.json"
            )
            with self.assertRaises(RuntimeSetupError):
                runtime_setup._validate_context_safety(spec, campaign)

    def test_legacy_v3_receipt_is_rejected_after_repinning(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-context-setup-") as raw:
            spec, campaign, receipt_path = self._fixture(Path(raw).resolve())
            receipt = json.loads(receipt_path.read_bytes())
            receipt["schema"] = "PMW_PI_CONTEXT_CAPABILITY_PROBE_3"
            receipt_pin = write_pin(
                receipt_path,
                json.dumps(
                    receipt, sort_keys=True, separators=(",", ":")
                ).encode(),
                owner_only=True,
            )

            attempt_path = receipt_path.with_name("context-attempt.json")
            attempt = json.loads(attempt_path.read_bytes())
            attempt["report_sha256"] = receipt_pin.sha256
            write_pin(
                attempt_path,
                json.dumps(
                    attempt, sort_keys=True, separators=(",", ":")
                ).encode(),
                owner_only=True,
            )

            safety_path = spec.context_safety_manifest.path
            safety = json.loads(safety_path.read_bytes())
            safety["capability_receipt"]["sha256"] = receipt_pin.sha256
            safety_pin = write_pin(
                safety_path,
                json.dumps(
                    safety, sort_keys=True, separators=(",", ":")
                ).encode(),
                owner_only=True,
            )
            spec = replace(spec, context_safety_manifest=safety_pin)

            with self.assertRaises(RuntimeSetupError):
                runtime_setup._validate_context_safety(spec, campaign)


if __name__ == "__main__":
    unittest.main()

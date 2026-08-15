from __future__ import annotations

import os
from pathlib import Path
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from host.long_jobs import LongJobError, LongJobLimits, LongJobManager
from host.compute_kit import load_compute_kit
from host.runtime_cache_quota import RuntimeCacheQuotaManager
from host.sandboxing import research_environment
from host.workspace_quota import WorkspaceQuotaLimits, WorkspaceQuotaManager


ROOT = Path(__file__).resolve().parents[1]


class LongJobTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pmw-long-jobs-")
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        self.workspace_b = self.root / "workspace-b"
        self.workspace.mkdir()
        self.workspace_b.mkdir()
        self.runtime_cache = self.root / "runtime-cache"
        self.runtime_cache_b = self.root / "runtime-cache-b"
        self.runtime_cache.mkdir(mode=0o700)
        self.runtime_cache_b.mkdir(mode=0o700)
        os.chmod(self.runtime_cache, 0o700)
        os.chmod(self.runtime_cache_b, 0o700)
        self.sandbox = self.root / "allow.sb"
        self.sandbox.write_text("(version 1)\n(allow default)\n", encoding="utf-8")
        self.compute_kit = load_compute_kit(ROOT, run_smoke=False)
        self.quota = WorkspaceQuotaManager(
            audit_root=self.root / "workspace-quota",
            workspaces={"life-a": self.workspace, "life-b": self.workspace_b},
            limits=WorkspaceQuotaLimits(
                maximum_total_bytes=1_048_576,
                maximum_entries=1_000,
                maximum_file_bytes=524_288,
                audit_interval_seconds=0.05,
            ),
        )
        self.cache_quota = RuntimeCacheQuotaManager(
            audit_root=self.root / "runtime-cache-quota",
            cache_roots={
                "life-a": self.runtime_cache,
                "life-b": self.runtime_cache_b,
            },
            limits=WorkspaceQuotaLimits(
                maximum_total_bytes=1_048_576,
                maximum_entries=1_000,
                maximum_file_bytes=524_288,
                audit_interval_seconds=0.05,
            ),
        )
        self.manager = LongJobManager(
            jobs_root=self.root / "host-jobs",
            workspaces={"life-a": self.workspace, "life-b": self.workspace_b},
            sandbox_exec=Path("/usr/bin/sandbox-exec"),
            sandbox_profiles={"life-a": self.sandbox, "life-b": self.sandbox},
            environments={
                life_id: research_environment(
                    workspace=(
                        self.workspace if life_id == "life-a" else self.workspace_b
                    ),
                    runtime_cache=(
                        self.runtime_cache
                        if life_id == "life-a"
                        else self.runtime_cache_b
                    ),
                    compute_kit_root=self.compute_kit.root,
                    compute_kit_site_packages=self.compute_kit.site_packages,
                )
                for life_id in ("life-a", "life-b")
            },
            workspace_quota=self.quota,
            runtime_cache_roots={
                "life-a": self.runtime_cache,
                "life-b": self.runtime_cache_b,
            },
            runtime_cache_quota=self.cache_quota,
            limits=LongJobLimits(
                maximum_concurrent_total=2,
                maximum_concurrent_per_life=1,
                maximum_command_bytes=1_000,
                maximum_output_bytes=2_048,
                maximum_retained_output_bytes_per_life=3_072,
                maximum_tail_bytes=256,
                maximum_wall_seconds=5,
                terminate_grace_seconds=0.2,
            ),
        )

    def tearDown(self) -> None:
        self.manager.shutdown()
        self.cache_quota.close()
        self.quota.close()
        self.temporary.cleanup()

    def wait(self, life_id: str, job_id: str) -> dict[str, object]:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            value = self.manager.status(life_id=life_id, job_id=job_id, wait_ms=100)
            if value["state"] != "RUNNING":
                return value
        self.fail("job did not settle")

    def test_completion_is_bounded_and_persisted(self) -> None:
        started = self.manager.start(
            life_id="life-a", command="printf 'exact-result\\n'", timeout_seconds=2
        )
        result = self.wait("life-a", str(started["job_id"]))
        self.assertEqual(result["state"], "COMPLETED")
        self.assertEqual(result["exit_code"], 0)
        self.assertIn("exact-result", result["tail"])
        state_path = next((self.root / "host-jobs" / "life-a").glob("*.json"))
        self.assertIn('"state":"COMPLETED"', state_path.read_text(encoding="utf-8"))

    def test_start_deadline_expires_before_any_process_is_spawned(self) -> None:
        def slow_audit(**_kwargs: object) -> dict[str, object]:
            time.sleep(0.05)
            return {}

        with (
            mock.patch.object(
                self.manager, "_audit_workspace", side_effect=slow_audit
            ),
            mock.patch.object(
                LongJobManager, "START_TOTAL_TIMEOUT_SECONDS", 0.01
            ),
            self.assertRaisesRegex(LongJobError, "START_TOTAL_TIMEOUT"),
        ):
            self.manager.start(
                life_id="life-a", command="sleep 1", timeout_seconds=2
            )
        self.assertEqual(self.manager._jobs, {})

    def test_status_never_returns_success_after_total_deadline(self) -> None:
        started = self.manager.start(
            life_id="life-a", command="sleep 2", timeout_seconds=3
        )

        def slow_audit(**_kwargs: object) -> dict[str, object]:
            time.sleep(0.06)
            return {}

        with (
            mock.patch.object(
                self.manager, "_audit_workspace", side_effect=slow_audit
            ),
            mock.patch.object(
                LongJobManager, "STATUS_TOTAL_TIMEOUT_SECONDS", 0.03
            ),
            self.assertRaisesRegex(LongJobError, "STATUS_TOTAL_TIMEOUT"),
        ):
            self.manager.status(
                life_id="life-a", job_id=str(started["job_id"]), wait_ms=0
            )

    def test_pinned_compute_kit_is_available_to_durable_job(self) -> None:
        started = self.manager.start(
            life_id="life-a",
            command=(
                "python3 -c 'import networkx; "
                "from pysat.solvers import Solver; "
                "s=Solver(name=\"glucose4\",bootstrap_with=[[1],[-1]]); "
                "print(networkx.__version__,s.solve()); s.delete()'"
            ),
            timeout_seconds=4,
        )
        result = self.wait("life-a", str(started["job_id"]))
        self.assertEqual(result["state"], "COMPLETED", result)
        self.assertIn("3.6.1 False", result["tail"])

    def test_output_limit_kills_and_caps_retained_bytes(self) -> None:
        started = self.manager.start(
            life_id="life-a",
            command="yes x | head -c 100000",
            timeout_seconds=2,
        )
        result = self.wait("life-a", str(started["job_id"]))
        self.assertEqual(result["state"], "OUTPUT_LIMIT_EXCEEDED")
        self.assertEqual(result["output_bytes"], 2_048)
        log = next((self.root / "host-jobs" / "life-a").glob("*.log"))
        self.assertEqual(log.stat().st_size, 2_048)
        self.assertLessEqual(len(str(result["tail"]).encode()), 256)

    def test_multiple_jobs_share_one_retained_output_budget_per_life(self) -> None:
        first = self.manager.start(
            life_id="life-a",
            command="yes a | head -c 2048",
            timeout_seconds=2,
        )
        first_result = self.wait("life-a", str(first["job_id"]))
        self.assertEqual(first_result["output_bytes"], 2_048)
        second = self.manager.start(
            life_id="life-a",
            command="yes b | head -c 2048",
            timeout_seconds=2,
        )
        second_result = self.wait("life-a", str(second["job_id"]))
        self.assertEqual(
            second_result["state"], "RETAINED_OUTPUT_LIFE_LIMIT_EXCEEDED"
        )
        self.assertEqual(second_result["output_bytes"], 1_024)
        summary = self.manager.summary()
        self.assertEqual(
            summary["life_results"]["life-a"]["retained_output_bytes"], 3_072
        )

    def test_cancel_and_owner_isolation(self) -> None:
        started = self.manager.start(
            life_id="life-a", command="sleep 4", timeout_seconds=5
        )
        job_id = str(started["job_id"])
        with self.assertRaisesRegex(LongJobError, "UNKNOWN_JOB"):
            self.manager.status(life_id="life-b", job_id=job_id)
        self.manager.cancel(life_id="life-a", job_id=job_id)
        self.assertEqual(self.wait("life-a", job_id)["state"], "CANCELLED")

    def test_concurrency_and_timeout_are_enforced(self) -> None:
        first = self.manager.start(
            life_id="life-a", command="sleep 4", timeout_seconds=1
        )
        with self.assertRaisesRegex(LongJobError, "LIFE_CONCURRENCY_LIMIT"):
            self.manager.start(
                life_id="life-a", command="printf second", timeout_seconds=1
            )
        result = self.wait("life-a", str(first["job_id"]))
        self.assertEqual(result["state"], "TIMEOUT")

    def test_exited_leader_does_not_leave_background_process_group(self) -> None:
        started = self.manager.start(
            life_id="life-a",
            command=(
                "/usr/bin/python3 -c 'import os,time; child=os.fork(); "
                "time.sleep(5) if child == 0 else None'"
            ),
            timeout_seconds=4,
        )
        result = self.wait("life-a", str(started["job_id"]))
        self.assertEqual(result["state"], "PROCESS_TREE_LEAK")
        self.assertTrue(result["process_tree_cleanup"])
        self.assertTrue(result["cleanup_complete"])

    def test_detached_descendant_group_is_observed_and_cleaned(self) -> None:
        started = self.manager.start(
            life_id="life-a",
            command=(
                "/usr/bin/python3 -c 'import os,time; child=os.fork(); "
                "(os.setsid(),time.sleep(5)) if child == 0 else time.sleep(.5)'"
            ),
            timeout_seconds=3,
        )
        result = self.wait("life-a", str(started["job_id"]))
        self.assertEqual(result["state"], "PROCESS_TREE_LEAK", result)
        self.assertGreaterEqual(result["known_process_group_count"], 2)
        self.assertTrue(result["cleanup_complete"])
        self.assertIsNone(result["cleanup_failure"])

    def test_surviving_group_and_permission_error_fail_closed(self) -> None:
        fake = types.SimpleNamespace(
            process=types.SimpleNamespace(pid=987654, poll=lambda: None),
            lock=threading.RLock(),
            known_process_groups={987654},
            process_group_scan_count=0,
            cleanup_attempted=False,
            cleanup_complete=False,
            cleanup_failure=None,
            process_tree_cleanup=False,
            forced_termination=False,
        )
        with (
            mock.patch.object(
                self.manager, "_remember_descendant_process_groups"
            ),
            mock.patch.object(self.manager, "_group_exists", return_value=True),
            mock.patch.object(
                self.manager,
                "_wait_for_groups_absent",
                return_value=(987654,),
            ),
            mock.patch("host.long_jobs.os.killpg"),
        ):
            with self.assertRaisesRegex(
                LongJobError, "PROCESS_GROUP_CLEANUP_FAILED"
            ):
                self.manager._terminate_process_group(fake)
        self.assertEqual(fake.cleanup_failure, "PROCESS_GROUP_CLEANUP_FAILED")
        self.assertFalse(fake.cleanup_complete)

        fake.cleanup_failure = None
        with (
            mock.patch.object(
                self.manager, "_remember_descendant_process_groups"
            ),
            mock.patch.object(self.manager, "_group_exists", return_value=True),
            mock.patch.object(
                self.manager,
                "_wait_for_groups_absent",
                return_value=(987654,),
            ),
            mock.patch(
                "host.long_jobs.os.killpg",
                side_effect=PermissionError("denied"),
            ),
        ):
            with self.assertRaisesRegex(
                LongJobError, "PROCESS_GROUP_CLEANUP_FAILED"
            ):
                self.manager._terminate_process_group(fake)
        self.assertEqual(
            fake.cleanup_failure, "PROCESS_GROUP_SIGNAL_PERMISSION_DENIED"
        )

    def test_cleanup_failure_latches_into_summary_and_shutdown(self) -> None:
        started = self.manager.start(
            life_id="life-a", command="printf done", timeout_seconds=2
        )
        self.wait("life-a", str(started["job_id"]))
        job = self.manager._jobs[str(started["job_id"])]
        with job.lock:
            job.cleanup_failure = "FIXTURE_CLEANUP_FAILURE"
            job.cleanup_complete = False
        summary = self.manager.summary()
        self.assertEqual(
            summary["life_results"]["life-a"]["cleanup_status"],
            "FAILED_CLOSED",
        )
        self.assertFalse(summary["life_results"]["life-a"]["within_limit"])
        with self.assertRaisesRegex(LongJobError, "SHUTDOWN_INCOMPLETE"):
            self.manager.shutdown()
        # Restore only so the fixture's tearDown can release its temporary
        # directory; production failures are intentionally never cleared.
        with job.lock:
            job.cleanup_failure = None
            job.cleanup_complete = True

    def test_terminal_log_or_state_tampering_fails_evidence_settlement(self) -> None:
        started = self.manager.start(
            life_id="life-a", command="printf immutable", timeout_seconds=2
        )
        self.wait("life-a", str(started["job_id"]))
        job = self.manager._jobs[str(started["job_id"])]
        original_log = job.log_path.read_bytes()
        job.log_path.write_bytes(original_log + b"tamper")
        summary = self.manager.summary()
        row = summary["life_results"]["life-a"]
        self.assertEqual(row["evidence_integrity_status"], "FAILED_CLOSED")
        self.assertFalse(row["within_limit"])
        # Restore the fixture so ordinary tearDown can prove a clean shutdown.
        job.log_path.write_bytes(original_log)
        os.chmod(job.log_path, 0o600)
        self.assertEqual(
            self.manager.summary()["life_results"]["life-a"][
                "evidence_integrity_status"
            ],
            "PASS",
        )

    def test_provider_credentials_are_rejected_from_job_environment(self) -> None:
        quota = WorkspaceQuotaManager(
            audit_root=self.root / "forbidden-quota",
            workspaces={"life-a": self.workspace},
        )
        cache_root = self.root / "forbidden-runtime-cache"
        cache_root.mkdir(mode=0o700)
        os.chmod(cache_root, 0o700)
        cache_quota = RuntimeCacheQuotaManager(
            audit_root=self.root / "forbidden-runtime-cache-quota",
            cache_roots={"life-a": cache_root},
            limits=WorkspaceQuotaLimits(),
        )
        forbidden_environment = research_environment(
            workspace=self.workspace,
            runtime_cache=cache_root,
        )
        forbidden_environment["OPENAI_API_KEY"] = "secret"
        with self.assertRaisesRegex(LongJobError, "authentication material"):
            LongJobManager(
                jobs_root=self.root / "forbidden-jobs",
                workspaces={"life-a": self.workspace},
                sandbox_exec=Path("/usr/bin/sandbox-exec"),
                sandbox_profiles={"life-a": self.sandbox},
                environments={"life-a": forbidden_environment},
                workspace_quota=quota,
                runtime_cache_roots={"life-a": cache_root},
                runtime_cache_quota=cache_quota,
                limits=LongJobLimits(),
            )
        cache_quota.close()
        quota.close()

    def test_cache_environment_drift_is_rejected(self) -> None:
        for index, variable in enumerate(
            ("CLANG_MODULE_CACHE_PATH", "SWIFT_MODULECACHE_PATH")
        ):
            with self.subTest(variable=variable):
                environment = research_environment(
                    workspace=self.workspace,
                    runtime_cache=self.runtime_cache,
                )
                environment[variable] = str(self.workspace)
                with self.assertRaisesRegex(LongJobError, "INVALID_CONFIG"):
                    LongJobManager(
                        jobs_root=self.root / f"drift-jobs-{index}",
                        workspaces={"life-a": self.workspace},
                        sandbox_exec=Path("/usr/bin/sandbox-exec"),
                        sandbox_profiles={"life-a": self.sandbox},
                        environments={"life-a": environment},
                        workspace_quota=self.quota,
                        runtime_cache_roots={"life-a": self.runtime_cache},
                        runtime_cache_quota=self.cache_quota,
                        limits=LongJobLimits(),
                    )

    def test_runtime_cache_root_must_not_overlap_workspace(self) -> None:
        child = self.workspace / "cache-child"
        child.mkdir()
        for index, cache_root in enumerate((self.workspace, child, self.root)):
            with self.subTest(cache_root=cache_root):
                environment = research_environment(
                    workspace=self.workspace,
                    runtime_cache=self.runtime_cache,
                )
                with self.assertRaisesRegex(LongJobError, "isolated from workspace"):
                    LongJobManager(
                        jobs_root=self.root / f"overlap-jobs-{index}",
                        workspaces={"life-a": self.workspace},
                        sandbox_exec=Path("/usr/bin/sandbox-exec"),
                        sandbox_profiles={"life-a": self.sandbox},
                        environments={"life-a": environment},
                        workspace_quota=self.quota,
                        runtime_cache_roots={"life-a": cache_root},
                        runtime_cache_quota=self.cache_quota,
                        limits=LongJobLimits(),
                    )

    def test_runtime_cache_symlink_loop_is_rejected_with_typed_error(self) -> None:
        loop = self.root / "cache-loop"
        loop.symlink_to(loop.name)
        environment = research_environment(
            workspace=self.workspace,
            runtime_cache=self.runtime_cache,
        )
        with self.assertRaisesRegex(LongJobError, "runtime cache root is unavailable"):
            LongJobManager(
                jobs_root=self.root / "loop-jobs",
                workspaces={"life-a": self.workspace},
                sandbox_exec=Path("/usr/bin/sandbox-exec"),
                sandbox_profiles={"life-a": self.sandbox},
                environments={"life-a": environment},
                workspace_quota=self.quota,
                runtime_cache_roots={"life-a": loop},
                runtime_cache_quota=self.cache_quota,
                limits=LongJobLimits(),
            )

    def test_uses_non_login_shell_and_per_life_home(self) -> None:
        marker = self.runtime_cache / "home" / ".zshenv"
        marker.write_text("print SHOULD_NOT_BE_READ\n", encoding="utf-8")
        started = self.manager.start(
            life_id="life-a",
            command="printf '%s\\n%s\\n' \"$HOME\" \"$WORKSPACE\"",
            timeout_seconds=2,
        )
        result = self.wait("life-a", str(started["job_id"]))
        self.assertEqual(result["state"], "COMPLETED")
        self.assertNotIn("SHOULD_NOT_BE_READ", result["tail"])
        self.assertIn(str(self.runtime_cache / "home"), result["tail"])
        self.assertIn(str(self.workspace), result["tail"])

    def test_workspace_quota_violation_kills_job_group_and_is_persisted(self) -> None:
        started = self.manager.start(
            life_id="life-a",
            command=(
                "/usr/bin/python3 -c 'from pathlib import Path; import time; "
                "Path(\"oversize.bin\").write_bytes(b\"x\"*600000); time.sleep(3)'"
            ),
            timeout_seconds=4,
        )
        result = self.wait("life-a", str(started["job_id"]))
        self.assertEqual(result["state"], "WORKSPACE_QUOTA_EXCEEDED")
        self.assertEqual(
            result["workspace_quota_failure_code"],
            "WORKSPACE_FILE_SIZE_EXCEEDED",
        )
        self.assertIsNotNone(result["workspace_quota_audit_sha256"])
        state_path = next((self.root / "host-jobs" / "life-a").glob("*.json"))
        state = state_path.read_text(encoding="utf-8")
        self.assertIn('"state":"WORKSPACE_QUOTA_EXCEEDED"', state)

    def test_runtime_cache_quota_violation_kills_job_group_and_is_persisted(self) -> None:
        started = self.manager.start(
            life_id="life-a",
            command=(
                "/usr/bin/python3 -c 'from pathlib import Path; import os,time; "
                "Path(os.environ[\"PMW_RUNTIME_CACHE_ROOT\"],\"oversize.bin\")"
                ".write_bytes(b\"x\"*600000); time.sleep(3)'"
            ),
            timeout_seconds=4,
        )
        result = self.wait("life-a", str(started["job_id"]))
        self.assertEqual(result["state"], "RUNTIME_CACHE_QUOTA_EXCEEDED")
        self.assertEqual(
            result["runtime_cache_quota_failure_code"],
            "RUNTIME_CACHE_FILE_SIZE_EXCEEDED",
        )
        self.assertIsNotNone(result["runtime_cache_quota_audit_sha256"])
        state_path = sorted(
            (self.root / "host-jobs" / "life-a").glob("*.json")
        )[-1]
        state = state_path.read_text(encoding="utf-8")
        self.assertIn('"state":"RUNTIME_CACHE_QUOTA_EXCEEDED"', state)


if __name__ == "__main__":
    unittest.main()

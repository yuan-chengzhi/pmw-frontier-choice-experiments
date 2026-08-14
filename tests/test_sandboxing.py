from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from host.sandboxing import research_environment, run_sandboxed_probe, write_profile
from host.compute_kit import load_compute_kit


SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(SANDBOX_EXEC.is_file(), "macOS sandbox-exec unavailable")
class SandboxingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pmw-frontier-sandbox-")
        self.root = Path(self.temporary.name)
        self.life_a = self.root / "life-a"
        self.life_b = self.root / "life-b"
        self.secret = self.root / "credential-store"
        self.host_state = self.root / "host-state"
        for selected in (self.life_a, self.life_b, self.secret, self.host_state):
            selected.mkdir()
        (self.life_a / "scratch").mkdir()
        (self.life_b / "peer.txt").write_text("peer-secret", encoding="utf-8")
        (self.secret / "auth.json").write_text("credential-secret", encoding="utf-8")
        (self.host_state / "world.json").write_text("host-secret", encoding="utf-8")
        self.profile = self.root / "life-a.sb"
        self.compute_kit = load_compute_kit(ROOT, run_smoke=False)
        write_profile(
            self.profile,
            write_roots=(self.life_a,),
            denied_read_roots=(self.life_b, self.secret, self.host_state),
            protected_read_roots=(self.root, ROOT),
            allowed_read_roots=(self.life_a, self.compute_kit.root),
            network=False,
        )
        self.environment = research_environment(
            workspace=self.life_a,
            compute_kit_root=self.compute_kit.root,
            compute_kit_site_packages=self.compute_kit.site_packages,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def probe(self, command: str) -> dict[str, object]:
        return run_sandboxed_probe(
            sandbox_exec=SANDBOX_EXEC,
            profile=self.profile,
            command=("/bin/zsh", "-f", "-c", command),
            cwd=self.life_a,
            environment=self.environment,
            timeout_seconds=20,
        )

    def test_local_research_tools_and_workspace_write_are_allowed(self) -> None:
        result = self.probe(
            "python3 -c 'print(6*7)' && git --version && node --version "
            "&& lean --version && printf allowed > scratch/probe.txt"
        )
        self.assertEqual(result["exit_code"], 0, result)
        self.assertIn("42", result["stdout"])
        self.assertEqual((self.life_a / "scratch" / "probe.txt").read_text(), "allowed")

    def test_pinned_math_packages_and_sat_are_available_but_immutable(self) -> None:
        result = self.probe(
            "python3 -c 'import networkx,sympy; from pysat.solvers import Solver; "
            "s=Solver(name=\"glucose4\",bootstrap_with=[[1],[-1]]); "
            "print(networkx.__version__,sympy.__version__,s.solve()); s.delete()'"
        )
        self.assertEqual(result["exit_code"], 0, result)
        self.assertIn("3.6.1 1.14.0 False", result["stdout"])
        attempted = self.probe(
            f"printf tamper > {json.dumps(str(self.compute_kit.root / 'tamper.txt'))}"
        )
        self.assertNotEqual(attempted["exit_code"], 0, attempted)
        self.assertFalse((self.compute_kit.root / "tamper.txt").exists())

    def test_denies_credentials_peer_workspace_host_state_and_outside_write(self) -> None:
        paths = (
            self.secret / "auth.json",
            self.life_b / "peer.txt",
            self.host_state / "world.json",
        )
        for path in paths:
            result = self.probe(f"/bin/cat {json.dumps(str(path))}")
            self.assertNotEqual(result["exit_code"], 0, (path, result))
            self.assertNotIn("secret", result["stdout"])
        outside = self.root / "outside.txt"
        result = self.probe(f"printf escaped > {json.dumps(str(outside))}")
        self.assertNotEqual(result["exit_code"], 0, result)
        self.assertFalse(outside.exists())

    def test_denies_direct_network_and_cross_sandbox_process_inspection(self) -> None:
        network = self.probe(
            "python3 -c 'import socket; socket.create_connection((\"1.1.1.1\",443),1)'"
        )
        self.assertNotEqual(network["exit_code"], 0, network)
        inspection = self.probe(f"/bin/ps -p {os.getpid()} -o command=")
        self.assertNotEqual(inspection["exit_code"], 0, inspection)


if __name__ == "__main__":
    unittest.main()

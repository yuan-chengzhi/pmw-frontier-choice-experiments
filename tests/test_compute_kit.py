from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from host.compute_kit import ComputeKitError, load_compute_kit, load_manifest
from scripts.build_compute_kit import _materialize


ROOT = Path(__file__).resolve().parents[1]


class ComputeKitTests(unittest.TestCase):
    def test_real_host_pin_imports_and_sat_smoke(self) -> None:
        kit = load_compute_kit(ROOT, run_smoke=True)
        self.assertEqual(
            kit.tree_sha256,
            "af195fc42b0221a3ab8ff9d86592801b37cd605573356a7562ba12a6504da873",
        )
        self.assertEqual(
            dict(kit.package_versions),
            {
                "mpmath": "1.3.0",
                "networkx": "3.6.1",
                "python-sat": "1.8.dev24",
                "six": "1.17.0",
                "sympy": "1.14.0",
            },
        )

    def test_offline_rebuild_reproduces_exact_tree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-compute-kit-build-") as raw:
            root = Path(raw).resolve()
            (root / "compute-kit").mkdir()
            shutil.copyfile(
                ROOT / "compute-kit" / "manifest.json",
                root / "compute-kit" / "manifest.json",
            )
            cache = root / ".compute-kit-cache" / "wheels"
            cache.mkdir(parents=True)
            manifest, _pin = load_manifest(root)
            for package in manifest["packages"]:
                assert type(package) is dict
                source = ROOT / ".compute-kit-cache" / "wheels" / package["wheel_filename"]
                os.link(source, cache / package["wheel_filename"])
            observed = _materialize(
                root, allow_download=False, enforce_expected_tree=True
            )
            self.assertEqual(
                observed,
                manifest["layout"]["runtime_tree_sha256"],
            )
            self.assertEqual(load_compute_kit(root).tree_sha256, observed)

    def test_manifest_and_runtime_drift_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pmw-compute-kit-drift-") as raw:
            root = Path(raw).resolve()
            manifest_path = root / "compute-kit" / "manifest.json"
            manifest_path.parent.mkdir()
            value = json.loads((ROOT / "compute-kit" / "manifest.json").read_text())
            value["packages"][0]["wheel_sha256"] = "not-a-digest"
            manifest_path.write_text(json.dumps(value), encoding="utf-8")
            with self.assertRaisesRegex(
                ComputeKitError, "COMPUTE_KIT_MANIFEST_INVALID"
            ):
                load_manifest(root)


if __name__ == "__main__":
    unittest.main()

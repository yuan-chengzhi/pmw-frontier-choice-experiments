from __future__ import annotations

from pathlib import Path
import os
import subprocess
import tempfile
import time
import unittest

from host.search_provider import PinnedSearchProvider, SearchProviderError


class SearchProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "source"
        source = self.root / "world_kernel" / "search.py"
        source.parent.mkdir(parents=True)
        source.write_text(
            "import os\n"
            "def web_search(*, query, num_results):\n"
            " return {'ok': True, 'provider': os.environ.get('WK_SEARCH_PROVIDER','auto'), 'results': [{'title': query, 'url': 'https://example.com', 'snippet': str(num_results)}]}\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=self.root, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.root, check=True)
        subprocess.run(["git", "add", "."], cwd=self.root, check=True)
        subprocess.run(["git", "commit", "-qm", "fixture"], cwd=self.root, check=True)
        self.commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.root, text=True
        ).strip()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_exact_pinned_module_and_provider_binding(self) -> None:
        provider = PinnedSearchProvider(
            source_root=self.root,
            source_commit=self.commit,
            provider="duckduckgo",
        )
        result = provider.web_search(query="frontier", num_results=3)
        self.assertEqual(result["provider"], "duckduckgo")
        self.assertEqual(result["results"][0]["title"], "frontier")

    def test_checked_out_source_drift_is_rejected(self) -> None:
        (self.root / "world_kernel" / "search.py").write_text(
            "def web_search(**kwargs): return {}\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(SearchProviderError, "SOURCE_DRIFT"):
            PinnedSearchProvider(
                source_root=self.root,
                source_commit=self.commit,
                provider="none",
            )

    def test_total_timeout_terminates_worker_process_group(self) -> None:
        source = self.root / "world_kernel" / "search.py"
        source.write_text(
            "import os, time\n"
            "def web_search(*, query, num_results):\n"
            " child = os.fork()\n"
            " if child == 0:\n"
            "  time.sleep(60); os._exit(0)\n"
            " open(query, 'w').write(str(child))\n"
            " time.sleep(60)\n"
            " return {'ok': True, 'provider': 'fixture', 'results': []}\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=self.root, check=True)
        subprocess.run(["git", "commit", "-qm", "slow fixture"], cwd=self.root, check=True)
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.root, text=True
        ).strip()
        pid_path = Path(self.temporary.name) / "search-child.pid"
        provider = PinnedSearchProvider(
            source_root=self.root,
            source_commit=commit,
            provider="none",
            timeout_seconds=1,
            total_timeout_seconds=1,
        )
        with self.assertRaisesRegex(SearchProviderError, "TOTAL_TIMEOUT"):
            provider.web_search(query=str(pid_path), num_results=1)
        child = int(pid_path.read_text(encoding="ascii"))
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(child, 0)
            except ProcessLookupError:
                break
            time.sleep(0.02)
        else:
            self.fail("search worker descendant survived total-timeout cleanup")


if __name__ == "__main__":
    unittest.main()

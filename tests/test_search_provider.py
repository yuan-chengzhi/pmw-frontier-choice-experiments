from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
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


if __name__ == "__main__":
    unittest.main()

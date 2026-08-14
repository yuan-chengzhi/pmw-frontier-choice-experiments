"""Load the exact pinned world-kernel search implementation as a host service.

Search credentials remain in the campaign host environment.  The Pi agent
reaches this object only through ``SafeWeb`` and the authenticated tool broker;
the source file and Git revision are rechecked before import.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
from typing import Mapping

from host.safe_web import _loopback_http_proxy


_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_PROVIDERS = frozenset({"auto", "duckduckgo", "tavily", "exa", "perplexity", "none"})
_SOURCE_RELATIVE = "world_kernel/search.py"
_MAXIMUM_WORKER_RESPONSE_BYTES = 262_144
_WORKER = r"""
import hashlib, importlib.util, json, pathlib, sys
request = json.loads(sys.stdin.buffer.read().decode('utf-8'))
path = pathlib.Path(request['source_path'])
raw = path.read_bytes()
if hashlib.sha256(raw).hexdigest() != request['source_sha256']:
    raise SystemExit(91)
spec = importlib.util.spec_from_file_location('pmw_pinned_search_worker', path)
if spec is None or spec.loader is None:
    raise SystemExit(92)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
value = module.web_search(query=request['query'], num_results=request['num_results'])
encoded = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':'), sort_keys=True).encode('utf-8')
if len(encoded) > 262144:
    raise SystemExit(93)
sys.stdout.buffer.write(encoded)
"""


class SearchProviderError(RuntimeError):
    pass


def _git(root: Path, *arguments: str, binary: bool = False) -> str | bytes:
    completed = subprocess.run(
        ["/usr/bin/git", "-C", str(root), *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=20,
        env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
    )
    if completed.returncode != 0:
        raise SearchProviderError("PINNED_SEARCH_SOURCE_UNAVAILABLE")
    if binary:
        return completed.stdout
    return completed.stdout.decode("utf-8", errors="strict").strip()


class PinnedSearchProvider:
    def __init__(
        self,
        *,
        source_root: Path,
        source_commit: str,
        provider: str = "auto",
        timeout_seconds: int = 30,
        total_timeout_seconds: int = 30,
        http_proxy: str | None = None,
        https_proxy: str | None = None,
        no_proxy: str | None = None,
        tls_ca_bundle: Path | None = None,
        tls_ca_bundle_sha256: str | None = None,
    ) -> None:
        self.source_root = Path(source_root)
        if (
            not self.source_root.is_absolute()
            or not self.source_root.is_dir()
            or self.source_root.is_symlink()
            or _COMMIT.fullmatch(source_commit) is None
            or provider not in _PROVIDERS
            or type(timeout_seconds) is not int
            or not 1 <= timeout_seconds <= 120
            or type(total_timeout_seconds) is not int
            or total_timeout_seconds != timeout_seconds
        ):
            raise ValueError("invalid pinned search configuration")
        if (http_proxy, https_proxy, no_proxy) != (None, None, None):
            if (
                type(http_proxy) is not str
                or https_proxy != http_proxy
                or no_proxy != "127.0.0.1,localhost"
            ):
                raise ValueError("invalid pinned search proxy configuration")
            _loopback_http_proxy(https_proxy)
        if (tls_ca_bundle is None) != (tls_ca_bundle_sha256 is None):
            raise ValueError("search TLS CA bundle pin is incomplete")
        if tls_ca_bundle is not None:
            selected_ca = Path(tls_ca_bundle)
            try:
                ca_metadata = selected_ca.lstat()
                ca_raw = selected_ca.read_bytes()
            except OSError as exc:
                raise ValueError("search TLS CA bundle is unavailable") from exc
            if (
                selected_ca.is_symlink()
                or not stat.S_ISREG(ca_metadata.st_mode)
                or len(ca_raw) != ca_metadata.st_size
                or hashlib.sha256(ca_raw).hexdigest() != tls_ca_bundle_sha256
            ):
                raise ValueError("search TLS CA bundle identity mismatch")
        else:
            selected_ca = None
        self.source_commit = source_commit
        self.provider = provider
        self.timeout_seconds = timeout_seconds
        self.total_timeout_seconds = total_timeout_seconds
        self.http_proxy = http_proxy
        self.https_proxy = https_proxy
        self.no_proxy = no_proxy
        self.tls_ca_bundle = selected_ca
        self.tls_ca_bundle_sha256 = tls_ca_bundle_sha256
        if _git(self.source_root, "rev-parse", "HEAD") != source_commit:
            raise SearchProviderError("PINNED_SEARCH_COMMIT_NOT_CHECKED_OUT")
        expected = _git(
            self.source_root,
            "show",
            f"{source_commit}:{_SOURCE_RELATIVE}",
            binary=True,
        )
        assert type(expected) is bytes
        path = self.source_root / _SOURCE_RELATIVE
        try:
            metadata = path.lstat()
            observed = path.read_bytes()
        except OSError as exc:
            raise SearchProviderError("PINNED_SEARCH_SOURCE_UNAVAILABLE") from exc
        if (
            stat.S_ISLNK(metadata.st_mode)
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_size != len(observed)
            or observed != expected
        ):
            raise SearchProviderError("PINNED_SEARCH_SOURCE_DRIFT")
        self.source_sha256 = hashlib.sha256(observed).hexdigest()
        self.source_path = path

    def web_search(self, *, query: str, num_results: int) -> Mapping[str, object]:
        # The pinned provider runs in a dedicated process.  A monotonic parent
        # timeout can terminate slow-drip HTTP, unlike urllib's inactivity
        # timeout, and one wedged search cannot retain a global in-process lock
        # or the broker dispatcher during settlement.
        if self.tls_ca_bundle is not None:
            try:
                current_ca = self.tls_ca_bundle.read_bytes()
            except OSError as exc:
                raise SearchProviderError("PINNED_SEARCH_CA_DRIFT") from exc
            if hashlib.sha256(current_ca).hexdigest() != self.tls_ca_bundle_sha256:
                raise SearchProviderError("PINNED_SEARCH_CA_DRIFT")
        environment = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "LC_ALL": "C",
            "WK_SEARCH_TIMEOUT": str(self.timeout_seconds),
        }
        for name in (
            "WK_SEARCH_API_KEY", "TAVILY_API_KEY", "EXA_API_KEY",
            "PERPLEXITY_API_KEY",
        ):
            value = os.environ.get(name)
            if value is not None:
                environment[name] = value
        if self.provider != "auto":
            environment["WK_SEARCH_PROVIDER"] = self.provider
        for name, value in (
            ("HTTP_PROXY", self.http_proxy),
            ("HTTPS_PROXY", self.https_proxy),
            ("NO_PROXY", self.no_proxy),
            ("SSL_CERT_FILE", str(self.tls_ca_bundle) if self.tls_ca_bundle else None),
            ("REQUESTS_CA_BUNDLE", str(self.tls_ca_bundle) if self.tls_ca_bundle else None),
        ):
            if value is not None:
                environment[name] = value
        request = json.dumps({
            "source_path": str(self.source_path),
            "source_sha256": self.source_sha256,
            "query": query,
            "num_results": num_results,
        }, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
        process = subprocess.Popen(
            [sys.executable, "-I", "-c", _WORKER],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            start_new_session=True,
        )
        try:
            stdout, _stderr = process.communicate(
                request, timeout=self.total_timeout_seconds
            )
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.communicate(timeout=2)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate(timeout=2)
            raise SearchProviderError("PINNED_SEARCH_TOTAL_TIMEOUT") from exc
        if (
            process.returncode != 0
            or not stdout
            or len(stdout) > _MAXIMUM_WORKER_RESPONSE_BYTES
        ):
            raise SearchProviderError("PINNED_SEARCH_WORKER_FAILED")
        try:
            value = json.loads(stdout.decode("utf-8", errors="strict"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise SearchProviderError("PINNED_SEARCH_INVALID_RESULT") from exc
        if type(value) is not dict:
            raise SearchProviderError("PINNED_SEARCH_INVALID_RESULT")
        return value

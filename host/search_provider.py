"""Load the exact pinned world-kernel search implementation as a host service.

Search credentials remain in the campaign host environment.  The Pi agent
reaches this object only through ``SafeWeb`` and the authenticated tool broker;
the source file and Git revision are rechecked before import.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import threading
from typing import Mapping

from host.safe_web import _loopback_http_proxy


_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_PROVIDERS = frozenset({"auto", "duckduckgo", "tavily", "exa", "perplexity", "none"})
_SOURCE_RELATIVE = "world_kernel/search.py"
_lock = threading.RLock()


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

        module_name = "pmw_frontier_pinned_search_" + self.source_sha256[:16]
        with _lock:
            module = sys.modules.get(module_name)
            if module is None:
                prior_timeout = os.environ.get("WK_SEARCH_TIMEOUT")
                os.environ["WK_SEARCH_TIMEOUT"] = str(timeout_seconds)
                try:
                    spec = importlib.util.spec_from_file_location(module_name, path)
                    if spec is None or spec.loader is None:
                        raise SearchProviderError("PINNED_SEARCH_IMPORT_FAILED")
                    module = importlib.util.module_from_spec(spec)
                    sys.modules[module_name] = module
                    spec.loader.exec_module(module)
                except BaseException:
                    sys.modules.pop(module_name, None)
                    raise
                finally:
                    if prior_timeout is None:
                        os.environ.pop("WK_SEARCH_TIMEOUT", None)
                    else:
                        os.environ["WK_SEARCH_TIMEOUT"] = prior_timeout
            self._module = module

    def web_search(self, *, query: str, num_results: int) -> Mapping[str, object]:
        # world-kernel selects the provider dynamically from the environment;
        # bind this campaign's explicit selection without leaking any key.
        with _lock:
            prior = os.environ.get("WK_SEARCH_PROVIDER")
            proxy_prior = {
                name: os.environ.get(name)
                for name in (
                    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE",
                    "REQUESTS_CA_BUNDLE",
                )
            }
            if self.provider == "auto":
                os.environ.pop("WK_SEARCH_PROVIDER", None)
            else:
                os.environ["WK_SEARCH_PROVIDER"] = self.provider
            for name, value in (
                ("HTTP_PROXY", self.http_proxy),
                ("HTTPS_PROXY", self.https_proxy),
                ("NO_PROXY", self.no_proxy),
                (
                    "SSL_CERT_FILE",
                    str(self.tls_ca_bundle) if self.tls_ca_bundle is not None else None,
                ),
                (
                    "REQUESTS_CA_BUNDLE",
                    str(self.tls_ca_bundle) if self.tls_ca_bundle is not None else None,
                ),
            ):
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
            try:
                if self.tls_ca_bundle is not None:
                    try:
                        current_ca = self.tls_ca_bundle.read_bytes()
                    except OSError as exc:
                        raise SearchProviderError("PINNED_SEARCH_CA_DRIFT") from exc
                    if hashlib.sha256(current_ca).hexdigest() != self.tls_ca_bundle_sha256:
                        raise SearchProviderError("PINNED_SEARCH_CA_DRIFT")
                value = self._module.web_search(
                    query=query, num_results=num_results
                )
            finally:
                if prior is None:
                    os.environ.pop("WK_SEARCH_PROVIDER", None)
                else:
                    os.environ["WK_SEARCH_PROVIDER"] = prior
                for name, prior_value in proxy_prior.items():
                    if prior_value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = prior_value
        if type(value) is not dict:
            raise SearchProviderError("PINNED_SEARCH_INVALID_RESULT")
        return value

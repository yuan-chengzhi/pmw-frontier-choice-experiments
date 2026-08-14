from __future__ import annotations

from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest.mock import patch

from host.safe_web import (
    HttpsResponse,
    SafeWeb,
    SafeWebError,
    _ActionDeadline,
    _loopback_http_proxy,
    _public_addresses,
)


class FakeSafeWeb(SafeWeb):
    def __init__(self, *, workspace: Path, responses: dict[str, HttpsResponse]):
        super().__init__(
            search_impl=lambda **_kwargs: {
                "ok": True,
                "provider": "fake",
                "results": [{
                    "title": "Open mathematics",
                    "url": "https://example.com/result",
                    "snippet": "A bounded primary-source result.",
                }],
            },
            workspaces={"life-a": workspace},
            fetch_maximum_bytes=1_024,
            download_maximum_bytes=2_048,
            text_maximum_bytes=80,
        )
        self.responses = responses

    def _one_request(self, url: str, maximum_bytes: int, _deadline) -> HttpsResponse:
        response = self.responses[url]
        if len(response.body) > maximum_bytes:
            raise SafeWebError("DOWNLOAD_SIZE_LIMIT")
        return response


class SafeWebTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="pmw-safe-web-")
        self.workspace = Path(self.temporary.name) / "workspace"
        self.workspace.mkdir()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_private_and_mixed_dns_answers_are_rejected(self) -> None:
        with patch("socket.getaddrinfo", return_value=[
            (2, 1, 6, "", ("127.0.0.1", 443)),
        ]), self.assertRaisesRegex(SafeWebError, "DNS_UNSAFE_ADDRESS"):
            _public_addresses("example.com", 443)

    def test_only_an_unauthenticated_loopback_http_proxy_is_accepted(self) -> None:
        self.assertEqual(
            _loopback_http_proxy("http://127.0.0.1:7890"),
            ("127.0.0.1", 7890),
        )
        self.assertEqual(
            _loopback_http_proxy("http://[::1]:7890"),
            ("::1", 7890),
        )
        for value in (
            "https://127.0.0.1:7890",
            "http://user:pass@127.0.0.1:7890",
            "http://192.0.2.10:7890",
            "http://127.0.0.1:7890/path",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _loopback_http_proxy(value)
        with patch("socket.getaddrinfo", return_value=[
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("10.0.0.1", 443)),
        ]), self.assertRaisesRegex(SafeWebError, "DNS_UNSAFE_ADDRESS"):
            _public_addresses("example.com", 443)

    def test_every_redirect_is_revalidated_and_html_is_bounded(self) -> None:
        first = "https://example.com/start"
        second = "https://papers.example/final"
        web = FakeSafeWeb(workspace=self.workspace, responses={
            first: HttpsResponse(302, second, "text/html", b"", "93.184.216.34", first),
            second: HttpsResponse(
                200, None, "text/html", b"<html><script>bad</script><p>useful mathematics</p></html>",
                "93.184.216.35", second,
            ),
        })
        result = web.web_fetch("life-a", {"url": first, "prompt": None})
        self.assertTrue(result["ok"])
        self.assertEqual(result["redirect_chain"], [first, second])
        self.assertEqual(result["text"], "useful mathematics")

    def test_binary_download_is_exact_exclusive_and_workspace_scoped(self) -> None:
        url = "https://example.com/paper.pdf"
        body = b"%PDF-fixture\x00bytes"
        web = FakeSafeWeb(workspace=self.workspace, responses={
            url: HttpsResponse(200, None, "application/pdf", body, "93.184.216.34", url),
        })
        fetch = web.web_fetch("life-a", {"url": url, "prompt": None})
        self.assertFalse(fetch["ok"])
        self.assertEqual(fetch["error"], "BINARY_REQUIRES_WEB_DOWNLOAD")
        downloaded = web.web_download("life-a", {
            "url": url, "path": "downloads/paper.pdf", "maximum_bytes": 100,
        })
        self.assertEqual((self.workspace / "downloads" / "paper.pdf").read_bytes(), body)
        self.assertEqual(downloaded["bytes"], len(body))
        with self.assertRaisesRegex(SafeWebError, "EXISTS_OR_UNSAFE"):
            web.web_download("life-a", {
                "url": url, "path": "downloads/paper.pdf", "maximum_bytes": 100,
            })
        with self.assertRaisesRegex(SafeWebError, "DOWNLOAD_PATH_REJECTED"):
            web.web_download("life-a", {
                "url": url, "path": "../escape.pdf", "maximum_bytes": 100,
            })

    def test_search_is_strong_but_result_bounded(self) -> None:
        web = FakeSafeWeb(workspace=self.workspace, responses={})
        result = web.web_search("life-a", {"query": "open math", "num_results": 5})
        self.assertEqual(result["provider"], "fake")
        self.assertEqual(set(result), {"ok", "provider", "results"})
        with self.assertRaisesRegex(SafeWebError, "MALFORMED_ARGUMENTS"):
            web.web_search("life-a", {"query": "x", "num_results": 11})

    def test_postprocessing_cannot_return_success_after_absolute_deadline(self) -> None:
        class SlowResponse(SafeWeb):
            def _one_request(self, url, maximum_bytes, deadline):
                del maximum_bytes, deadline
                time.sleep(1.05)
                return HttpsResponse(
                    200, None, "text/plain", b"late", "93.184.216.34", url
                )

        web = SlowResponse(
            search_impl=lambda **_kwargs: {},
            workspaces={"life-a": self.workspace},
            timeout_seconds=1,
            maximum_redirects=0,
            total_timeout_seconds=1,
        )
        with self.assertRaisesRegex(SafeWebError, "WEB_TOTAL_TIMEOUT"):
            web.web_fetch(
                "life-a", {"url": "https://example.com/late", "prompt": None}
            )

    def test_absolute_watchdog_starts_before_tls_handshake(self) -> None:
        class SlowHandshake:
            def wrap_socket(self, connection, *, server_hostname):
                del server_hostname
                timeout = time.monotonic() + 0.5
                while connection.fileno() != -1 and time.monotonic() < timeout:
                    time.sleep(0.005)
                if connection.fileno() != -1:
                    raise AssertionError("TLS transport was not closed by the deadline")
                raise OSError("deadline closed TLS handshake transport")

        web = SafeWeb(
            search_impl=lambda **_kwargs: {},
            workspaces={"life-a": self.workspace},
            timeout_seconds=1,
            maximum_redirects=0,
            total_timeout_seconds=1,
        )
        web._ssl_context = SlowHandshake()
        client, peer = socket.socketpair()
        deadline = _ActionDeadline(1)
        deadline.expires_at = time.monotonic() + 0.05
        started = time.monotonic()
        try:
            with (
                patch(
                    "host.safe_web._public_addresses",
                    return_value=("93.184.216.34",),
                ),
                patch.object(web, "_connect", return_value=client),
                self.assertRaisesRegex(SafeWebError, "WEB_TOTAL_TIMEOUT"),
            ):
                web._one_request(
                    "https://example.com/slow-handshake", 1_024, deadline
                )
        finally:
            peer.close()
        self.assertLess(time.monotonic() - started, 0.3)


if __name__ == "__main__":
    unittest.main()

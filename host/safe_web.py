"""Server-held web search plus DNS-pinned public-HTTPS fetch/download.

Search may use a configured provider implementation.  Fetches never delegate
an arbitrary URL to that provider: every redirect is parsed, resolved, checked
for globally routable addresses, and connected to the selected address while
TLS still verifies the requested hostname.  This closes the ordinary SSRF and
DNS-rebinding path to loopback/private campaign authorities.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from html.parser import HTMLParser
import http.client
import ipaddress
import os
from pathlib import Path, PurePosixPath
import re
import socket
import ssl
import stat
import threading
import time
from typing import Any, Callable, Mapping
from urllib.parse import quote, urljoin, urlsplit, urlunsplit


class SafeWebError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


@dataclass(frozen=True)
class HttpsResponse:
    status: int
    location: str | None
    content_type: str
    body: bytes
    peer_ip: str
    normalized_url: str


class _ActionDeadline:
    """One absolute monotonic budget shared by every stage and redirect."""

    def __init__(self, timeout_seconds: int) -> None:
        self.expires_at = time.monotonic() + timeout_seconds

    def remaining(self) -> float:
        selected = self.expires_at - time.monotonic()
        if selected <= 0:
            raise SafeWebError("WEB_TOTAL_TIMEOUT")
        return selected

    def socket_timeout(self, inactivity_seconds: int) -> float:
        return max(0.001, min(float(inactivity_seconds), self.remaining()))


def _loopback_http_proxy(value: str | None) -> tuple[str, int] | None:
    if value is None:
        return None
    if type(value) is not str or not value or "\x00" in value:
        raise ValueError("invalid HTTPS proxy")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("invalid HTTPS proxy") from exc
    if (
        parsed.scheme != "http"
        or hostname is None
        or port is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ValueError("HTTPS proxy must be an unauthenticated HTTP endpoint")
    normalized_host = hostname.lower()
    try:
        loopback = ipaddress.ip_address(normalized_host).is_loopback
    except ValueError:
        loopback = normalized_host == "localhost"
    if not loopback:
        raise ValueError("HTTPS proxy must be loopback-local")
    return normalized_host, port


class _VisibleText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._suppressed = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, _attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style", "noscript", "svg"}:
            self._suppressed += 1
        elif self._suppressed == 0 and tag.lower() in {"p", "div", "li", "br", "tr", "h1", "h2", "h3", "h4", "h5", "h6"}:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript", "svg"} and self._suppressed:
            self._suppressed -= 1
        elif self._suppressed == 0 and tag.lower() in {"p", "div", "li", "tr"}:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._suppressed == 0:
            self._parts.append(data)

    def text(self) -> str:
        lines = (" ".join(item.split()) for item in "".join(self._parts).splitlines())
        return "\n".join(item for item in lines if item)


def _bounded_text(value: object, *, maximum: int, allow_empty: bool = False) -> str:
    if type(value) is not str or "\x00" in value or (not value and not allow_empty):
        raise SafeWebError("MALFORMED_ARGUMENTS")
    try:
        size = len(value.encode("utf-8", errors="strict"))
    except UnicodeError as exc:
        raise SafeWebError("MALFORMED_ARGUMENTS") from exc
    if size > maximum:
        raise SafeWebError("LIMIT_EXCEEDED")
    return value


def _normalized_https_url(value: object) -> tuple[str, str, int, str]:
    original = _bounded_text(value, maximum=16_384)
    try:
        parsed = urlsplit(original)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise SafeWebError("UNSAFE_URL") from exc
    if (
        parsed.scheme.lower() != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or (port is not None and port != 443)
    ):
        raise SafeWebError("UNSAFE_URL")
    try:
        ascii_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise SafeWebError("UNSAFE_URL") from exc
    if (
        len(ascii_host) > 253
        or not ascii_host
        or ascii_host.endswith(".")
        or any(not label or len(label) > 63 for label in ascii_host.split("."))
    ):
        raise SafeWebError("UNSAFE_URL")
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parsed.query, safe="=&?/:@!$'()*+,;%-._~")
    target = path + ("?" + query if query else "")
    normalized = urlunsplit(("https", ascii_host, path, query, ""))
    return normalized, ascii_host, 443, target


def _public_addresses(
    hostname: str, port: int, deadline: _ActionDeadline | None = None
) -> tuple[str, ...]:
    if deadline is None:
        try:
            rows = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SafeWebError("DNS_FAILURE") from exc
    else:
        # getaddrinfo has no portable timeout.  Resolve on a daemon helper and
        # bound only the request's wait; a wedged resolver cannot retain the
        # authenticated broker dispatcher or delay campaign settlement.
        completed = threading.Event()
        outcome: dict[str, object] = {}

        def resolve() -> None:
            try:
                outcome["rows"] = socket.getaddrinfo(
                    hostname, port, type=socket.SOCK_STREAM
                )
            except BaseException as exc:  # surfaced on the request thread
                outcome["error"] = exc
            finally:
                completed.set()

        threading.Thread(
            target=resolve,
            name="pmw-safe-web-dns",
            daemon=True,
        ).start()
        if not completed.wait(deadline.remaining()):
            raise SafeWebError("WEB_TOTAL_TIMEOUT")
        error = outcome.get("error")
        if error is not None:
            if isinstance(error, socket.gaierror):
                raise SafeWebError("DNS_FAILURE") from error
            raise SafeWebError("DNS_FAILURE", type(error).__name__) from error
        rows = outcome.get("rows")
        if type(rows) is not list:
            raise SafeWebError("DNS_FAILURE")
    addresses: list[str] = []
    for row in rows:
        address = row[4][0]
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError as exc:
            raise SafeWebError("DNS_UNSAFE_ADDRESS") from exc
        if not parsed.is_global:
            raise SafeWebError("DNS_UNSAFE_ADDRESS")
        canonical = parsed.compressed
        if canonical not in addresses:
            addresses.append(canonical)
    if not addresses:
        raise SafeWebError("DNS_FAILURE")
    return tuple(addresses)


class SafeWeb:
    def __init__(
        self,
        *,
        search_impl: Callable[..., Mapping[str, object]],
        workspaces: Mapping[str, Path],
        fetch_maximum_bytes: int = 4_194_304,
        download_maximum_bytes: int = 67_108_864,
        text_maximum_bytes: int = 120_000,
        timeout_seconds: int = 30,
        maximum_redirects: int = 5,
        total_timeout_seconds: int = 180,
        https_proxy: str | None = None,
        tls_ca_bundle: Path | None = None,
        tls_ca_bundle_sha256: str | None = None,
    ) -> None:
        if not callable(search_impl) or not workspaces:
            raise ValueError("search implementation and workspaces are required")
        limits = (
            fetch_maximum_bytes, download_maximum_bytes, text_maximum_bytes,
            timeout_seconds, total_timeout_seconds,
        )
        if any(type(item) is not int or item <= 0 for item in limits):
            raise ValueError("web limits must be positive integers")
        if not 0 <= maximum_redirects <= 10:
            raise ValueError("invalid redirect bound")
        self._search_impl = search_impl
        self.workspaces = {
            life: Path(path).resolve(strict=True) for life, path in workspaces.items()
        }
        self.fetch_maximum_bytes = fetch_maximum_bytes
        self.download_maximum_bytes = download_maximum_bytes
        self.text_maximum_bytes = text_maximum_bytes
        self.timeout_seconds = timeout_seconds
        self.maximum_redirects = maximum_redirects
        if total_timeout_seconds != timeout_seconds * (maximum_redirects + 1):
            raise ValueError("web total timeout must bind every permitted redirect hop")
        self.total_timeout_seconds = total_timeout_seconds
        self._https_proxy = _loopback_http_proxy(https_proxy)
        if (tls_ca_bundle is None) != (tls_ca_bundle_sha256 is None):
            raise ValueError("TLS CA bundle and SHA-256 pin must be supplied together")
        if tls_ca_bundle is None:
            self._tls_ca_bundle: Path | None = None
            self._tls_ca_bundle_sha256: str | None = None
            self._ssl_context = ssl.create_default_context()
        else:
            selected = Path(tls_ca_bundle)
            try:
                metadata = selected.lstat()
                raw = selected.read_bytes()
            except OSError as exc:
                raise ValueError("TLS CA bundle is unavailable") from exc
            if (
                selected.is_symlink()
                or not stat.S_ISREG(metadata.st_mode)
                or len(raw) != metadata.st_size
                or hashlib.sha256(raw).hexdigest() != tls_ca_bundle_sha256
            ):
                raise ValueError("TLS CA bundle identity mismatch")
            self._tls_ca_bundle = selected
            self._tls_ca_bundle_sha256 = tls_ca_bundle_sha256
            self._ssl_context = ssl.create_default_context(cafile=str(selected))

    def assert_transport_identity(self) -> None:
        if self._tls_ca_bundle is None:
            return
        try:
            metadata = self._tls_ca_bundle.lstat()
            raw = self._tls_ca_bundle.read_bytes()
        except OSError as exc:
            raise SafeWebError("TLS_CA_BUNDLE_DRIFT") from exc
        if (
            self._tls_ca_bundle.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or len(raw) != metadata.st_size
            or hashlib.sha256(raw).hexdigest() != self._tls_ca_bundle_sha256
        ):
            raise SafeWebError("TLS_CA_BUNDLE_DRIFT")

    def _connect(
        self, address: str, port: int, deadline: _ActionDeadline
    ) -> socket.socket:
        selected_timeout = deadline.socket_timeout(self.timeout_seconds)
        if self._https_proxy is None:
            return socket.create_connection((address, port), selected_timeout)
        connection = socket.create_connection(self._https_proxy, selected_timeout)
        connection.settimeout(deadline.socket_timeout(self.timeout_seconds))
        authority = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
        request = (
            f"CONNECT {authority} HTTP/1.1\r\n"
            f"Host: {authority}\r\n"
            "Proxy-Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        try:
            connection.settimeout(deadline.socket_timeout(self.timeout_seconds))
            connection.sendall(request)
            response = bytearray()
            while b"\r\n\r\n" not in response:
                connection.settimeout(deadline.socket_timeout(self.timeout_seconds))
                chunk = connection.recv(4_096)
                if not chunk:
                    raise SafeWebError("PROXY_TUNNEL_FAILED", "early EOF")
                response.extend(chunk)
                if len(response) > 16_384:
                    raise SafeWebError("PROXY_TUNNEL_FAILED", "oversize response")
            header, remainder = bytes(response).split(b"\r\n\r\n", 1)
            if remainder:
                raise SafeWebError("PROXY_TUNNEL_FAILED", "unexpected tunnel bytes")
            first = header.split(b"\r\n", 1)[0]
            match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: .*)?", first)
            if match is None or match.group(1) != b"200":
                status = match.group(1).decode("ascii") if match else "MALFORMED"
                raise SafeWebError("PROXY_TUNNEL_FAILED", status)
            return connection
        except BaseException:
            connection.close()
            raise

    def web_search(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        if life_id not in self.workspaces or type(arguments) is not dict or set(arguments) != {"query", "num_results"}:
            raise SafeWebError("MALFORMED_ARGUMENTS")
        query = _bounded_text(arguments["query"], maximum=8_000)
        count = arguments["num_results"]
        if type(count) is not int or not 1 <= count <= 10:
            raise SafeWebError("MALFORMED_ARGUMENTS")
        try:
            result = self._search_impl(query=query, num_results=count)
        except Exception as exc:
            raise SafeWebError("SEARCH_BACKEND_FAILED", type(exc).__name__) from exc
        if type(result) is not dict or type(result.get("ok")) is not bool:
            raise SafeWebError("SEARCH_BACKEND_FAILED")
        provider = result.get("provider")
        if type(provider) is not str or not provider or len(provider.encode("utf-8")) > 128:
            raise SafeWebError("SEARCH_BACKEND_FAILED")
        normalized: dict[str, object] = {"ok": result["ok"], "provider": provider}
        if result["ok"] is False:
            error = result.get("error")
            if type(error) is not str or not error:
                raise SafeWebError("SEARCH_BACKEND_FAILED")
            normalized["error"] = _bounded_text(error, maximum=2_000)
        else:
            answer = result.get("answer")
            if answer is not None:
                normalized["answer"] = _bounded_text(
                    answer, maximum=50_000, allow_empty=True
                )
            rows = result.get("results")
            if type(rows) is not list or len(rows) > count:
                raise SafeWebError("SEARCH_BACKEND_FAILED")
            selected: list[dict[str, str]] = []
            for row in rows:
                if type(row) is not dict:
                    raise SafeWebError("SEARCH_BACKEND_FAILED")
                title = _bounded_text(row.get("title"), maximum=4_000, allow_empty=True)
                url = _bounded_text(row.get("url"), maximum=16_384)
                snippet = _bounded_text(row.get("snippet"), maximum=12_000, allow_empty=True)
                parsed = urlsplit(url)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    raise SafeWebError("SEARCH_BACKEND_FAILED")
                selected.append({"title": title, "url": url, "snippet": snippet})
            normalized["results"] = selected
        # Re-encoding is performed again by the authenticated broker; this
        # early cap keeps an untrusted provider response from becoming a tool
        # transport denial of service.
        import json
        try:
            encoded = json.dumps(normalized, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise SafeWebError("SEARCH_BACKEND_FAILED") from exc
        if len(encoded) > 200_000:
            raise SafeWebError("RESULT_LIMIT_EXCEEDED")
        return normalized

    def _one_request(
        self, url: str, maximum_bytes: int, deadline: _ActionDeadline
    ) -> HttpsResponse:
        normalized, hostname, port, target = _normalized_https_url(url)
        last_error: BaseException | None = None
        for address in _public_addresses(hostname, port, deadline):
            connection: socket.socket | None = None
            tls: ssl.SSLSocket | None = None
            deadline_watchdog: threading.Timer | None = None
            try:
                deadline.remaining()
                connection = self._connect(address, port, deadline)
                connection.settimeout(deadline.socket_timeout(self.timeout_seconds))
                # Socket timeouts are inactivity timers.  A separate absolute
                # watchdog closes whichever transport is live at the shared
                # action deadline.  It starts before the TLS handshake, then
                # continues through slow-drip headers/body parsing.
                def expire_transport() -> None:
                    for transport in (tls, connection):
                        if transport is None:
                            continue
                        try:
                            transport.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        try:
                            transport.close()
                        except OSError:
                            pass

                deadline_watchdog = threading.Timer(
                    deadline.remaining(), expire_transport
                )
                deadline_watchdog.daemon = True
                deadline_watchdog.start()
                tls = self._ssl_context.wrap_socket(
                    connection, server_hostname=hostname
                )
                connection = None
                request = (
                    f"GET {target} HTTP/1.1\r\nHost: {hostname}\r\n"
                    "User-Agent: pmw-frontier-research/1\r\n"
                    "Accept: text/html,text/plain,application/json,application/pdf,*/*;q=0.2\r\n"
                    "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
                ).encode("ascii")
                tls.settimeout(deadline.socket_timeout(self.timeout_seconds))
                tls.sendall(request)
                response = http.client.HTTPResponse(tls)
                tls.settimeout(deadline.socket_timeout(self.timeout_seconds))
                response.begin()
                length = response.getheader("Content-Length")
                if length is not None:
                    try:
                        declared = int(length)
                    except ValueError as exc:
                        raise SafeWebError("INVALID_HTTP_RESPONSE") from exc
                    if declared < 0 or declared > maximum_bytes:
                        raise SafeWebError("DOWNLOAD_SIZE_LIMIT")
                body = bytearray()
                while len(body) <= maximum_bytes:
                    tls.settimeout(deadline.socket_timeout(self.timeout_seconds))
                    chunk = response.read1(
                        min(65_536, maximum_bytes + 1 - len(body))
                    )
                    if not chunk:
                        break
                    body.extend(chunk)
                if len(body) > maximum_bytes:
                    raise SafeWebError("DOWNLOAD_SIZE_LIMIT")
                return HttpsResponse(
                    status=response.status,
                    location=response.getheader("Location"),
                    content_type=(response.getheader("Content-Type") or "").lower(),
                    body=bytes(body),
                    peer_ip=address,
                    normalized_url=normalized,
                )
            except SafeWebError:
                raise
            except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
                last_error = exc
                deadline.remaining()
            finally:
                if deadline_watchdog is not None:
                    deadline_watchdog.cancel()
                if tls is not None:
                    try:
                        tls.close()
                    except OSError:
                        pass
                if connection is not None:
                    try:
                        connection.close()
                    except OSError:
                        pass
        raise SafeWebError("FETCH_FAILED", type(last_error).__name__ if last_error else "")

    def _get_following_redirects(
        self,
        url: str,
        maximum_bytes: int,
        deadline: _ActionDeadline,
    ) -> tuple[HttpsResponse, list[str]]:
        self.assert_transport_identity()
        current = _bounded_text(url, maximum=16_384)
        chain: list[str] = []
        for _index in range(self.maximum_redirects + 1):
            deadline.remaining()
            response = self._one_request(current, maximum_bytes, deadline)
            chain.append(response.normalized_url)
            if response.status in {301, 302, 303, 307, 308}:
                if response.location is None:
                    raise SafeWebError("INVALID_REDIRECT")
                current = urljoin(response.normalized_url, response.location)
                _normalized_https_url(current)
                continue
            if response.status != 200:
                raise SafeWebError("HTTP_STATUS_REJECTED", str(response.status))
            return response, chain
        raise SafeWebError("REDIRECT_LIMIT_EXCEEDED")

    def web_fetch(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        if life_id not in self.workspaces or type(arguments) is not dict or set(arguments) != {"url", "prompt"}:
            raise SafeWebError("MALFORMED_ARGUMENTS")
        url = _bounded_text(arguments["url"], maximum=16_384)
        prompt = arguments["prompt"]
        if prompt is not None:
            _bounded_text(prompt, maximum=8_000, allow_empty=True)
        deadline = _ActionDeadline(self.total_timeout_seconds)
        response, redirects = self._get_following_redirects(
            url,
            self.fetch_maximum_bytes,
            deadline,
        )
        digest = hashlib.sha256(response.body).hexdigest()
        if "pdf" in response.content_type or response.body.startswith(b"%PDF-"):
            result = {
                "ok": False,
                "provider": "pmw-safe-https",
                "url": response.normalized_url,
                "redirect_chain": redirects,
                "content_type": response.content_type,
                "peer_ip": response.peer_ip,
                "bytes": len(response.body),
                "sha256": digest,
                "error": "BINARY_REQUIRES_WEB_DOWNLOAD",
            }
            deadline.remaining()
            return result
        decoded = response.body.decode("utf-8", errors="replace")
        if "html" in response.content_type or "<html" in decoded[:1_000].lower():
            parser = _VisibleText()
            try:
                parser.feed(decoded)
                decoded = parser.text()
            except Exception as exc:
                raise SafeWebError("HTML_EXTRACTION_FAILED") from exc
        encoded = decoded.encode("utf-8")
        truncated = len(encoded) > self.text_maximum_bytes
        if truncated:
            encoded = encoded[: self.text_maximum_bytes]
            decoded = encoded.decode("utf-8", errors="ignore")
        result = {
            "ok": True,
            "provider": "pmw-safe-https",
            "url": response.normalized_url,
            "redirect_chain": redirects,
            "content_type": response.content_type,
            "peer_ip": response.peer_ip,
            "bytes": len(response.body),
            "sha256": digest,
            "truncated": truncated,
            "text": decoded,
        }
        deadline.remaining()
        return result

    @staticmethod
    def _download_components(value: object) -> tuple[str, ...]:
        path = _bounded_text(value, maximum=240)
        if "\\" in path:
            raise SafeWebError("MALFORMED_ARGUMENTS")
        selected = PurePosixPath(path)
        if (
            selected.is_absolute()
            or len(selected.parts) < 2
            or selected.parts[0] != "downloads"
            or any(item in {"", ".", ".."} for item in selected.parts)
        ):
            raise SafeWebError("DOWNLOAD_PATH_REJECTED")
        return selected.parts

    def _write_download(
        self,
        workspace: Path,
        relative: object,
        body: bytes,
        deadline: _ActionDeadline,
    ) -> str:
        components = self._download_components(relative)
        root = workspace / "downloads"
        root.mkdir(mode=0o700, exist_ok=True)
        directory = os.open(
            workspace,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            for component in components[:-1]:
                try:
                    following = os.open(
                        component,
                        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                        | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                        dir_fd=directory,
                    )
                except OSError as exc:
                    raise SafeWebError("DOWNLOAD_PATH_REJECTED") from exc
                os.close(directory)
                directory = following
            try:
                descriptor = os.open(
                    components[-1],
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=directory,
                )
            except OSError as exc:
                raise SafeWebError("DOWNLOAD_DESTINATION_EXISTS_OR_UNSAFE") from exc
            try:
                view = memoryview(body)
                while view:
                    deadline.remaining()
                    written = os.write(descriptor, view)
                    view = view[written:]
                deadline.remaining()
                os.fsync(descriptor)
            except BaseException:
                try:
                    os.unlink(components[-1], dir_fd=directory)
                except OSError:
                    pass
                raise
            finally:
                os.close(descriptor)
            os.fsync(directory)
        finally:
            os.close(directory)
        return PurePosixPath(*components).as_posix()

    def web_download(self, life_id: str, arguments: Mapping[str, object]) -> dict[str, object]:
        if life_id not in self.workspaces or type(arguments) is not dict or set(arguments) != {"url", "path", "maximum_bytes"}:
            raise SafeWebError("MALFORMED_ARGUMENTS")
        maximum = arguments["maximum_bytes"]
        if type(maximum) is not int or not 1 <= maximum <= self.download_maximum_bytes:
            raise SafeWebError("MALFORMED_ARGUMENTS")
        deadline = _ActionDeadline(self.total_timeout_seconds)
        response, redirects = self._get_following_redirects(
            _bounded_text(arguments["url"], maximum=16_384),
            maximum,
            deadline,
        )
        selected = self._write_download(
            self.workspaces[life_id], arguments["path"], response.body, deadline
        )
        result = {
            "ok": True,
            "provider": "pmw-safe-https",
            "url": response.normalized_url,
            "redirect_chain": redirects,
            "content_type": response.content_type,
            "peer_ip": response.peer_ip,
            "path": selected,
            "bytes": len(response.body),
            "sha256": hashlib.sha256(response.body).hexdigest(),
        }
        deadline.remaining()
        return result

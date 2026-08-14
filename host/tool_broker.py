"""Authenticated, at-most-once bridge for frontier-choice host tools.

Each life receives one owner-only Unix socket and one 256-bit token through an
inherited file descriptor.  The Pi extension derives a channel key, signs a
canonical request, and closes the descriptor before any agent tool can run.
The broker holds mathematical/world authorities and retains an exact bounded
observation for every delivery.  Tool handlers remain separate components.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import stat
import threading
import time
from typing import Callable, Mapping


PROTOCOL = "PMW_PI_AGENT_TOOLS_DISCOVERY_1"
OBSERVATION_SCHEMA = "PMW_FRONTIER_TOOL_OBSERVATION_1"
AUTH_DOMAIN = b"PMW_PF5B_PI_TOOL_CHANNEL_AUTH\0"
MAXIMUM_REQUEST_BYTES = 524_288
MAXIMUM_RESPONSE_BYTES = 262_144
MAXIMUM_OBSERVATION_BYTES = 1_048_576
_CHANNEL_REF = re.compile(r"^channel/pmw-frontier/[A-Za-z0-9._-]{1,128}$")
_TOOL_CALL_ID = re.compile(r"^pi-frontier-sha256-[0-9a-f]{64}$")
_ACTION = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ERROR_CODE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")


class ToolBrokerError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code if _ERROR_CODE.fullmatch(code) is not None else "INTERNAL_ERROR"
        self.detail = detail
        super().__init__(f"{self.code}: {detail}" if detail else self.code)


def _canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ToolBrokerError("MALFORMED_ARGUMENTS") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object key")
        result[key] = value
    return result


def _strict_json(raw: bytes) -> dict[str, object]:
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("constant")),
            parse_float=lambda _value: (_ for _ in ()).throw(ValueError("float")),
        )
    except (UnicodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ToolBrokerError("MALFORMED_ENVELOPE") from exc
    if type(value) is not dict or _canonical(value) != raw:
        raise ToolBrokerError("MALFORMED_ENVELOPE")
    return value


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def new_channel_token() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")


def sign_envelope(
    *,
    channel_token: str,
    channel_ref: str,
    tool_call_id: str,
    action: str,
    arguments: Mapping[str, object],
) -> dict[str, object]:
    """Trusted test/client helper implementing the extension wire contract."""

    try:
        raw_token = base64.urlsafe_b64decode(channel_token + "=")
    except (ValueError, UnicodeError) as exc:
        raise ValueError("invalid channel token") from exc
    if len(raw_token) != 32 or base64.urlsafe_b64encode(raw_token).rstrip(b"=").decode() != channel_token:
        raise ValueError("invalid channel token")
    unsigned = {
        "action": action,
        "arguments": dict(arguments),
        "channel_ref": channel_ref,
        "protocol": PROTOCOL,
        "tool_call_id": tool_call_id,
    }
    key = hashlib.sha256(raw_token).digest()
    authentication = hmac.new(key, AUTH_DOMAIN + _canonical(unsigned), hashlib.sha256).hexdigest()
    return {**unsigned, "channel_auth": authentication}


ToolHandler = Callable[[str, Mapping[str, object]], Mapping[str, object]]


@dataclass(frozen=True)
class ToolEndpoint:
    life_id: str
    socket_path: Path
    channel_ref: str
    channel_token: str
    allowed_actions: tuple[str, ...]


class _LifeDispatcher:
    def __init__(
        self,
        *,
        life_id: str,
        channel_ref: str,
        channel_token: str,
        handlers: Mapping[str, ToolHandler],
        maximum_calls: int,
        observation_sink: Callable[[dict[str, object]], None],
    ) -> None:
        if _CHANNEL_REF.fullmatch(channel_ref) is None:
            raise ValueError("invalid channel ref")
        if maximum_calls <= 0:
            raise ValueError("maximum_calls must be positive")
        raw_token = base64.urlsafe_b64decode(channel_token + "=")
        if len(raw_token) != 32:
            raise ValueError("invalid channel token")
        self.life_id = life_id
        self.channel_ref = channel_ref
        self._channel_key = hashlib.sha256(raw_token).digest()
        self._handlers = dict(handlers)
        self._maximum_calls = maximum_calls
        self._observation_sink = observation_sink
        self._lock = threading.RLock()
        self._activity = threading.Condition()
        self._outstanding = 0
        self._accepting = True
        self._responses: dict[str, tuple[str, dict[str, object], int]] = {}

    def _error(self, code: str) -> dict[str, object]:
        selected = code if _ERROR_CODE.fullmatch(code) else "INTERNAL_ERROR"
        return {"code": selected, "ok": False, "protocol": PROTOCOL}

    def dispatch(self, envelope: Mapping[str, object]) -> dict[str, object]:
        # Count before entering the serial replay/handler lock.  A request
        # queued behind a long verifier is therefore visible to the settlement
        # barrier and cannot slip through a transient zero-active observation.
        with self._activity:
            if not self._accepting:
                return self._error("BROKER_QUIESCING")
            self._outstanding += 1
        try:
            return self._dispatch_serialized(envelope)
        finally:
            with self._activity:
                self._outstanding -= 1
                self._activity.notify_all()

    def _dispatch_serialized(
        self, envelope: Mapping[str, object]
    ) -> dict[str, object]:
        with self._lock:
            request_bytes = b""
            request_hash = "0" * 64
            action = "invalid"
            tool_call_id = "invalid"
            response: dict[str, object]
            try:
                if type(envelope) is not dict or set(envelope) != {
                    "action", "arguments", "channel_auth", "channel_ref", "protocol", "tool_call_id",
                }:
                    raise ToolBrokerError("MALFORMED_ENVELOPE")
                action_value = envelope["action"]
                arguments = envelope["arguments"]
                tool_call_value = envelope["tool_call_id"]
                authentication = envelope["channel_auth"]
                if (
                    envelope["protocol"] != PROTOCOL
                    or envelope["channel_ref"] != self.channel_ref
                    or type(action_value) is not str
                    or _ACTION.fullmatch(action_value) is None
                    or type(tool_call_value) is not str
                    or _TOOL_CALL_ID.fullmatch(tool_call_value) is None
                    or type(arguments) is not dict
                    or type(authentication) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", authentication) is None
                ):
                    raise ToolBrokerError("MALFORMED_ENVELOPE")
                action = action_value
                tool_call_id = tool_call_value
                unsigned = {
                    "action": action,
                    "arguments": arguments,
                    "channel_ref": self.channel_ref,
                    "protocol": PROTOCOL,
                    "tool_call_id": tool_call_id,
                }
                expected = hmac.new(
                    self._channel_key,
                    AUTH_DOMAIN + _canonical(unsigned),
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(expected, authentication):
                    raise ToolBrokerError("AUTHENTICATION_FAILED")
                request_bytes = _canonical(unsigned)
                request_hash = _sha256(request_bytes)
                cached = self._responses.get(tool_call_id)
                if cached is not None:
                    cached_hash, cached_response, deliveries = cached
                    if cached_hash != request_hash:
                        raise ToolBrokerError("TOOL_CALL_ID_REUSE")
                    self._responses[tool_call_id] = (cached_hash, cached_response, deliveries + 1)
                    self._observe(
                        action=action,
                        arguments=arguments,
                        tool_call_id=tool_call_id,
                        request_sha256=request_hash,
                        response=cached_response,
                        replayed=True,
                        delivery_attempt=deliveries + 1,
                    )
                    return cached_response
                if len(self._responses) >= self._maximum_calls:
                    raise ToolBrokerError("TOOL_CALL_LIMIT")
                handler = self._handlers.get(action)
                if handler is None:
                    raise ToolBrokerError("ACTION_NOT_ALLOWED")
                result = handler(self.life_id, arguments)
                if type(result) is not dict:
                    raise ToolBrokerError("HANDLER_PROTOCOL_ERROR")
                response = {
                    "action": action,
                    "ok": True,
                    "protocol": PROTOCOL,
                    "result": dict(result),
                    "tool_call_id": tool_call_id,
                }
                if len(_canonical(response)) > MAXIMUM_RESPONSE_BYTES:
                    raise ToolBrokerError("RESULT_LIMIT_EXCEEDED")
            except ToolBrokerError as exc:
                response = self._error(exc.code)
            except Exception:
                response = self._error("INTERNAL_ERROR")

            # Authenticated, well-shaped ids get at-most-once replay even when
            # the action itself failed.  Malformed/unauthenticated traffic is
            # deliberately not allowed to fill the replay table.
            cacheable = (
                _TOOL_CALL_ID.fullmatch(tool_call_id) is not None
                and request_bytes != b""
                and (
                    tool_call_id in self._responses
                    or len(self._responses) < self._maximum_calls
                )
            )
            if cacheable:
                self._responses[tool_call_id] = (request_hash, response, 1)
            self._observe(
                action=action,
                arguments=envelope.get("arguments") if type(envelope) is dict else None,
                tool_call_id=tool_call_id,
                request_sha256=request_hash,
                response=response,
                replayed=False,
                delivery_attempt=1,
            )
            return response

    def seal_and_wait(self, deadline: float) -> bool:
        """Reject new dispatches and drain every already queued/active one."""

        with self._activity:
            self._accepting = False
            while self._outstanding:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._activity.wait(remaining)
            return True

    def quiescence_state(self) -> tuple[bool, int]:
        with self._activity:
            return (not self._accepting, self._outstanding)

    def _observe(
        self,
        *,
        action: str,
        arguments: object,
        tool_call_id: str,
        request_sha256: str,
        response: Mapping[str, object],
        replayed: bool,
        delivery_attempt: int,
    ) -> None:
        self._observation_sink({
            "life_id": self.life_id,
            "action": action,
            "tool_call_id": tool_call_id,
            "request_sha256": request_sha256,
            "arguments": arguments,
            "response": dict(response),
            "response_sha256": _sha256(_canonical(response)),
            "ok": response.get("ok") is True,
            "replayed": replayed,
            "delivery_attempt": delivery_attempt,
        })


class _ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = False
    # server_close is intentionally a drain barrier.  The coordinator seals
    # and drains dispatchers before taking its world snapshot; final shutdown
    # repeats that lossless policy instead of orphaning mutating handlers.
    block_on_close = True
    allow_reuse_address = False


class _ToolServer(_ThreadingUnixServer):
    def __init__(self, path: Path, dispatcher: _LifeDispatcher) -> None:
        self.dispatcher = dispatcher
        self.path = path
        self._identity: tuple[int, int] | None = None
        super().__init__(str(path), _ToolHandler)
        os.chmod(path, 0o600, follow_symlinks=False)
        metadata = path.lstat()
        if not stat.S_ISSOCK(metadata.st_mode):
            super().server_close()
            raise ValueError("tool endpoint is not a Unix socket")
        self._identity = (metadata.st_dev, metadata.st_ino)

    def server_close(self) -> None:
        super().server_close()
        try:
            metadata = self.path.lstat()
        except OSError:
            return
        if (
            self._identity is not None
            and stat.S_ISSOCK(metadata.st_mode)
            and (metadata.st_dev, metadata.st_ino) == self._identity
        ):
            self.path.unlink()


class _ToolHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        connection: socket.socket = self.request
        connection.settimeout(30)
        chunks: list[bytes] = []
        total = 0
        response: dict[str, object]
        try:
            while True:
                chunk = connection.recv(min(65_536, MAXIMUM_REQUEST_BYTES + 2 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAXIMUM_REQUEST_BYTES + 1:
                    raise ToolBrokerError("REQUEST_LIMIT_EXCEEDED")
                chunks.append(chunk)
            raw = b"".join(chunks)
            if not raw.endswith(b"\n") or raw[:-1].find(b"\n") >= 0 or b"\r" in raw:
                raise ToolBrokerError("MALFORMED_ENVELOPE")
            request = _strict_json(raw[:-1])
            response = self.server.dispatcher.dispatch(request)
        except ToolBrokerError as exc:
            response = {"code": exc.code, "ok": False, "protocol": PROTOCOL}
        except (OSError, TimeoutError):
            return
        except Exception:
            response = {"code": "INTERNAL_ERROR", "ok": False, "protocol": PROTOCOL}
        raw_response = _canonical(response) + b"\n"
        if len(raw_response) > MAXIMUM_RESPONSE_BYTES + 1:
            raw_response = _canonical({
                "code": "RESULT_LIMIT_EXCEEDED", "ok": False, "protocol": PROTOCOL,
            }) + b"\n"
        try:
            connection.sendall(raw_response)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return


class FrontierToolBroker:
    """Lifecycle owner for authenticated per-life tool endpoints."""

    def __init__(
        self,
        *,
        socket_root: Path,
        observation_log: Path,
        life_handlers: Mapping[str, Mapping[str, ToolHandler]],
        maximum_calls_per_life: int,
        quiescence_timeout_seconds: float = 555.0,
    ) -> None:
        self.socket_root = Path(socket_root)
        self.observation_log = Path(observation_log)
        if not self.socket_root.is_absolute() or self.socket_root.exists():
            raise ValueError("socket_root must be a new absolute path")
        if not self.observation_log.is_absolute() or self.observation_log.exists():
            raise ValueError("observation_log must be a new absolute path")
        if not life_handlers:
            raise ValueError("life handler map is empty")
        self._life_handlers = {life: dict(handlers) for life, handlers in life_handlers.items()}
        for life, handlers in self._life_handlers.items():
            if re.fullmatch(r"[A-Za-z0-9._-]{1,128}", life) is None or not handlers:
                raise ValueError("invalid life handler binding")
            if any(_ACTION.fullmatch(action) is None for action in handlers):
                raise ValueError("invalid broker action")
        if type(maximum_calls_per_life) is not int or maximum_calls_per_life <= 0:
            raise ValueError("invalid call limit")
        if (
            type(quiescence_timeout_seconds) not in {int, float}
            or not 0 < quiescence_timeout_seconds <= 900
        ):
            raise ValueError("invalid quiescence timeout")
        self._maximum_calls = maximum_calls_per_life
        self.quiescence_timeout_seconds = float(quiescence_timeout_seconds)
        self._observation_lock = threading.RLock()
        self._sequence = 0
        self._servers: list[tuple[_ToolServer, threading.Thread]] = []
        self._dispatchers: dict[str, _LifeDispatcher] = {}
        self._endpoints: dict[str, ToolEndpoint] = {}

    @property
    def endpoints(self) -> Mapping[str, ToolEndpoint]:
        return dict(self._endpoints)

    def _record_observation(self, value: dict[str, object]) -> None:
        with self._observation_lock:
            record = {
                "schema": OBSERVATION_SCHEMA,
                "sequence": self._sequence,
                "observed_at": _utc_now(),
                **value,
            }
            body = _canonical(record) + b"\n"
            if len(body) > MAXIMUM_OBSERVATION_BYTES:
                record["arguments"] = None
                record["response"] = None
                record["observation_truncated"] = True
                body = _canonical(record) + b"\n"
            if len(body) > MAXIMUM_OBSERVATION_BYTES:
                raise RuntimeError("tool observation exceeds hard bound")
            with self.observation_log.open("ab") as stream:
                stream.write(body)
                stream.flush()
                os.fsync(stream.fileno())
            self._sequence += 1

    def start(self) -> Mapping[str, ToolEndpoint]:
        if self._servers or self._endpoints:
            raise RuntimeError("tool broker already started")
        self.socket_root.mkdir(mode=0o700)
        self.observation_log.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        for index, life_id in enumerate(sorted(self._life_handlers)):
            token = new_channel_token()
            channel_ref = f"channel/pmw-frontier/{life_id}"
            dispatcher = _LifeDispatcher(
                life_id=life_id,
                channel_ref=channel_ref,
                channel_token=token,
                handlers=self._life_handlers[life_id],
                maximum_calls=self._maximum_calls,
                observation_sink=self._record_observation,
            )
            path = self.socket_root / f"life-{index}.sock"
            server = _ToolServer(path, dispatcher)
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.02},
                name=f"pmw-frontier-tools-{life_id}",
                daemon=False,
            )
            thread.start()
            self._servers.append((server, thread))
            self._dispatchers[life_id] = dispatcher
            self._endpoints[life_id] = ToolEndpoint(
                life_id=life_id,
                socket_path=path,
                channel_ref=channel_ref,
                channel_token=token,
                allowed_actions=tuple(sorted(self._life_handlers[life_id])),
            )
        return self.endpoints

    def quiesce_and_wait(self, life_ids: tuple[str, ...] | None = None) -> None:
        selected = tuple(sorted(self._dispatchers)) if life_ids is None else life_ids
        if (
            not selected
            or tuple(sorted(selected)) != selected
            or len(set(selected)) != len(selected)
            or any(life_id not in self._dispatchers for life_id in selected)
        ):
            raise RuntimeError("invalid broker quiescence life set")
        deadline = time.monotonic() + self.quiescence_timeout_seconds
        # Seal every life before waiting on any one life, so another life
        # cannot enter while an earlier dispatcher is being drained.
        for life_id in selected:
            dispatcher = self._dispatchers[life_id]
            with dispatcher._activity:
                dispatcher._accepting = False
        timed_out = [
            life_id
            for life_id in selected
            if not self._dispatchers[life_id].seal_and_wait(deadline)
        ]
        if timed_out:
            raise RuntimeError(
                "broker quiescence deadline exceeded: " + ",".join(timed_out)
            )

    def is_quiescent(self, life_ids: tuple[str, ...]) -> bool:
        return bool(life_ids) and all(
            life_id in self._dispatchers
            and self._dispatchers[life_id].quiescence_state() == (True, 0)
            for life_id in life_ids
        )

    def stop(self) -> None:
        failures: list[str] = []
        for server, _thread in self._servers:
            server.shutdown()
        if self._dispatchers:
            try:
                self.quiesce_and_wait(tuple(sorted(self._dispatchers)))
            except BaseException as exc:
                failures.append(f"quiescence:{type(exc).__name__}")
        for server, thread in self._servers:
            try:
                # block_on_close=True drains non-daemon request threads even
                # after a quiescence timeout; shutdown can fail closed but may
                # never orphan a late world mutation.
                server.server_close()
            except BaseException as exc:
                failures.append(f"server-close:{type(exc).__name__}")
            thread.join(timeout=10)
            if thread.is_alive():
                failures.append(thread.name)
        self._servers.clear()
        self._dispatchers.clear()
        self._endpoints.clear()
        try:
            self.socket_root.rmdir()
        except OSError:
            pass
        if failures:
            raise RuntimeError("tool broker threads did not stop: " + ",".join(failures))

    def __enter__(self) -> "FrontierToolBroker":
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def call_endpoint(endpoint: ToolEndpoint, envelope: Mapping[str, object]) -> dict[str, object]:
    """Bounded synchronous client used only by zero-model tests/preflight."""

    payload = _canonical(dict(envelope)) + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(os.fspath(endpoint.socket_path))
        client.sendall(payload)
        client.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = client.recv(65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAXIMUM_RESPONSE_BYTES + 1:
                raise RuntimeError("response limit")
            chunks.append(chunk)
    raw = b"".join(chunks)
    if not raw.endswith(b"\n"):
        raise RuntimeError("malformed response")
    return _strict_json(raw[:-1])

from __future__ import annotations

import asyncio
import json
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from .client import (
    CALLBACK_PATH,
    Pass23Config,
    Pass23Guard,
    canonicalize_pathname,
    has_suspicious_raw_path_syntax,
)

MAX_CALLBACK_BODY_BYTES = 64 * 1024


def _extract_raw_pathname(raw_target: str) -> str:
    """Extract unnormalized raw pathname from ASGI raw_path or WSGI RAW_URI/REQUEST_URI
    without URL-parser dot-segment collapsing (strips http(s)://host, ?query, and #fragment)."""
    target = raw_target
    lower = target.lower()
    if lower.startswith("http://") or lower.startswith("https://"):
        after_scheme = target[target.index("://") + 3 :]
        delim_idx = -1
        for idx, ch in enumerate(after_scheme):
            if ch in ("/", "\\", "?", "#"):
                delim_idx = idx
                break
        if delim_idx == -1:
            target = "/"
        else:
            rest = after_scheme[delim_idx:]
            target = rest if rest.startswith("/") else f"/{rest}"
    if "#" in target:
        target = target.split("#", 1)[0]
    if "?" in target:
        target = target.split("?", 1)[0]
    return target or "/"


class Pass23ASGIMiddleware:
    """Drop-in ASGI middleware for FastAPI, Starlette, Quart, and Litestar."""

    def __init__(self, app: Any, config: Pass23Config, opener: Optional[Callable[..., Any]] = None) -> None:
        self.app = app
        self.guard = Pass23Guard(config, opener=opener)

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        scope_type = scope.get("type")
        if scope_type not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        headers: Dict[str, str] = {}
        for raw_k, raw_v in scope.get("headers", []):
            k = raw_k.decode("latin1").lower()
            v = raw_v.decode("latin1")
            if k in headers:
                sep = "; " if k == "cookie" else ", "
                headers[k] = f"{headers[k]}{sep}{v}"
            else:
                headers[k] = v
        path = str(scope.get("path", "/"))
        raw_path_bytes = scope.get("raw_path")
        raw_path_str: Optional[str] = (
            _extract_raw_pathname(raw_path_bytes.decode("latin1"))
            if isinstance(raw_path_bytes, (bytes, bytearray)) and raw_path_bytes
            else None
        )
        canonical = canonicalize_pathname(path)
        query_string = (scope.get("query_string") or b"").decode("latin1")
        raw_scheme = str(scope.get("scheme", "wss" if scope_type == "websocket" else "https")).lower()
        if scope_type == "websocket":
            scheme = "https" if raw_scheme == "wss" else ("http" if raw_scheme == "ws" else raw_scheme)
            method = "GET"
        else:
            scheme = raw_scheme
            method = str(scope.get("method", "GET")).upper()
        host = headers.get("host") or "localhost"

        body = b""
        # P17-LOW-12: Only drain callback request body when raw path has no suspicious traversal syntax.
        if (
            scope_type == "http"
            and canonical == CALLBACK_PATH
            and method == "POST"
            and not has_suspicious_raw_path_syntax(raw_path_str or path)
        ):
            chunks: List[bytes] = []
            total_bytes = 0
            while True:
                msg = await receive()
                chunk = msg.get("body", b"") or b""
                total_bytes += len(chunk)
                if total_bytes > MAX_CALLBACK_BODY_BYTES:
                    err_body = json.dumps({"error": "callback_payload_too_large"}).encode("utf-8")
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 413,
                            "headers": [
                                (b"content-type", b"application/json"),
                                (b"cache-control", b"no-store"),
                            ],
                        }
                    )
                    await send({"type": "http.response.body", "body": err_body})
                    return
                chunks.append(chunk)
                if not msg.get("more_body", False):
                    break
            body = b"".join(chunks)

        client_tuple = scope.get("client")
        peer_ip = (
            str(client_tuple[0])
            if isinstance(client_tuple, (tuple, list)) and len(client_tuple) > 0 and client_tuple[0]
            else None
        )

        # Offload blocking HTTP I/O (policy sync, /api/v1/geo, /api/v1/verify) off the ASGI event loop
        ctx, response = await asyncio.to_thread(
            self.guard.evaluate,
            method=method,
            path=path,
            query_string=query_string,
            scheme=scheme,
            host=host,
            headers=headers,
            body_bytes=body,
            peer_ip=peer_ip,
            raw_path=raw_path_str,
        )

        if response is not None:
            status, resp_headers, resp_body = response
            if scope_type == "websocket":
                close_code = 4403 if status == 403 else 4401
                await send({"type": "websocket.close", "code": close_code})
                return
            await send(
                {
                    "type": "http.response.start",
                    "status": status,
                    "headers": [(k.encode("latin1"), v.encode("latin1")) for k, v in resp_headers],
                }
            )
            await send({"type": "http.response.body", "body": resp_body})
            return

        scope["pass23"] = ctx
        if scope_type == "http" and ctx is not None and ctx.clear_cookies:
            clear_encoded = [(k.encode("latin1"), v.encode("latin1")) for k, v in ctx.clear_cookies]

            async def send_with_clear(message: Dict[str, Any]) -> None:
                if message.get("type") == "http.response.start":
                    existing = list(message.get("headers") or [])
                    existing.extend(clear_encoded)
                    message = {**message, "headers": existing}
                await send(message)

            await self.app(scope, receive, send_with_clear)
            return

        await self.app(scope, receive, send)


class Pass23WSGIMiddleware:
    """Drop-in WSGI middleware for Flask and Django."""

    def __init__(self, app: Any, config: Pass23Config, opener: Optional[Callable[..., Any]] = None) -> None:
        self.app = app
        self.guard = Pass23Guard(config, opener=opener)

    def __call__(self, environ: Dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        headers: Dict[str, str] = {}
        for k, v in environ.items():
            if k.startswith("HTTP_"):
                headers[k[5:].replace("_", "-").lower()] = str(v)
        if "CONTENT_TYPE" in environ:
            headers["content-type"] = str(environ["CONTENT_TYPE"])

        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        script_name = str(environ.get("SCRIPT_NAME", "") or "")
        path_info = str(environ.get("PATH_INFO", "/") or "/")
        path = f"{script_name.rstrip('/')}{path_info}" if script_name else path_info
        raw_uri = environ.get("RAW_URI") or environ.get("REQUEST_URI")
        raw_path: Optional[str] = (
            _extract_raw_pathname(str(raw_uri)) if isinstance(raw_uri, str) and raw_uri else None
        )
        canonical = canonicalize_pathname(raw_path or path)
        query_string = str(environ.get("QUERY_STRING", ""))
        scheme = str(environ.get("wsgi.url_scheme", "https"))
        host = environ.get("HTTP_HOST") or "localhost"

        body = b""
        # P17-LOW-12: Only drain callback request body when raw path has no suspicious traversal syntax.
        if (
            canonical == CALLBACK_PATH
            and method == "POST"
            and not has_suspicious_raw_path_syntax(raw_path or path)
        ):
            raw_len = environ.get("CONTENT_LENGTH")
            try:
                length: Optional[int] = int(raw_len) if raw_len not in (None, "") else None
            except Exception:
                length = None
            if length is not None and length > MAX_CALLBACK_BODY_BYTES:
                err_body = json.dumps({"error": "callback_payload_too_large"}).encode("utf-8")
                start_response(
                    "413 Payload Too Large",
                    [("content-type", "application/json"), ("cache-control", "no-store")],
                )
                return [err_body]
            if "wsgi.input" in environ:
                try:
                    to_read = length if (length is not None and length >= 0) else (MAX_CALLBACK_BODY_BYTES + 1)
                    body = environ["wsgi.input"].read(min(to_read, MAX_CALLBACK_BODY_BYTES + 1))
                except Exception:
                    body = b""
                if len(body) > MAX_CALLBACK_BODY_BYTES:
                    err_body = json.dumps({"error": "callback_payload_too_large"}).encode("utf-8")
                    start_response(
                        "413 Payload Too Large",
                        [("content-type", "application/json"), ("cache-control", "no-store")],
                    )
                    return [err_body]

        peer_ip = str(environ.get("REMOTE_ADDR") or "").strip() or None

        ctx, response = self.guard.evaluate(
            method=method,
            path=path,
            raw_path=raw_path,
            query_string=query_string,
            scheme=scheme,
            host=host,
            headers=headers,
            body_bytes=body,
            peer_ip=peer_ip,
        )

        if response is not None:
            status, resp_headers, resp_body = response
            status_text = {
                302: "302 Found",
                303: "303 See Other",
                401: "401 Unauthorized",
                403: "403 Forbidden",
                413: "413 Payload Too Large",
                503: "503 Service Unavailable",
            }.get(status, f"{status} Status")
            start_response(status_text, resp_headers)
            return [resp_body]

        environ["pass23"] = ctx
        if ctx is not None and ctx.clear_cookies:
            clear_list = list(ctx.clear_cookies)

            def start_response_with_clear(
                status: str,
                response_headers: List[Tuple[str, str]],
                exc_info: Any = None,
            ) -> Any:
                merged = list(response_headers) + clear_list
                return start_response(status, merged, exc_info)

            return self.app(environ, start_response_with_clear)

        return self.app(environ, start_response)

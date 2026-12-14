from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from .client import CALLBACK_PATH, Pass23Config, Pass23Guard


class Pass23ASGIMiddleware:
    """Drop-in ASGI middleware for FastAPI, Starlette, Quart, and Litestar."""

    def __init__(self, app: Any, config: Pass23Config, opener: Optional[Callable[..., Any]] = None) -> None:
        self.app = app
        self.guard = Pass23Guard(config, opener=opener)

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin1"): v.decode("latin1") for k, v in scope.get("headers", [])}
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        query_string = (scope.get("query_string") or b"").decode("latin1")
        scheme = str(scope.get("scheme", "https"))
        host = headers.get("host") or "localhost"

        body = b""
        if path == CALLBACK_PATH and method == "POST":
            chunks: List[bytes] = []
            while True:
                msg = await receive()
                chunks.append(msg.get("body", b""))
                if not msg.get("more_body", False):
                    break
            body = b"".join(chunks)

        client_tuple = scope.get("client")
        peer_ip = (
            str(client_tuple[0])
            if isinstance(client_tuple, (tuple, list)) and len(client_tuple) > 0 and client_tuple[0]
            else None
        )

        ctx, response = self.guard.evaluate(
            method=method,
            path=path,
            query_string=query_string,
            scheme=scheme,
            host=host,
            headers=headers,
            body_bytes=body,
            peer_ip=peer_ip,
        )

        if response is not None:
            status, resp_headers, resp_body = response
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
        path = str(environ.get("PATH_INFO", "/"))
        query_string = str(environ.get("QUERY_STRING", ""))
        scheme = str(environ.get("wsgi.url_scheme", "https"))
        host = environ.get("HTTP_HOST") or "localhost"

        body = b""
        if path == CALLBACK_PATH and method == "POST":
            try:
                length = int(environ.get("CONTENT_LENGTH") or 0)
                if length > 0 and "wsgi.input" in environ:
                    body = environ["wsgi.input"].read(length)
            except Exception:
                body = b""

        peer_ip = str(environ.get("REMOTE_ADDR") or "").strip() or None

        ctx, response = self.guard.evaluate(
            method=method,
            path=path,
            query_string=query_string,
            scheme=scheme,
            host=host,
            headers=headers,
            body_bytes=body,
            peer_ip=peer_ip,
        )

        if response is not None:
            status, resp_headers, resp_body = response
            status_text = {302: "302 Found", 303: "303 See Other", 401: "401 Unauthorized", 403: "403 Forbidden", 503: "503 Service Unavailable"}.get(
                status, f"{status} Status"
            )
            start_response(status_text, resp_headers)
            return [resp_body]

        environ["pass23"] = ctx
        return self.app(environ, start_response)

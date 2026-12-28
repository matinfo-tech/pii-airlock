"""Local privacy gateway: a reverse proxy that scrubs PII out and restores it in.

Point any LLM client at this proxy via its base-URL setting. Outbound request
bodies have PII replaced with stable tokens before they leave the machine;
inbound responses (including SSE streams) have the real values restored, so the
client never knows the difference.

    client ──http──▶ pii-airlock proxy ──https──▶ provider API
            ◀────────  (restore)  ◀──────────  (scrub)

No TLS interception: the client connects to this local plaintext endpoint, and
the proxy makes the real HTTPS call upstream. Auth headers pass through verbatim
and are never logged. A fresh mapping object is used per request (with a
configurable backend). Message text is only printed when ``show_messages`` is
explicitly enabled; restored incoming text can contain personal data.

Fail closed: a request body the proxy cannot scrub (unknown endpoint, or not
valid JSON) is refused rather than forwarded, unless its path matches one of
the configured ``passthrough_paths``.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

from . import binary
from .config import Config, load_config
from .engine import PolicyBlocked
from .mapping_store import build_mapping_store
from .payload import (
    StreamState,
    binary_parts,
    format_sse,
    get_adapter,
    restore_sse_event,
    scrub_payload,
    split_sse_event,
)
from .token_key import token_key

# Default upstreams (override per deployment via build_app / CLI flags).
DEFAULT_UPSTREAMS: dict[str, str] = {
    "openai": "https://api.openai.com",
    "anthropic": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com",
}

# Request/response headers we must not forward verbatim (hop-by-hop or recomputed).
_DROP_REQUEST_HEADERS = {"host", "content-length", "accept-encoding", "connection"}
_DROP_RESPONSE_HEADERS = {"content-length", "content-encoding", "transfer-encoding", "connection"}

# Locate message text without dumping payloads, protocol credentials or attachments.
_MESSAGE_FIELDS = frozenset({
    "messages", "input", "prompt", "system", "instructions", "contents",
    "systemInstruction", "system_instruction", "choices", "message", "delta", "content",
    "text", "completion", "candidates", "parts", "output", "response", "item", "part", "refusal",
})


def _console_line(text: str) -> None:
    try:
        print(text, file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass  # A closed diagnostic console must not interrupt forwarding or cleanup.


def _message_texts(value: object) -> Iterator[str]:
    if isinstance(value, str):
        if value:
            yield value
    elif isinstance(value, list):
        for item in value:
            yield from _message_texts(item)
    elif isinstance(value, dict):
        if value.get("type") in ("thinking", "redacted_thinking"):
            return
        for field, item in value.items():
            if field in _MESSAGE_FIELDS:
                yield from _message_texts(item)


def _show_messages(provider: str, direction: str, value: object) -> None:
    for text in _message_texts(value):
        # Quoting keeps newlines and terminal escape sequences out of console control flow.
        quoted = json.dumps(text, ensure_ascii=False)
        _console_line(f"[pii-airlock] {provider} {direction}: {quoted}")


def _show_sse_messages(provider: str, events: str) -> None:
    for block in events.split("\n\n"):
        _, data = split_sse_event(block)
        if data is None or data.strip() == "[DONE]":
            continue
        try:
            value = json.loads(data)
        except ValueError:
            continue
        if isinstance(value, dict):
            _show_messages(provider, "incoming restored", value)


def _require_deps():
    try:
        import httpx  # noqa: F401
        import starlette  # noqa: F401
        import uvicorn  # noqa: F401
    except ModuleNotFoundError as exc:
        from .install_info import missing_dependency

        raise SystemExit(missing_dependency(exc.name or "httpx, starlette and uvicorn",
                                            "The gateway")) from exc


def _is_generation_endpoint(adapter, path: str) -> bool:
    return any(frag in path for frag in adapter.request_endpoints)


def _normalize_sse_headers(response) -> None:
    """Recognize successful Responses streams with nonstandard content types."""
    request = response.request
    if not (request.method == "POST" and request.url.path.rstrip("/").endswith("/responses")
            and response.status_code == 200):
        return
    content_type = response.headers.get("content-type", "")
    mime = content_type.partition(";")[0].strip().lower()
    if mime == "text/event-stream":
        if not content_type.startswith("text/event-stream"):
            response.headers["content-type"] = "text/event-stream"
    elif mime in {"", "application/octet-stream", "text/plain"} and (
            "text/event-stream" in request.headers.get("accept", "").lower()):
        response.headers["content-type"] = "text/event-stream"


def _scrub_request(engine, payload: dict, adapter, mapping) -> dict:
    """Scrub a request body: all its strings are analyzed first, so a value found
    in any message (or tool result) is scrubbed in every one, earlier ones too."""
    return engine.scrub_all(lambda f: scrub_payload(payload, adapter, f), mapping)


def _binary_detector(engine):
    """texts -> entity counts, with the gateway's engine and policy (see binary.py)."""
    def detect(texts: list[str]) -> Counter:
        engine.prime(texts)
        return Counter(d.entity_type for t in texts for d in engine.detect(t))

    return detect


def _check_binary(detect, config: Config, payload: dict, adapter) -> str | None:
    """Refusal message for the request's images, audio and files (see binary.py)."""
    if config.binary_parts == "allow":
        return None
    return binary.check(binary_parts(payload, adapter), config.binary_parts, detect)


def _is_passthrough(config: Config, provider: str, path: str) -> bool:
    """Whether an unscrubbable body may be forwarded raw (explicit opt-in).

    A listed ``<provider>/<path>`` is a path prefix, whole segments only: ``openai/v1/files``
    covers ``openai/v1/files/file-1``, not ``openai/v1/filesX``. A path with a dot segment
    or a ``%`` is never forwarded raw: it could resolve to another endpoint upstream."""
    segments = [provider, *path.split("/")]
    if any(s in (".", "..") or "%" in s for s in segments):
        return False
    for entry in config.passthrough_paths:
        prefix = entry.strip("/").split("/")
        if prefix != [""] and segments[: len(prefix)] == prefix:
            return True
    return False


def build_app(
    config: Config | None = None,
    upstreams: dict[str, str] | None = None,
    engine=None,
    client=None,
    mapping_store=None,
    *,
    show_messages: bool = False,
):
    """Build the Starlette ASGI app for the gateway.

    `engine` and `client` may be injected for testing; otherwise a real
    ScrubEngine and httpx.AsyncClient are created. `show_messages` opts into
    sensitive message text on stderr; HTTP headers and whole payloads are not printed.
    """
    _require_deps()
    import httpx
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.requests import Request
    from starlette.responses import Response, StreamingResponse
    from starlette.routing import Route

    from .engine import ScrubEngine

    if show_messages:
        _console_line(
            "pii-airlock: --show-messages enabled. Restored incoming messages may contain "
            "personal data. Do not share or save this console output."
        )
    config = config or load_config()
    token_key(config)  # fail at startup on a bad token_style / token_rotation
    upstreams = {**DEFAULT_UPSTREAMS, **(upstreams or {})}
    engine = engine if engine is not None else ScrubEngine(config)
    detect_binary = _binary_detector(engine)
    client = client if client is not None else httpx.AsyncClient(
        timeout=httpx.Timeout(600.0, connect=10.0)
    )
    mapping_store = mapping_store if mapping_store is not None else build_mapping_store(
        config.mapping_backend,
        root=Path(config.mapping_dir) if config.mapping_dir else None,
        encrypt=config.mapping_encryption,
    )

    async def handle(request: Request) -> Response:
        provider = request.path_params["provider"]
        path = request.path_params["path"]
        map_key: str | None = None
        try:
            adapter = get_adapter(provider)
        except ValueError:
            return Response(f"Unknown provider '{provider}'.", status_code=404)

        upstream = upstreams.get(provider)
        if not upstream:
            return Response(f"No upstream configured for '{provider}'.", status_code=404)

        body = await request.body()
        req_headers = {
            k: v for k, v in request.headers.items() if k.lower() not in _DROP_REQUEST_HEADERS
        }

        # --- scrub outbound; refuse what we can't scrub (fail closed) ---
        # Per request, not at startup: the stable-token key rotates (token_rotation).
        mapping = mapping_store.create(token_key(config),
                                       surrogates=config.token_style == "surrogate")
        # Every body is scrubbed or refused, whatever the method: a GET can carry one.
        has_body = bool(body)
        scrub_this = has_body and _is_generation_endpoint(adapter, path)
        if has_body and not scrub_this and not _is_passthrough(config, provider, path):
            return Response(
                f"pii-airlock: refusing to forward a request body to '{provider}/{path}' "
                "— this endpoint is not scrubbed. If it carries no personal data, add it "
                "to `passthrough_paths` in your config.",
                status_code=403,
            )
        if scrub_this:
            try:
                payload = json.loads(body)
            except ValueError:
                payload = None
            if not isinstance(payload, dict):
                return Response(
                    "pii-airlock: refusing to forward a request body that is not a JSON "
                    "object (cannot scrub it).",
                    status_code=400,
                )
            try:
                refusal = await run_in_threadpool(
                    _check_binary, detect_binary, config, payload, adapter)
                if refusal:
                    return Response(refusal, status_code=403)
                scrubbed = await run_in_threadpool(
                    _scrub_request, engine, payload, adapter, mapping
                )
            except PolicyBlocked as exc:
                # The value itself is never echoed: only entity types and counts.
                return Response(
                    f"pii-airlock: request not sent — {exc}. Remove it from the "
                    "conversation, or change `entity_actions` in your policy.",
                    status_code=403,
                )
            except RuntimeError as exc:
                # e.g. spaCy model not installed — fail loud, don't leak by
                # silently forwarding the original PII.
                return Response(
                    f"pii-airlock: cannot scrub request — {exc}\n"
                    "Run `pii-airlock download-models`.",
                    status_code=503,
                )
            body = json.dumps(scrubbed, ensure_ascii=False).encode("utf-8")
            if show_messages:
                _show_messages(provider, "outgoing scrubbed", scrubbed)

        streaming = False  # a stream deletes the mapping itself, once it has ended
        try:
            if scrub_this:
                map_key = mapping_store.save(mapping)
                mapping = mapping_store.load(map_key)

            # Forward the raw query string so multi-value params (and Gemini's ?key=)
            # are preserved exactly.
            url = f"{upstream.rstrip('/')}/{path}"
            upstream_req = client.build_request(
                request.method, url,
                params=request.url.query or None, headers=req_headers, content=body,
            )
            try:
                upstream_resp = await client.send(upstream_req, stream=True)
            except httpx.HTTPError as exc:
                return Response(f"pii-airlock: upstream request failed — {exc}",
                                status_code=502)

            _normalize_sse_headers(upstream_resp)
            resp_headers = {
                k: v for k, v in upstream_resp.headers.items()
                if k.lower() not in _DROP_RESPONSE_HEADERS
            }
            content_type = upstream_resp.headers.get("content-type", "")

            # --- restore inbound: stream (SSE) ---
            if scrub_this and content_type.startswith("text/event-stream"):
                response = StreamingResponse(
                    _restore_stream(
                        upstream_resp,
                        adapter,
                        mapping,
                        mapping_store=mapping_store,
                        map_key=map_key,
                        show_messages=show_messages,
                    ),
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                    media_type="text/event-stream",
                )
                streaming = True
                return response

            # --- restore inbound: buffered (JSON, or Gemini's array stream) ---
            try:
                raw = await upstream_resp.aread()
            except httpx.HTTPError as exc:
                return Response(f"pii-airlock: upstream response failed — {exc}",
                                status_code=502)
            finally:
                await upstream_resp.aclose()
            if scrub_this and "json" in content_type:
                try:
                    data = json.loads(raw)
                    data = adapter.restore_response(data, mapping.restore)
                    raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
                    if show_messages:
                        _show_messages(provider, "incoming restored", data)
                except ValueError:
                    pass  # not JSON after all (e.g. an error page) — pass through
            return Response(raw, status_code=upstream_resp.status_code, headers=resp_headers)
        finally:
            if map_key is not None and not streaming:
                mapping_store.delete(map_key)

    async def health(_request: Request) -> Response:
        return Response(json.dumps({"status": "ok", "languages": config.languages}),
                        media_type="application/json")

    routes = [
        Route("/healthz", health, methods=["GET"]),
        Route("/{provider}/{path:path}", handle,
              methods=["GET", "POST", "PUT", "PATCH", "DELETE"]),
    ]
    app = Starlette(routes=routes)

    app.state.engine = engine
    app.state.mapping_store = mapping_store
    return app


async def _restore_stream(
    upstream_resp, adapter, mapping, mapping_store=None, map_key: str | None = None,
    *, show_messages: bool = False,
):
    """Yield SSE events with tokens restored, reassembling tokens split across chunks.

    Each text channel (choice, content block, tool call) is restored separately;
    held-back tails are released before their block/choice closes.
    """
    buffer = ""
    previous_cr = False
    try:
        state = StreamState(mapping.restore)
        async for text in upstream_resp.aiter_text():
            if not text:
                continue
            # A CR was already normalized; discard its LF even across HTTP chunks.
            if previous_cr and text.startswith("\n"):
                text = text[1:]
            previous_cr = text.endswith("\r")
            buffer += text.replace("\r\n", "\n").replace("\r", "\n")
            while "\n\n" in buffer:
                event, _, buffer = buffer.partition("\n\n")
                restored = restore_sse_event(event, adapter, state)
                if show_messages:
                    _show_sse_messages(adapter.name, restored)
                yield restored
        if buffer.strip():
            restored = restore_sse_event(buffer, adapter, state)
            if show_messages:
                _show_sse_messages(adapter.name, restored)
            yield restored
        # Truncated stream: release whatever is still held back.
        tail = format_sse(adapter.finish(state))
        if tail:
            if show_messages:
                _show_sse_messages(adapter.name, tail)
            yield tail
    finally:
        try:
            await upstream_resp.aclose()
        finally:
            if map_key is not None and mapping_store is not None:
                mapping_store.delete(map_key)


def run(
    host: str = "127.0.0.1",
    port: int = 8745,
    config: Config | None = None,
    upstreams: dict[str, str] | None = None,
    engine=None,
    *,
    show_messages: bool = False,
) -> None:
    """Run the gateway with uvicorn (blocking).

    The models load before the port opens, so the first request does not wait for them
    and a model that cannot load stops the gateway here (ModelNotAvailable).
    """
    _require_deps()
    import uvicorn

    from .engine import ScrubEngine

    if engine is None:
        engine = ScrubEngine(config or load_config())
    app = build_app(engine.config, upstreams, engine=engine,
                    show_messages=show_messages)  # checks the settings first
    engine.load()
    uvicorn.run(app, host=host, port=port, log_level="warning", access_log=False)

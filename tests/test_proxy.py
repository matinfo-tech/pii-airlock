"""Proxy gateway: scrub-out + restore-in, with a mocked upstream and fake engine.

Skipped entirely if the optional proxy deps (httpx/starlette) aren't installed.
"""

from __future__ import annotations

import asyncio
import json
import re
import warnings
from collections.abc import AsyncIterator
from contextlib import nullcontext

import pytest

pytest.importorskip("httpx")
pytest.importorskip("starlette")

import httpx  # noqa: E402

from pii_airlock.mapping import Mapping  # noqa: E402
from pii_airlock.payload import get_adapter  # noqa: E402
from pii_airlock.proxy import _restore_stream, build_app  # noqa: E402


class FakeEngine:
    """Stub ScrubEngine: replaces the literal name 'Alice' with a stable token."""

    def __init__(self):
        self.collected: list[str] = []

    def scrub_all(self, run, mapping, texts=None):
        from pii_airlock.engine import collect_texts

        self.collected.extend(collect_texts(run))
        return run(lambda t: self.scrub(t, mapping))

    def scrub(self, text: str, mapping: Mapping, language=None) -> str:
        if "Alice" in text:
            token = mapping.token_for("PERSON", "Alice")
            return text.replace("Alice", token)
        return text


class CountingStore:
    def __init__(self):
        self.created = 0
        self.saved = 0
        self.loaded = 0
        self.deleted = 0
        self._mapping = None
        self._key = "k1"

    def create(self, key=None, *, surrogates=False) -> Mapping:
        self.created += 1
        return Mapping(key, surrogates=surrogates)

    def save(self, mapping: Mapping, *, key: str | None = None) -> str:
        self.saved += 1
        self._mapping = mapping
        return key or self._key

    def load(self, key: str) -> Mapping:
        self.loaded += 1
        assert self._mapping is not None
        return self._mapping

    def delete(self, key: str) -> None:
        self.deleted += 1


class FakeStreamResponse:
    """Expose exact text chunks, including empty ones, without HTTPX buffering."""

    def __init__(self, chunks: list[str], *, close_error: Exception | None = None):
        self.chunks = chunks
        self.close_error = close_error
        self.close_calls = 0

    async def aiter_text(self) -> AsyncIterator[str]:
        for chunk in self.chunks:
            yield chunk

    async def aclose(self) -> None:
        self.close_calls += 1
        if self.close_error is not None:
            raise self.close_error


def _response_delta(text: str) -> str:
    chunk = {"type": "response.output_text.delta", "output_index": 0,
             "content_index": 0, "delta": text}
    return f"event: response.output_text.delta\ndata: {json.dumps(chunk)}\n\n"


def _response_deltas(sse: str) -> list[str]:
    return [
        json.loads(line[5:].strip())["delta"]
        for line in sse.splitlines()
        if line.startswith("data:") and line[5:].strip() != "[DONE]"
    ]


def _app(handler, **options):
    transport = httpx.MockTransport(handler)
    client = httpx.AsyncClient(transport=transport)
    return build_app(engine=FakeEngine(), client=client, **options)


def _client(app):
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=(
                r"Using `httpx` with `starlette\.testclient` is deprecated; "
                r"install `httpx2` instead\."
            ),
        )
        from starlette.testclient import TestClient

    return TestClient(app)


def test_non_streaming_roundtrip():
    seen = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen["sent"] = body["messages"][0]["content"]
        # echo the (scrubbed) prompt back as the assistant message
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={"choices": [{"message": {"role": "assistant", "content": seen["sent"]}}]},
        )

    client = _client(_app(upstream))
    resp = client.post(
        "/openai/v1/chat/completions",
        json={"model": "gpt-x", "messages": [{"role": "user", "content": "call Alice"}]},
    )
    assert resp.status_code == 200
    # upstream must have seen the scrubbed token, NOT the real name
    assert "Alice" not in seen["sent"]
    assert re.search(r"<PERSON_\d{6}>", seen["sent"])  # stable token
    # client must get the real name back
    assert resp.json()["choices"][0]["message"]["content"] == "call Alice"


def test_request_strings_are_scrubbed_together():
    engine = FakeEngine()

    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": []})

    client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    resp = _client(build_app(engine=engine, client=client)).post(
        "/openai/v1/chat/completions",
        json={"model": "gpt-x", "messages": [
            {"role": "system", "content": "be brief"},
            {"role": "user", "content": "call Alice"},
        ]},
    )
    assert resp.status_code == 200
    assert {"be brief", "call Alice"} <= set(engine.collected)


def test_streaming_roundtrip_restores_tokens():
    def upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        scrubbed = body["messages"][0]["content"]  # contains <PERSON_nnnnnn>
        token = scrubbed.split("call ")[1]
        sse = (
            f'data: {json.dumps({"choices": [{"delta": {"content": "call "}}]})}\n\n'
            f'data: {json.dumps({"choices": [{"delta": {"content": token}}]})}\n\n'
            "data: [DONE]\n\n"
        )
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, content=sse.encode()
        )

    client = _client(_app(upstream))
    resp = client.post(
        "/openai/v1/chat/completions",
        json={"model": "gpt-x", "stream": True,
              "messages": [{"role": "user", "content": "call Alice"}]},
    )
    assert resp.status_code == 200
    # reassemble the streamed text the way a client would
    text = ""
    for line in resp.text.splitlines():
        if line.startswith("data:") and "[DONE]" not in line:
            chunk = json.loads(line[5:].strip())
            text += chunk["choices"][0]["delta"].get("content", "")
    assert text == "call Alice"


def test_streaming_handles_crlf_event_boundaries():
    def upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        token = body["messages"][0]["content"].split("call ")[1]
        # provider that uses CRLF SSE separators
        sse = (
            f'data: {json.dumps({"choices": [{"delta": {"content": "call "}}]})}\r\n\r\n'
            f'data: {json.dumps({"choices": [{"delta": {"content": token}}]})}\r\n\r\n'
            "data: [DONE]\r\n\r\n"
        )
        return httpx.Response(
            200, headers={"content-type": "text/event-stream"}, content=sse.encode()
        )

    client = _client(_app(upstream))
    resp = client.post(
        "/openai/v1/chat/completions",
        json={"model": "gpt-x", "stream": True,
              "messages": [{"role": "user", "content": "call Alice"}]},
    )
    text = ""
    for line in resp.text.splitlines():
        if line.startswith("data:") and "[DONE]" not in line:
            text += json.loads(line[5:].strip())["choices"][0]["delta"].get("content", "")
    assert text == "call Alice"


@pytest.mark.parametrize("separator_chunks", [
    ("\n", "\n"),
    ("\r\n", "\r\n"),
    ("\r", "", "\n\r", "", "\n"),
    ("\r", "", "\r"),
    ("\r", "\n", "\n"),
    ("\n", "\r", "\n"),
])
def test_streaming_handles_chunked_event_boundaries(separator_chunks):
    mapping = Mapping()
    token = mapping.token_for("PERSON", "Alice")
    first = _response_delta("call " + token[:4]).removesuffix("\n\n")
    second = _response_delta(token[4:]).removesuffix("\n\n")
    cut = first.index(token[:4]) + 2
    upstream = FakeStreamResponse([
        "", first[:cut], "", first[cut:], *separator_chunks,
        "", second, *separator_chunks, "data: [DONE]", *separator_chunks, "",
    ])

    async def consume() -> list[str]:
        return [part async for part in _restore_stream(upstream, get_adapter("openai"), mapping)]

    events = asyncio.run(consume())
    assert len(events) == 3
    assert _response_deltas("".join(events)) == ["call ", "Alice"]
    assert events[-1] == "data: [DONE]\n\n"
    assert "\r" not in "".join(events)
    assert upstream.close_calls == 1


@pytest.mark.parametrize("ending_chunks", [
    (), ("\r",), ("\n",), ("\r", "", "\n"), ("\n", "\n"),
])
def test_streaming_flushes_the_final_event_and_held_tail_at_eof(ending_chunks):
    mapping = Mapping()
    token = mapping.token_for("PERSON", "Alice")
    event = _response_delta("call " + token + " " + token[:4]).removesuffix("\n\n")
    upstream = FakeStreamResponse([event, "", *ending_chunks])

    async def consume() -> list[str]:
        return [part async for part in _restore_stream(upstream, get_adapter("openai"), mapping)]

    events = asyncio.run(consume())
    assert _response_deltas("".join(events)) == ["call Alice ", token[:4]]
    assert all(event.endswith("\n\n") for event in events)
    assert upstream.close_calls == 1


@pytest.mark.parametrize("early_close", [False, True])
@pytest.mark.parametrize("close_raises", [False, True])
def test_stream_cleanup_deletes_the_mapping_even_when_upstream_close_fails(
    early_close, close_raises,
):
    store = CountingStore()
    mapping = store.create()
    token = mapping.token_for("PERSON", "Alice")
    map_key = store.save(mapping)
    upstream = FakeStreamResponse(
        [_response_delta(token), "data: [DONE]\n\n"],
        close_error=RuntimeError("upstream close failed") if close_raises else None,
    )

    async def consume() -> None:
        stream = _restore_stream(upstream, get_adapter("openai"), mapping,
                                 mapping_store=store, map_key=map_key)
        assert _response_deltas(await anext(stream)) == ["Alice"]
        assert upstream.close_calls == store.deleted == 0
        context = (pytest.raises(RuntimeError, match="upstream close failed")
                   if close_raises else nullcontext())
        with context:
            if early_close:
                await stream.aclose()
            else:
                assert [part async for part in stream] == ["data: [DONE]\n\n"]
        # Check before asyncio.run shuts down any remaining async generators.
        assert upstream.close_calls == 1
        assert store.deleted == 1

    asyncio.run(consume())


def test_stream_cleanup_runs_when_stream_state_construction_fails(monkeypatch):
    from pii_airlock import proxy

    store = CountingStore()
    mapping = store.create()
    map_key = store.save(mapping)
    upstream = FakeStreamResponse([])

    def fail_state(restore):
        raise RuntimeError("cannot initialize stream state")

    monkeypatch.setattr(proxy, "StreamState", fail_state)

    async def consume() -> None:
        stream = _restore_stream(upstream, get_adapter("openai"), mapping,
                                 mapping_store=store, map_key=map_key)
        with pytest.raises(RuntimeError, match="cannot initialize stream state"):
            await anext(stream)
        assert upstream.close_calls == 1
        assert store.deleted == 1

    asyncio.run(consume())


def test_non_generation_endpoint_passes_through():
    def upstream(request: httpx.Request) -> httpx.Response:
        # body must be forwarded unchanged for non-generation paths
        return httpx.Response(200, json={"data": ["model-a", "model-b"]})

    client = _client(_app(upstream))
    resp = client.get("/openai/v1/models")
    assert resp.status_code == 200
    assert resp.json()["data"] == ["model-a", "model-b"]


def test_unknown_provider_404():
    def upstream(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        return httpx.Response(200)

    client = _client(_app(upstream))
    assert client.post("/bogus/v1/x", json={}).status_code == 404


def test_healthz():
    def upstream(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        return httpx.Response(200)

    client = _client(_app(upstream))
    assert client.get("/healthz").status_code == 200


def test_upstream_failure_returns_502():
    def upstream(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    client = _client(_app(upstream))
    resp = client.post(
        "/openai/v1/chat/completions",
        json={"model": "x", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert resp.status_code == 502
    assert "upstream request failed" in resp.text


def test_missing_model_returns_503_and_does_not_leak():
    class RaisingEngine:
        def scrub_all(self, run, mapping, texts=None):
            raise RuntimeError("No spaCy models configured for languages ['en', 'fr'].")

        def scrub(self, text, mapping, language=None):
            raise RuntimeError("No spaCy models configured for languages ['en', 'fr'].")

    sent = {}

    def upstream(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        sent["hit"] = True
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(upstream)
    app = build_app(engine=RaisingEngine(), client=httpx.AsyncClient(transport=transport))
    resp = _client(app).post(
        "/openai/v1/chat/completions",
        json={"model": "x", "messages": [{"role": "user", "content": "call Alice"}]},
    )
    assert resp.status_code == 503
    assert "download-models" in resp.text
    assert "hit" not in sent  # never forwarded upstream → no PII leak on failure


def test_proxy_uses_injected_mapping_store():
    store = CountingStore()

    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={"choices": [{"message": {"role": "assistant", "content": "ok"}}]},
        )

    transport = httpx.MockTransport(upstream)
    app = build_app(
        engine=FakeEngine(),
        client=httpx.AsyncClient(transport=transport),
        mapping_store=store,
    )
    resp = _client(app).post(
        "/openai/v1/chat/completions",
        json={"model": "x", "messages": [{"role": "user", "content": "call Alice"}]},
    )
    assert resp.status_code == 200
    assert store.created == 1
    assert store.saved == 1
    assert store.loaded == 1
    assert store.deleted == 1


def test_the_mapping_is_deleted_when_restoring_the_reply_fails():
    """A reply that breaks the restore (nested too deep for the JSON parser) ends in a
    server error; the request's mapping must not stay behind."""
    store = CountingStore()
    deep = b"[" * 100_000 + b"]" * 100_000

    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "application/json"}, content=deep)

    app = build_app(engine=FakeEngine(), mapping_store=store,
                    client=httpx.AsyncClient(transport=httpx.MockTransport(upstream)))
    with pytest.raises(RecursionError):
        _client(app).post("/openai/v1/chat/completions", json={
            "model": "x", "messages": [{"role": "user", "content": "call Alice"}]})
    assert (store.saved, store.deleted) == (1, 1)


def _app_cfg(handler, **config):
    from pii_airlock.config import Config

    transport = httpx.MockTransport(handler)
    return build_app(Config(**config), engine=FakeEngine(),
                     client=httpx.AsyncClient(transport=transport))


def test_unknown_endpoint_with_body_is_refused():
    sent = {}

    def upstream(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        sent["hit"] = True
        return httpx.Response(200, json={})

    client = _client(_app(upstream))
    resp = client.post("/openai/v1/files", content=b"call Alice")
    assert resp.status_code == 403
    assert "passthrough_paths" in resp.text
    assert "hit" not in sent


@pytest.mark.parametrize("mode", ["scan", "allow"])
def test_a_table_with_no_spaces_is_scrubbed_not_refused_as_binary(mode):
    sent = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        sent["body"] = request.content.decode()
        return httpx.Response(200, json={"ok": True})

    table = "".join(f"Alice\tSmith\t06{i:08d}\n" for i in range(20))
    client = _client(_app_cfg(upstream, binary_parts=mode))
    resp = client.post("/openai/v1/chat/completions", json={
        "model": "gpt-x", "messages": [{"role": "user", "content": table}]})
    assert resp.status_code == 200
    assert "Alice" not in sent["body"]


@pytest.mark.parametrize("method", ["GET", "HEAD", "DELETE"])
def test_a_body_is_scrubbed_whatever_the_method(method):
    sent = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        sent["body"] = request.content.decode()
        return httpx.Response(200, json={"ok": True})

    client = _client(_app(upstream))
    body = json.dumps({"model": "gpt-x", "messages": [{"role": "user", "content": "call Alice"}]})
    resp = client.request(method, "/openai/v1/chat/completions", content=body)
    assert resp.status_code == 200
    assert "Alice" not in sent["body"]
    assert re.search(r"<PERSON_\d{6}>", sent["body"])


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_a_body_to_an_unscrubbed_endpoint_is_refused_whatever_the_method(method):
    def upstream(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("must not be forwarded")

    client = _client(_app(upstream))
    resp = client.request(method, "/openai/v1/files/file-1", content=b"call Alice")
    assert resp.status_code == 403


def test_a_request_without_a_body_is_forwarded():
    sent = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        sent["method"] = request.method
        return httpx.Response(200, json={"data": []})

    client = _client(_app(upstream))
    assert client.get("/openai/v1/models").status_code == 200
    assert client.delete("/openai/v1/files/file-1").status_code == 200
    assert sent["method"] == "DELETE"


def test_passthrough_paths_opt_in_forwards_raw():
    sent = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        sent["body"] = request.content
        return httpx.Response(200, json={"ok": True})

    client = _client(_app_cfg(upstream, passthrough_paths=["openai/v1/files"]))
    resp = client.post("/openai/v1/files", content=b"raw bytes")
    assert resp.status_code == 200
    assert sent["body"] == b"raw bytes"


@pytest.mark.parametrize("path,forwarded", [
    ("/openai/v1/files", True),
    ("/openai/v1/files/", True),
    ("/openai/v1/files/file-1/content", True),
    ("/openai/v1/filesX", False),
    ("/openai/v1/uploads/files", False),
    ("/openai/v1/files/../audio/transcriptions", False),
    ("/openai/v1/files/%2E%2E/audio/transcriptions", False),
    ("/openai/v1/files/%252E%252E/audio/transcriptions", False),
    ("/anthropic/v1/files", False),
])
def test_passthrough_paths_match_whole_segments_from_the_start(path, forwarded):
    """`<provider>/<path>` is a path prefix: whole segments, and never a path that
    could resolve to another endpoint."""
    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    client = _client(_app_cfg(upstream, passthrough_paths=["openai/v1/files", "files"]))
    resp = client.post(path, content=b"raw bytes")
    assert (resp.status_code == 200) is forwarded, resp.status_code


def test_unparseable_generation_body_is_refused():
    def upstream(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("must not be forwarded")

    client = _client(_app(upstream))
    resp = client.post("/openai/v1/chat/completions", content=b"call Alice, not json")
    assert resp.status_code == 400


@pytest.mark.parametrize("content_type", ["application/json", "application/json; charset=utf-8"])
def test_responses_api_scrubbed_and_restored(content_type):
    seen = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen["body"] = request.content.decode()
        token = body["input"][0]["content"][0]["text"].split("call ")[1]
        return httpx.Response(200, headers={"content-type": content_type}, json={
            "object": "response",
            "output": [
                {"type": "function_call", "name": "dial", "arguments": json.dumps({"who": token})},
                {"type": "message", "content": [{"type": "output_text", "text": f"ok {token}"}]},
            ],
        })

    client = _client(_app(upstream))
    resp = client.post("/openai/v1/responses", headers={"accept": "TEXT/EVENT-STREAM"}, json={
        "model": "x", "stream": True, "instructions": "Alice is the user",
        "input": [
            {"role": "user", "content": [{"type": "input_text", "text": "call Alice"}]},
            {"type": "function_call_output", "call_id": "c", "output": "Alice's file"},
        ],
    })
    assert resp.status_code == 200
    assert "Alice" not in seen["body"]
    assert resp.headers["content-type"] == content_type
    out = resp.json()["output"]
    assert json.loads(out[0]["arguments"]) == {"who": "Alice"}
    assert out[1]["content"][0]["text"] == "ok Alice"


@pytest.mark.parametrize("content_type,accept,path", [
    ("text/event-stream", None, "v1/responses"),
    ("TeXt/EvEnT-StReAm", None, "v1/responses/"),
    (" \tTEXT/EVENT-STREAM \t; charset=utf-8 \t", None, "v1/responses"),
    (None, "TEXT/EVENT-STREAM", "v1/responses"),
    ("", "application/json, Text/Event-Stream; q=0.9", "v1/responses"),
    (" \t ", "text/event-stream", "v1/responses"),
    ("Application/Octet-Stream; charset=utf-8", "TEXT/EVENT-STREAM", "v1/responses"),
    (" Text/Plain ; charset=utf-8 ", "application/json, TEXT/EVENT-STREAM; q=0.9",
     "compat/responses///?source=test"),
])
def test_responses_sse_content_type_is_normalized_and_restored(content_type, accept, path):
    seen = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        token = json.loads(request.content)["input"]
        seen["sent"] = token
        sse = (_response_delta("call " + token[:4]) + _response_delta(token[4:])
               + "data: [DONE]\n\n")
        headers = {} if content_type is None else {"content-type": content_type}
        return httpx.Response(200, headers=headers, content=sse.encode())

    client = _client(_app(upstream))
    client.headers.pop("accept", None)
    resp = client.post(
        f"/openai/{path}",
        headers={} if accept is None else {"accept": accept},
        json={"model": "x", "input": "Alice"},
    )
    assert resp.status_code == 200
    assert re.fullmatch(r"<PERSON_\d{6}>", seen["sent"])
    assert resp.headers["content-type"].startswith("text/event-stream")
    assert _response_deltas(resp.text) == ["call ", "Alice"]
    assert resp.text.endswith("data: [DONE]\n\n")


@pytest.mark.parametrize("method,path,status,content_type,accept", [
    ("POST", "v1/responses", 200, None, None),
    ("POST", "v1/responses", 200, "", None),
    ("POST", "v1/responses", 200, "text/plain", None),
    ("POST", "v1/responses", 200, " APPLICATION/OCTET-STREAM ; charset=utf-8 ",
     "application/json"),
    ("POST", "v1/responses", 200, "text/plain; charset=utf-8", "application/json"),
    ("POST", "v1/responses", 200, "application/x-custom", "text/event-stream"),
    ("GET", "v1/responses", 200, "text/plain", "text/event-stream"),
    ("PUT", "v1/responses", 200, " Text/Event-Stream ; charset=utf-8 ", "text/event-stream"),
    ("POST", "v1/responses", 201, "application/octet-stream", "text/event-stream"),
    ("POST", "v1/responses", 400, "TEXT/EVENT-STREAM", "text/event-stream"),
    ("POST", "v1/chat/completions", 200, "text/plain", "text/event-stream"),
    ("POST", "v1/responses/resp-1", 200, "TEXT/EVENT-STREAM", "text/event-stream"),
    ("POST", "v1/notresponses", 200, None, "text/event-stream"),
])
def test_responses_sse_normalization_does_not_guess_outside_its_scope(
    method, path, status, content_type, accept,
):
    seen = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        token = json.loads(request.content)["input"]
        seen["body"] = (_response_delta(token) + "data: [DONE]\n\n").encode()
        headers = {} if content_type is None else {"content-type": content_type}
        return httpx.Response(status, headers=headers, content=seen["body"])

    client = _client(_app(upstream))
    client.headers.pop("accept", None)
    resp = client.request(
        method, f"/openai/{path}",
        headers={} if accept is None else {"accept": accept},
        json={"model": "x", "stream": True, "input": "Alice"},
    )
    assert resp.status_code == status
    assert resp.headers.get("content-type") == content_type
    assert resp.content == seen["body"]


def test_anthropic_tool_result_scrubbed_and_stream_restored():
    seen = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        seen["body"] = request.content.decode()
        token = json.loads(request.content)["messages"][0]["content"][0]["content"]

        def ev(name, data):
            return f"event: {name}\ndata: {json.dumps({'type': name, **data})}\n\n"

        sse = (
            ev("message_start", {"message": {"content": []}})
            + ev("content_block_start", {"index": 0, "content_block": {"type": "text", "text": ""}})
            + ev("content_block_delta", {"index": 0, "delta": {"type": "text_delta",
                                                                "text": "hi " + token[:4]}})
            + ev("content_block_delta", {"index": 0, "delta": {"type": "text_delta",
                                                                "text": token[4:]}})
            + ev("content_block_stop", {"index": 0})
            + ev("message_stop", {})
        )
        return httpx.Response(200, headers={"content-type": "text/event-stream"},
                              content=sse.encode())

    client = _client(_app(upstream))
    resp = client.post("/anthropic/v1/messages", json={
        "model": "x", "stream": True,
        "messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t", "content": "Alice"}]}],
    })
    assert "Alice" not in seen["body"]
    text = ""
    names = []
    for block in resp.text.split("\n\n"):
        if not block.strip():
            continue
        name, _, data = block.partition("\ndata: ")
        chunk = json.loads(data)
        names.append(name.removeprefix("event: "))
        assert names[-1] == chunk["type"]
        if chunk["type"] == "content_block_delta":
            text += chunk["delta"]["text"]
    assert text == "hi Alice"
    assert names[-1] == "message_stop"


def test_tokens_are_stable_across_requests_in_any_order():
    sent = []

    def upstream(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content)["messages"])
        return httpx.Response(200, json={"choices": []})

    client = _client(_app(upstream))
    client.post("/openai/v1/chat/completions", json={"model": "m", "messages": [
        {"role": "user", "content": "call Alice"}]})
    client.post("/openai/v1/chat/completions", json={"model": "m", "messages": [
        {"role": "user", "content": "something else first"},
        {"role": "user", "content": "then Alice again"}]})
    first = sent[0][0]["content"].split()[-1]
    assert first.startswith("<PERSON_")
    assert sent[1][1]["content"] == f"then {first} again"  # same token, other position


def test_sequential_token_style_still_available():
    seen = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        seen["sent"] = json.loads(request.content)["messages"][0]["content"]
        return httpx.Response(200, json={"choices": []})

    _client(_app_cfg(upstream, token_style="sequential")).post(
        "/openai/v1/chat/completions",
        json={"model": "m", "messages": [{"role": "user", "content": "call Alice"}]},
    )
    assert seen["sent"] == "call <PERSON_1>"


def test_bad_token_settings_fail_at_startup():
    from pii_airlock.config import Config

    with pytest.raises(ValueError, match="token_rotation"):
        build_app(Config(token_rotation="hourly"), engine=FakeEngine(),
                  client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: None)))


def test_blocked_entity_is_refused_without_echoing_the_value():
    from pii_airlock.engine import PolicyBlocked

    class BlockingEngine(FakeEngine):
        def scrub_all(self, run, mapping, texts=None):
            raise PolicyBlocked(__import__("collections").Counter({"IBAN_CODE": 1}))

    hits = []
    transport = httpx.MockTransport(lambda r: hits.append(r) or httpx.Response(200, json={}))
    app = build_app(engine=BlockingEngine(), client=httpx.AsyncClient(transport=transport))
    resp = _client(app).post("/openai/v1/chat/completions", json={
        "model": "m", "messages": [{"role": "user", "content": "pay FR7630006000011234567890189"}]})
    assert resp.status_code == 403 and "IBAN_CODE×1" in resp.text
    assert "FR76" not in resp.text and hits == []


class LoadingEngine(FakeEngine):
    """FakeEngine that records when its models load, or fails to load them."""

    def __init__(self, calls: list[str], error: Exception | None = None):
        from pii_airlock.config import Config

        super().__init__()
        self.config = Config()
        self.calls, self.error = calls, error

    def load(self):
        self.calls.append("load")
        if self.error is not None:
            raise self.error


@pytest.mark.parametrize("show_messages", [False, True])
def test_run_loads_the_models_before_the_port_opens(monkeypatch, capsys, show_messages):
    uvicorn = pytest.importorskip("uvicorn")
    from pii_airlock import proxy

    calls: list[str] = []

    def serve(app, **options):
        calls.append("serve")
        assert options == {
            "host": "127.0.0.1", "port": 8745, "log_level": "warning", "access_log": False,
        }

    monkeypatch.setattr(uvicorn, "run", serve)

    proxy.run(engine=LoadingEngine(calls), show_messages=show_messages)

    assert calls == ["load", "serve"]
    assert ("--show-messages" in capsys.readouterr().err) is show_messages


def test_the_gateway_does_not_start_when_a_model_cannot_load(monkeypatch):
    uvicorn = pytest.importorskip("uvicorn")
    from typer.testing import CliRunner

    from pii_airlock.cli import app
    from pii_airlock.errors import ModelNotAvailable

    calls: list[str] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **options: calls.append("serve"))
    monkeypatch.setattr(
        "pii_airlock.engine.ScrubEngine",
        lambda config: LoadingEngine(calls, ModelNotAvailable("en_core_web_md is not installed")),
    )

    result = CliRunner().invoke(app, ["proxy", "--port", "0"])

    assert result.exit_code == 1
    assert calls == ["load"]  # never served
    assert "pii-airlock: en_core_web_md is not installed" in result.output
    assert "Traceback" not in result.output


def _shown_messages(console: str, provider: str, direction: str) -> list[str]:
    prefix = f"[pii-airlock] {provider} {direction}: "
    return [json.loads(line[len(prefix):]) for line in console.splitlines()
            if line.startswith(prefix)]


@pytest.mark.parametrize("show_messages", [False, True])
@pytest.mark.parametrize("wire_format,provider,path", [
    ("chat", "openai", "v1/chat/completions"),
    ("responses", "openai", "v1/responses"),
    ("anthropic", "anthropic", "v1/messages"),
    ("gemini", "gemini", "v1beta/models/x:generateContent"),
])
def test_show_messages_displays_only_scrubbed_outgoing_and_restored_incoming_text(
    capsys, show_messages, wire_format, provider, path,
):
    text = "call Alice\ncafé\x1b[31m"
    messages = {
        "chat": {"messages": [{"role": "user", "content": text}]},
        "responses": {"input": text},
        "anthropic": {"messages": [{"role": "user", "content": [
            {"type": "text", "text": text}]}]},
        "gemini": {"contents": [{"role": "user", "parts": [{"text": text}]}]},
    }
    seen = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen["body"] = request.content.decode()
        match = re.search(r"<PERSON_\d{6}>", seen["body"])
        assert match is not None
        token = match.group(0)
        seen["scrubbed"] = text.replace("Alice", token)
        reply = "reply " + token + "\ncafé\x1b[31m"
        replies = {
            "chat": {"choices": [{"message": {"role": "assistant", "content": reply}}]},
            "responses": {"output": [{"type": "message", "content": [
                {"type": "output_text", "text": reply}]}]},
            "anthropic": {"content": [{"type": "text", "text": reply}]},
            "gemini": {"candidates": [{"content": {"parts": [{"text": reply}]}}]},
        }
        assert request.headers["authorization"] == "Bearer fake-http-credential"
        assert body["tools"][0]["authorization_token"] == "fake-body-credential"
        return httpx.Response(200, json={
            **replies[wire_format],
            "metadata": {"text": "fake-response-metadata"},
            "authorization_token": "fake-response-credential",
            "encrypted_content": "fake-encrypted-content",
            "item": {"type": "thinking", "text": "fake-signed-thinking",
                     "signature": "fake-signature"},
            "part": {"type": "image", "source": {"data": "fake-binary-content"}},
        })

    resp = _client(_app(upstream, show_messages=show_messages)).post(
        f"/{provider}/{path}",
        headers={"authorization": "Bearer fake-http-credential"},
        json={"model": "x", **messages[wire_format],
              "metadata": {"text": "fake-request-metadata"},
              "tools": [{"type": "mcp", "authorization_token": "fake-body-credential"}]},
    )
    assert resp.status_code == 200
    assert "Alice" not in seen["body"]
    assert "reply Alice" in resp.text
    assert resp.json()["authorization_token"] == "fake-response-credential"
    console = capsys.readouterr()
    assert console.out == ""
    if not show_messages:
        assert console.err == ""
        return
    assert "personal data" in console.err
    assert _shown_messages(console.err, provider, "outgoing scrubbed") == [seen["scrubbed"]]
    assert _shown_messages(console.err, provider, "incoming restored") == [
        "reply Alice\ncafé\x1b[31m"]
    assert "\x1b" not in console.err
    assert "\\u001b" in console.err and "café" in console.err
    assert "fake-" not in console.err


@pytest.mark.parametrize("show_messages", [False, True])
def test_show_messages_displays_sse_after_restoration(capsys, show_messages):
    seen = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        seen["input"] = json.loads(request.content)["input"]
        token = seen["input"].removeprefix("call ")
        sse = (_response_delta("call " + token[:4]) + _response_delta(token[4:])
               + "data: [DONE]\n\n")
        return httpx.Response(200, headers={"content-type": "text/plain"}, content=sse.encode())

    resp = _client(_app(upstream, show_messages=show_messages)).post(
        "/openai/v1/responses", headers={"accept": "text/event-stream"},
        json={"model": "x", "stream": True, "input": "call Alice"},
    )
    assert resp.status_code == 200
    assert _response_deltas(resp.text) == ["call ", "Alice"]
    console = capsys.readouterr()
    assert console.out == ""
    if show_messages:
        assert _shown_messages(console.err, "openai", "outgoing scrubbed") == [seen["input"]]
        assert _shown_messages(console.err, "openai", "incoming restored") == ["call ", "Alice"]
    else:
        assert console.err == ""


@pytest.mark.parametrize("ending", ["\n\n", ""])
def test_show_messages_displays_stream_text_immediately_and_flushes_held_tails(capsys, ending):
    mapping = Mapping()
    token = mapping.token_for("PERSON", "Alice")
    event = _response_delta("call " + token + " " + token[:4]).removesuffix("\n\n") + ending
    upstream = FakeStreamResponse([event])

    async def consume() -> None:
        stream = _restore_stream(upstream, get_adapter("openai"), mapping, show_messages=True)
        first = await anext(stream)
        assert _response_deltas(first) == ["call Alice "]
        assert upstream.close_calls == 0
        assert _shown_messages(capsys.readouterr().err, "openai", "incoming restored") == [
            "call Alice "]
        rest = "".join([part async for part in stream])
        assert _response_deltas(rest) == [token[:4]]
        assert _shown_messages(capsys.readouterr().err, "openai", "incoming restored") == [
            token[:4]]
        assert upstream.close_calls == 1

    asyncio.run(consume())


@pytest.mark.parametrize("content_type,body", [
    ("text/html", b"<html>fake-unparsed-secret</html>"),
    ("text/event-stream", b": fake-comment-secret\n\ndata: fake-unparsed-secret\n\n"
     b'data: "fake-scalar-secret"\n\ndata: [DONE]\n\n'),
])
def test_show_messages_does_not_display_unparsed_responses(capsys, content_type, body):
    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": content_type}, content=body)

    resp = _client(_app(upstream, show_messages=True)).post(
        "/openai/v1/chat/completions", json={"messages": [{"role": "user", "content": "Alice"}]},
    )
    assert resp.status_code == 200
    assert resp.content == body
    console = capsys.readouterr()
    assert _shown_messages(console.err, "openai", "incoming restored") == []
    assert "fake-" not in console.err


@pytest.mark.parametrize("passthrough", [False, True])
def test_show_messages_does_not_display_refused_or_passthrough_bodies(capsys, passthrough):
    from pii_airlock.config import Config

    hits = []

    def upstream(request: httpx.Request) -> httpx.Response:
        hits.append(request.content)
        return httpx.Response(200, json={"message": "fake-unscrubbed-reply"})

    config = Config(passthrough_paths=["openai/v1/files"] if passthrough else [])
    resp = _client(_app(upstream, config=config, show_messages=True)).post(
        "/openai/v1/files", content=b"fake-unscrubbed-body",
    )
    assert resp.status_code == (200 if passthrough else 403)
    assert hits == ([b"fake-unscrubbed-body"] if passthrough else [])
    console = capsys.readouterr()
    assert "fake-" not in console.err
    assert "outgoing scrubbed" not in console.err and "incoming restored" not in console.err


def test_show_messages_console_failure_does_not_break_roundtrip_or_mapping_cleanup(monkeypatch):
    from pii_airlock import proxy

    class ClosedConsole:
        def write(self, text):
            raise BrokenPipeError("console closed")

    def upstream(request: httpx.Request) -> httpx.Response:
        text = json.loads(request.content)["input"]
        return httpx.Response(200, json={"output": [{"content": [{"text": text}]}]})

    store = CountingStore()
    with monkeypatch.context() as patch:
        patch.setattr(proxy.sys, "stderr", ClosedConsole())
        resp = _client(_app(upstream, mapping_store=store, show_messages=True)).post(
            "/openai/v1/responses", json={"input": "Alice"},
        )
    assert resp.status_code == 200
    assert resp.json()["output"][0]["content"][0]["text"] == "Alice"
    assert store.deleted == 1

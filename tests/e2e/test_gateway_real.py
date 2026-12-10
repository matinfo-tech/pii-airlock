"""The gateway with the real models, on the four wire formats (pytest -m eval).

Each request is what a coding agent sends: a system prompt with its environment block, a
prompt with paths, a shell tool call, its output, and a tool call carrying a person's
name. The upstream is mocked: it records what would leave the machine and echoes the
scrubbed prompt back, plain or streamed in small pieces that split placeholders.
"""

from __future__ import annotations

import json
import warnings
from collections.abc import Callable
from dataclasses import dataclass

import pytest

from tests.e2e.conftest import (
    CLEAN_PROMPT,
    COMMAND,
    CONTACT,
    ENVIRONMENT,
    KEEP,
    OUTPUT,
    PII,
    PROMPT,
)

httpx = pytest.importorskip("httpx")
pytest.importorskip("starlette")

from pii_scrub.proxy import build_app  # noqa: E402

pytestmark = pytest.mark.eval

PIECE = 7  # stream chunk size: shorter than a placeholder, so tokens arrive split


@dataclass(frozen=True)
class Format:
    name: str
    path: Callable[[bool], str]
    request: Callable[[str, bool], dict]          # (prompt, with_contact) -> body
    prompt_of: Callable[[dict], str]               # where the prompt sits in the body
    reply: Callable[[str], dict]                   # a whole response carrying text
    events: Callable[[str], list[tuple[str | None, dict]]]  # the same text, streamed
    text_of: Callable[[dict], str]                 # the text of a whole response
    delta_of: Callable[[dict], str]                # the text of one stream event


def _pieces(text: str) -> list[str]:
    return [text[i:i + PIECE] for i in range(0, len(text), PIECE)]


def _anthropic(prompt: str, contact: bool) -> dict:
    calls = [{"type": "tool_use", "id": "t1", "name": "Bash",
              "input": {"command": COMMAND, "description": "Run the billing tests"}}]
    if contact:
        calls.append({"type": "tool_use", "id": "t2", "name": "create_contact", "input": CONTACT})
    return {"model": "claude-x", "max_tokens": 1024, "stream": False,
            "system": [{"type": "text", "text": ENVIRONMENT}],
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": prompt}]},
                {"role": "assistant", "content": calls},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": OUTPUT}]},
            ]}


def _anthropic_events(text: str) -> list[tuple[str | None, dict]]:
    def ev(kind: str, **data) -> tuple[str, dict]:
        return kind, {"type": kind, **data}

    return [ev("message_start", message={"content": []}),
            ev("content_block_start", index=0, content_block={"type": "text", "text": ""}),
            *(ev("content_block_delta", index=0, delta={"type": "text_delta", "text": p})
              for p in _pieces(text)),
            ev("content_block_stop", index=0), ev("message_stop")]


def _chat(prompt: str, contact: bool) -> dict:
    calls = [{"id": "t1", "type": "function",
              "function": {"name": "bash", "arguments": json.dumps({"command": COMMAND})}}]
    if contact:
        calls.append({"id": "t2", "type": "function",
                      "function": {"name": "create_contact", "arguments": json.dumps(CONTACT)}})
    return {"model": "gpt-x", "messages": [
        {"role": "system", "content": ENVIRONMENT},
        {"role": "user", "content": prompt},
        {"role": "assistant", "content": None, "tool_calls": calls},
        {"role": "tool", "tool_call_id": "t1", "content": OUTPUT},
    ]}


def _responses(prompt: str, contact: bool) -> dict:
    items = [{"role": "user", "content": [{"type": "input_text", "text": prompt}]},
             {"type": "function_call", "call_id": "t1", "name": "bash",
              "arguments": json.dumps({"command": COMMAND})}]
    if contact:
        items.append({"type": "function_call", "call_id": "t2", "name": "create_contact",
                      "arguments": json.dumps(CONTACT)})
    items.append({"type": "function_call_output", "call_id": "t1", "output": OUTPUT})
    return {"model": "gpt-x", "instructions": ENVIRONMENT, "input": items}


def _responses_events(text: str) -> list[tuple[str | None, dict]]:
    where = {"item_id": "m1", "output_index": 0, "content_index": 0}
    return [*(("response.output_text.delta",
               {"type": "response.output_text.delta", **where, "delta": p})
              for p in _pieces(text)),
            ("response.output_text.done",
             {"type": "response.output_text.done", **where, "text": text}),
            ("response.completed", {"type": "response.completed", "response": {}})]


def _gemini(prompt: str, contact: bool) -> dict:
    calls = [{"functionCall": {"name": "bash", "args": {"command": COMMAND}}}]
    if contact:
        calls.append({"functionCall": {"name": "create_contact", "args": CONTACT}})
    return {"systemInstruction": {"parts": [{"text": ENVIRONMENT}]}, "contents": [
        {"role": "user", "parts": [{"text": prompt}]},
        {"role": "model", "parts": calls},
        {"role": "user", "parts": [
            {"functionResponse": {"name": "bash", "response": {"output": OUTPUT}}}]},
    ]}


def _gemini_events(text: str) -> list[tuple[str | None, dict]]:
    pieces = _pieces(text)
    return [(None, {"candidates": [{"index": 0, "content": {"role": "model", "parts": [
        {"text": p}]}, **({"finishReason": "STOP"} if n == len(pieces) - 1 else {})}]})
        for n, p in enumerate(pieces)]


def _gemini_text(chunk: dict) -> str:
    return "".join(p.get("text", "") for c in chunk.get("candidates", [])
                   for p in c.get("content", {}).get("parts", []))


FORMATS = [
    Format("anthropic", lambda stream: "/anthropic/v1/messages", _anthropic,
           lambda b: b["messages"][0]["content"][0]["text"],
           lambda t: {"type": "message", "role": "assistant",
                      "content": [{"type": "text", "text": t}]},
           _anthropic_events,
           lambda r: r["content"][0]["text"],
           lambda c: c.get("delta", {}).get("text", "")
           if c["type"] == "content_block_delta" else ""),
    Format("openai-chat", lambda stream: "/openai/v1/chat/completions", _chat,
           lambda b: b["messages"][1]["content"],
           lambda t: {"choices": [{"index": 0, "message": {"role": "assistant", "content": t}}]},
           lambda t: [(None, {"choices": [{"index": 0, "delta": {"content": p}}]})
                      for p in _pieces(t)],
           lambda r: r["choices"][0]["message"]["content"],
           lambda c: c["choices"][0]["delta"].get("content") or ""),
    Format("openai-responses", lambda stream: "/openai/v1/responses", _responses,
           lambda b: b["input"][0]["content"][0]["text"],
           lambda t: {"object": "response", "output": [
               {"type": "message", "content": [{"type": "output_text", "text": t}]}]},
           _responses_events,
           lambda r: r["output"][0]["content"][0]["text"],
           lambda c: c["delta"] if c["type"] == "response.output_text.delta" else ""),
    Format("gemini",
           lambda stream: ("/gemini/v1beta/models/gemini-x:streamGenerateContent?alt=sse"
                           if stream else "/gemini/v1beta/models/gemini-x:generateContent"),
           _gemini, lambda b: b["contents"][0]["parts"][0]["text"],
           lambda t: {"candidates": [{"content": {"role": "model", "parts": [{"text": t}]}}]},
           _gemini_events, _gemini_text, _gemini_text),
]


def _sse(events: list[tuple[str | None, dict]], done: bool) -> bytes:
    out = "".join((f"event: {name}\n" if name else "") + f"data: {json.dumps(data)}\n\n"
                  for name, data in events)
    return (out + ("data: [DONE]\n\n" if done else "")).encode()


def _read_stream(raw: str, fmt: Format) -> str:
    text = ""
    for block in raw.replace("\r\n", "\n").split("\n\n"):
        data = [line[5:].strip() for line in block.splitlines() if line.startswith("data:")]
        if data and data[0] != "[DONE]":
            text += fmt.delta_of(json.loads(data[0]))
    return text


def _strings(value) -> list[str]:
    """Every string in a JSON value, tool-call argument strings opened up."""
    if isinstance(value, str):
        try:
            inner = json.loads(value)
        except ValueError:
            return [value]
        return [value, *_strings(inner)] if isinstance(inner, (dict, list)) else [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def _post(engine, fmt: Format, body: dict, stream: bool) -> tuple[dict, httpx.Response]:
    sent: dict = {}

    def upstream(request: httpx.Request) -> httpx.Response:
        sent.update(json.loads(request.content))
        echo = fmt.prompt_of(sent)  # the prompt as it left the machine
        if not stream:
            return httpx.Response(200, json=fmt.reply(echo))
        return httpx.Response(200, headers={"content-type": "text/event-stream"},
                              content=_sse(fmt.events(echo), done=fmt.name == "openai-chat"))

    client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
    app = build_app(config=engine.config, engine=engine, client=client)
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message=r"Using `httpx` with `starlette\.testclient`")
        from starlette.testclient import TestClient

        if stream and fmt.name != "gemini":
            body = {**body, "stream": True}
        resp = TestClient(app).post(fmt.path(stream), json=body)
    assert resp.status_code == 200, resp.text
    return sent, resp


@pytest.mark.parametrize("stream", [False, True], ids=["plain", "stream"])
@pytest.mark.parametrize("fmt", FORMATS, ids=[f.name for f in FORMATS])
def test_personal_data_never_leaves_and_comes_back_in_the_reply(engine, fmt, stream):
    sent, resp = _post(engine, fmt, fmt.request(PROMPT, True), stream)
    outbound = "\n".join(_strings(sent))
    assert not [v for v in PII if v in outbound], outbound
    assert not [t for t in KEEP if t not in outbound], outbound
    reply = _read_stream(resp.text, fmt) if stream else fmt.text_of(resp.json())
    assert reply == PROMPT


@pytest.mark.parametrize("fmt", FORMATS, ids=[f.name for f in FORMATS])
def test_a_request_without_personal_data_leaves_unchanged(engine, fmt):
    """Developer content alone: not one placeholder, the agent sees what it sent."""
    body = fmt.request(CLEAN_PROMPT, False)
    sent, _ = _post(engine, fmt, body, stream=False)
    assert sent == body

"""The same checks on every computer: the installed pii-airlock, run on fake data.

    python3 smoke.py          (Windows: py smoke.py)

Run it after installing, on macOS, Linux and Windows alike, and compare the reports. It
needs only Python and the `pii-airlock` command with its models (`pii-airlock init` or
`download-models` once); this file has no other dependency, so it can be downloaded on
its own:

    curl -fsSLO https://raw.githubusercontent.com/matinfo-tech/pii-airlock/main/scripts/smoke.py
    (Windows PowerShell: iwr <the same address> -OutFile smoke.py)

It writes everything in a temporary folder, deleted at the end (`--keep` keeps it). Its
pii-airlock runs with their own settings, key and hook daemon there, so your settings,
mappings and running daemon are neither read nor changed; only the downloaded models are
shared. One line per check, then a summary; exit code 1 when a check fails.

What it checks:
- files: `scrub` hides every fake value in a text, Markdown, CSV, JSON, Word and PDF file,
  and `restore` gives the text files back byte for byte;
- text: `scrub` and `detect` on standard input, and no false alarm on developer text;
- hooks: Claude Code and GitHub Copilot events, without and with the hook daemon;
- gateway: a request through `pii-airlock proxy` to a fake provider on this computer,
  plain and streamed: nothing personal reaches the provider, the reply comes back whole.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from xml.sax.saxutils import escape, unescape

# --- fake data -------------------------------------------------------------------------

NOTES = ("Meeting notes\n"
         "Call Claire Moreau (claire.moreau@example.com) about the invoice.\n"
         "Then run pytest -q in /srv/app and push to origin/main.\n")
MEETING = ("# Weekly sync\r\n\r\n"
           "| Area | Owner | Status |\r\n|---|---|---|\r\n"
           "| billing | payments-team | stable |\r\n\r\n"
           "Action: Paul Lefort sends the report to paul.lefort@example.com.\r\n")
PEOPLE = ('id;Nom;Ville;notes\r\n'
          '1;Moreau;Lyon;"rappeler Claire Moreau"\r\n'
          '2;Lefort;Nantes;ok\r\n')
CONTACT = ('{\n    "client": "Claire Moreau",\n    "email": "claire.moreau@example.com",\n'
           '    "amount": 1.10,\n    "tags": [ "vip", "2026" ]\n}\n')
PHONE = '{"name": "Paul Lefort", "phone": 33612345678}\n'
LETTER = ["Dear Claire Moreau,", "Your contract is attached.", "Paul Lefort, Lyon"]
LEASE = "Lease signed by Paul Lefort on 3 May."

README = ("# acme-api\r\n\r\nBilling service for the web store.\r\n\r\n"
          "| Area | Owner | Status |\r\n|------|-------|--------|\r\n"
          "| billing | payments-team | stable |\r\n| exports | data-team | beta |\r\n\r\n"
          "Run `pytest -q tests/test_billing.py --maxfail=1` before a release.\r\n")
CLEAN_PROMPT = ("Fix the failing test in src/billing/invoice.py: pytest -q tests/test_billing.py "
                "fails with AttributeError on line 42. Keep the useState hook in web/src/App.tsx.")
PII_PROMPT = "Draft a reply to Claire Moreau (claire.moreau@example.com) about invoice 4471."
PII_COMMAND = 'git commit --author="Paul Lefort <paul.lefort@example.com>" -m "fix totals"'
CLEAN_TEXT = "Run pytest -q in /usr/local/bin, then git push origin main. Version 2.4.1 is out."
PII_TEXT = "Contact John Smith at john.smith@example.com"

PLACEHOLDER = re.compile(r"<[A-Z_]+_\d+>")

# --- running pii-airlock -----------------------------------------------------------------


class Kit:
    """The temporary folder, a guarded project in it, and the environment of every call."""

    def __init__(self, root: Path, cli: str) -> None:
        self.root = root
        self.project = root / "project"
        self.project.mkdir()
        self.cli = cli
        self.env = dict(os.environ)
        self.env.update({
            "XDG_CONFIG_HOME": str(root / "config"),
            "XDG_STATE_HOME": str(root / "state"),
            "XDG_RUNTIME_DIR": str(root / "run"),
            "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "NO_COLOR": "1",
        })
        # The models stay where `init` put them, the only thing shared with your setup.
        self.env.setdefault("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))

    def run(self, *args: str, stdin: bytes | None = None,
            timeout: float = 300) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([self.cli, *args], input=stdin, capture_output=True,
                              cwd=self.project, env=self.env, timeout=timeout, check=False)

    def settings(self, **values: str) -> None:
        """Write the settings of this kit's pii-airlock (its own user settings file)."""
        path = self.root / "config" / "pii-airlock" / "config.yaml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"{k}: {v}\n" for k, v in values.items()), encoding="utf-8")


def _out(result: subprocess.CompletedProcess[bytes]) -> str:
    return result.stdout.decode("utf-8", "replace")


def _err(result: subprocess.CompletedProcess[bytes]) -> str:
    """The last line of what a command wrote to stderr: why it failed."""
    lines = result.stderr.decode("utf-8", "replace").strip().splitlines()
    return lines[-1] if lines else f"exit code {result.returncode}"


def _count(values: list[str]) -> str:
    return f"{len(values)} value{'s' if len(values) > 1 else ''}"


def _left(text: str, values: list[str]) -> list[str]:
    return [v for v in values if v in text]


# --- files -------------------------------------------------------------------------------


def _docx(paragraphs: list[str]) -> bytes:
    """The smallest Word file holding `paragraphs`."""
    import io

    main = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    body = "".join(f"<w:p><w:r><w:t>{escape(p)}</w:t></w:r></w:p>" for p in paragraphs)
    parts = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org'
            '/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.'
            'openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType='
            '"application/xml"/><Override PartName="/word/document.xml" ContentType="application/'
            'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.'
            'openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://'
            'schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/></Relationships>'),
        "word/document.xml": (
            f'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="{main}"><w:body>{body}'
            '</w:body></w:document>'),
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, xml in parts.items():
            z.writestr(name, xml)
    return buf.getvalue()


def _pdf(line: str) -> bytes:
    """The smallest PDF with one page writing `line`."""
    content = f"BT /F1 12 Tf 10 50 Td ({line}) Tj ET".encode("latin-1")
    objs = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
            b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 400 100]/Contents 4 0 R"
            b"/Resources<</Font<</F1<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>>>>>>>",
            b"<</Length %d>>stream\n%s\nendstream" % (len(content), content)]
    out, offsets = b"%PDF-1.4\n", []
    for n, obj in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (n, obj)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    return out + b"trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1,
                                                                             xref)


def file_checks(kit: Kit) -> list[tuple[str, Callable[[], str]]]:
    """Scrub each sample; restore the text ones and compare byte for byte."""

    def round_trip(name: str, raw: str, hidden: list[str]) -> Callable[[], str]:
        def check() -> str:
            src = kit.project / name
            src.write_bytes(raw.encode("utf-8"))
            out, back = kit.root / f"scrubbed-{name}", kit.root / f"restored-{name}"
            mapping = str(kit.root / f"{name}.map.json")
            result = kit.run("scrub", str(src), "--map", mapping, "-o", str(out))
            assert result.returncode == 0, _err(result)
            scrubbed = out.read_bytes().decode("utf-8")
            assert not _left(scrubbed, hidden), f"left in clear: {_left(scrubbed, hidden)}"
            assert scrubbed.count("\r\n") == raw.count("\r\n"), "line endings changed"
            result = kit.run("restore", str(out), "--map", mapping, "-o", str(back))
            assert result.returncode == 0, _err(result)
            assert back.read_bytes() == src.read_bytes(), "restore did not give the file back"
            return f"{_count(hidden)} hidden, restored byte for byte"
        return check

    def hidden_only(name: str, raw: bytes, hidden: list[str],
                    read: Callable[[Path], str]) -> Callable[[], str]:
        def check() -> str:
            src, out = kit.project / name, kit.root / f"scrubbed-{name}"
            src.write_bytes(raw)
            result = kit.run("scrub", str(src), "--no-map", "-o", str(out))
            assert result.returncode == 0, _err(result)
            text = read(out)
            assert not _left(text, hidden), f"left in clear: {_left(text, hidden)}"
            assert PLACEHOLDER.search(text), "no placeholder in the output"
            return f"{_count(hidden)} hidden"
        return check

    def docx_text(path: Path) -> str:
        with zipfile.ZipFile(path) as z:
            return unescape(z.read("word/document.xml").decode("utf-8"))  # &lt; is <

    def plain(path: Path) -> str:
        return path.read_text(encoding="utf-8")

    return [
        ("notes.txt (LF)", round_trip("notes.txt", NOTES,
                                      ["Claire Moreau", "claire.moreau@example.com"])),
        ("meeting.md (CRLF, a table)", round_trip("meeting.md", MEETING,
                                                  ["Paul Lefort", "paul.lefort@example.com"])),
        ("people.csv (;, CRLF, quotes)", round_trip("people.csv", PEOPLE,
                                                    ["Moreau", "Lefort"])),
        ("contact.json (4 spaces, 1.10)", round_trip(
            "contact.json", CONTACT, ["Claire Moreau", "claire.moreau@example.com"])),
        ("phone.json (a number)", hidden_only("phone.json", PHONE.encode(),
                                              ["Paul Lefort", "33612345678"], plain)),
        ("letter.docx", hidden_only("letter.docx", _docx(LETTER),
                                    ["Claire Moreau", "Paul Lefort"], docx_text)),
        ("lease.pdf", hidden_only("lease.pdf", _pdf(LEASE), ["Paul Lefort"], plain)),
    ]


# --- text ----------------------------------------------------------------------------------


def text_checks(kit: Kit) -> list[tuple[str, Callable[[], str]]]:
    def scrub_stdin() -> str:
        result = kit.run("scrub", "--no-map", stdin=PII_TEXT.encode())
        assert result.returncode == 0, _err(result)
        hidden = ["John Smith", "john.smith@example.com"]
        assert not _left(_out(result), hidden), f"left in clear: {_left(_out(result), hidden)}"
        return "name and e-mail hidden"

    def detect(text: str, code: int) -> Callable[[], str]:
        def check() -> str:
            result = kit.run("detect", stdin=text.encode())
            assert result.returncode == code, (
                f"exit code {result.returncode}, expected {code}: {_out(result).strip()!r}")
            return "found it" if code else "nothing found"
        return check

    return [("scrub from standard input", scrub_stdin),
            ("detect: personal data", detect(PII_TEXT, 1)),
            ("detect: developer text, no false alarm", detect(CLEAN_TEXT, 0))]


# --- hooks ---------------------------------------------------------------------------------


def hook_checks(kit: Kit, label: str) -> list[tuple[str, Callable[[], str]]]:
    def hook(kind: str, event: dict) -> dict | None:
        event = {"cwd": str(kit.project), **event}
        result = kit.run("hook", kind, stdin=json.dumps(event).encode())
        assert result.returncode == 0, _err(result)
        out = _out(result).strip()
        return json.loads(out) if out else None

    def blocked(kind: str, event: dict, key: Callable[[dict], str]) -> Callable[[], str]:
        def check() -> str:
            answer = hook(kind, event)
            assert answer is not None, "no decision: it was let through"
            decision = key(answer)
            assert decision in ("block", "ask", "deny"), f"decision {decision!r}"
            return f"decision: {decision}"
        return check

    def allowed(kind: str, event: dict) -> Callable[[], str]:
        def check() -> str:
            answer = hook(kind, event)
            assert answer is None, f"a false alarm: {json.dumps(answer)[:200]}"
            return "no decision, as it should"
        return check

    def read_readme() -> dict:
        path = kit.project / "README.md"
        path.write_bytes(README.encode())
        return {"tool_name": "Read", "tool_input": {"file_path": str(path)}}

    claude = lambda answer: answer.get("decision") or answer["hookSpecificOutput"][  # noqa: E731
        "permissionDecision"]
    return [
        (f"Claude Code, prompt with a name ({label})",
         blocked("user-prompt-submit", {"prompt": PII_PROMPT}, claude)),
        (f"Claude Code, developer prompt ({label})",
         allowed("user-prompt-submit", {"prompt": CLEAN_PROMPT})),
        (f"Claude Code, Read of a README, CRLF ({label})",
         lambda: allowed("pre-tool-use", read_readme())()),
        (f"Claude Code, git commit with a name ({label})",
         blocked("pre-tool-use", {"tool_name": "Bash", "tool_input": {"command": PII_COMMAND}},
                 claude)),
        (f"Copilot, command with an e-mail ({label})",
         blocked("pre-tool-use", {"toolName": "bash", "toolArgs": json.dumps(
             {"command": "mail claire.moreau@example.com < report.txt"})},
             lambda answer: answer["permissionDecision"])),
    ]


# --- gateway -------------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FakeProvider(BaseHTTPRequestHandler):
    """Answers like the Anthropic API, repeating the user's text: the reply holds the
    placeholders it received. A streamed reply cuts the first placeholder in two."""

    received: list[str] = []

    def do_POST(self) -> None:  # noqa: N802 (http.server's name)
        body = self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8")
        FakeProvider.received.append(body)
        request = json.loads(body)
        said = request["messages"][-1]["content"]
        reply = f"You wrote: {said}"
        if request.get("stream"):
            cut = PLACEHOLDER.search(reply)
            middle = (cut.start() + cut.end()) // 2 if cut else len(reply) // 2
            events = [("message_start", {"type": "message_start", "message": {
                          "id": "msg_1", "type": "message", "role": "assistant", "content": [],
                          "model": "fake", "usage": {"input_tokens": 1, "output_tokens": 1}}}),
                      ("content_block_start", {"type": "content_block_start", "index": 0,
                                               "content_block": {"type": "text", "text": ""}})]
            events += [("content_block_delta", {"type": "content_block_delta", "index": 0,
                                                "delta": {"type": "text_delta", "text": part}})
                       for part in (reply[:middle], reply[middle:])]
            events += [("content_block_stop", {"type": "content_block_stop", "index": 0}),
                       ("message_stop", {"type": "message_stop"})]
            data = "".join(f"event: {name}\ndata: {json.dumps(payload)}\n\n"
                           for name, payload in events).encode()
            content_type = "text/event-stream"
        else:
            data = json.dumps({"id": "msg_1", "type": "message", "role": "assistant",
                               "model": "fake", "content": [{"type": "text", "text": reply}],
                               "stop_reason": "end_turn",
                               "usage": {"input_tokens": 1, "output_tokens": 1}}).encode()
            content_type = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: object) -> None:  # quiet
        pass


def gateway_checks(kit: Kit) -> tuple[list[tuple[str, Callable[[], str]]], Callable[[], None]]:
    provider = ThreadingHTTPServer(("127.0.0.1", _free_port()), FakeProvider)
    threading.Thread(target=provider.serve_forever, daemon=True).start()
    port = _free_port()
    proxy: list[subprocess.Popen[bytes]] = []
    hidden = ["Claire Moreau", "claire.moreau@example.com"]

    def start() -> str:
        proxy.append(subprocess.Popen(
            [kit.cli, "proxy", "--port", str(port), "--anthropic-url",
             f"http://127.0.0.1:{provider.server_port}"],
            cwd=kit.project, env=kit.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            assert proxy[0].poll() is None, f"the gateway stopped (exit {proxy[0].returncode})"
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return f"listening on port {port}"
            except OSError:
                time.sleep(0.5)
        raise AssertionError("the gateway did not start within 2 minutes")

    def ask(stream: bool) -> str:
        body = json.dumps({"model": "fake", "max_tokens": 50, "stream": stream, "messages": [
            {"role": "user", "content": PII_PROMPT}]})
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=300)
        conn.request("POST", "/anthropic/v1/messages", body, {
            "Content-Type": "application/json", "x-api-key": "fake-key",
            "anthropic-version": "2023-06-01"})
        response = conn.getresponse()
        data = response.read().decode("utf-8")
        conn.close()
        assert response.status == 200, f"HTTP {response.status}: {data[:200]}"
        if not stream:
            return json.loads(data)["content"][0]["text"]
        return "".join(json.loads(line[6:])["delta"]["text"] for line in data.splitlines()
                       if line.startswith("data: ") and '"text_delta"' in line)

    def exchange(stream: bool) -> Callable[[], str]:
        def check() -> str:
            assert proxy, "the gateway is not running"
            FakeProvider.received.clear()
            reply = ask(stream)
            sent = "".join(FakeProvider.received)
            assert sent, "nothing reached the provider"
            assert not _left(sent, hidden), f"reached the provider: {_left(sent, hidden)}"
            assert PLACEHOLDER.search(sent), "no placeholder in what was sent"
            assert all(v in reply for v in hidden), f"reply not restored: {reply[:200]!r}"
            return "provider saw placeholders, reply restored"
        return check

    def stop() -> None:
        for p in proxy:
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        provider.shutdown()

    return [("start pii-airlock proxy", start),
            ("Anthropic request, plain", exchange(stream=False)),
            ("Anthropic request, streamed (a placeholder cut in two)", exchange(stream=True)),
            ], stop


# --- report --------------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--keep", action="store_true", help="keep the temporary folder")
    parser.add_argument("--cli", help="the pii-airlock to test (default: the one on PATH)")
    args = parser.parse_args()

    cli = args.cli or shutil.which("pii-airlock")
    if not cli:
        print("pii-airlock is not on PATH: install it first (https://pii-airlock.matinfo.tech).")
        return 1
    root = Path(tempfile.mkdtemp(prefix="pii-airlock-smoke-"))
    kit = Kit(root, cli)
    version = _out(kit.run("--version")).strip() or "unknown version"
    print(f"{version} · {platform.system()} {platform.release()} ({platform.machine()}) · "
          f"this script on Python {platform.python_version()}\n{kit.cli}\n")

    results: list[bool] = []

    def run_group(title: str, checks: list[tuple[str, Callable[[], str]]]) -> None:
        print(title)
        for name, check in checks:
            started = time.perf_counter()
            try:
                detail, ok = check(), True
            except Exception as exc:  # a failed check is reported, the others still run
                detail, ok = (str(exc) or type(exc).__name__).splitlines()[0][:300], False
            took = time.perf_counter() - started
            print(f"  {'PASS' if ok else 'FAIL'}  {name}: {detail}  ({took:.1f} s)")
            results.append(ok)
        print()

    stop_gateway: Callable[[], None] = lambda: None  # noqa: E731
    try:
        setup = kit.run("init", "--no-hooks", "--skip-models")
        if setup.returncode != 0:
            print(f"Cannot set up the test project: {_err(setup)}")
            return 1
        kit.settings(hook_daemon="off")
        run_group("Setup", [("doctor", lambda: _doctor(kit))])
        run_group("Files", file_checks(kit))
        run_group("Text", text_checks(kit))
        run_group("Hooks", hook_checks(kit, "no daemon"))
        kit.settings(hook_daemon="auto")
        run_group("Hooks with the daemon", [("start the hook daemon", lambda: _daemon(kit)),
                                            *hook_checks(kit, "daemon")])
        gateway, stop_gateway = gateway_checks(kit)
        run_group("Gateway", gateway)
    finally:
        stop_gateway()
        kit.run("daemon", "stop", timeout=30)
        if args.keep:
            print(f"Kept: {root}")
        else:
            shutil.rmtree(root, ignore_errors=True)

    failed = results.count(False)
    print(f"{len(results) - failed} passed, {failed} failed")
    return 1 if failed else 0


def _doctor(kit: Kit) -> str:
    result = kit.run("doctor")
    out = _out(result)
    problems = [line.strip() for line in out.splitlines() if line.strip().startswith("✗")]
    assert result.returncode == 0 and not problems, "; ".join(problems) or _err(result)
    return "nothing to fix"


def _daemon(kit: Kit) -> str:
    result = kit.run("daemon", "start", timeout=60)
    assert result.returncode == 0, _err(result)
    return _err(result) if result.stderr else _out(result).strip()


if __name__ == "__main__":
    sys.exit(main())

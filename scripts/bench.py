"""Performance baseline for pii-airlock: latency and memory of every detection path.

    python scripts/bench.py                 # full run, Markdown report on stdout
    python scripts/bench.py --quick         # fewer runs and no 2 MB input

Runs in a throwaway home: temporary HOME, XDG_CONFIG_HOME, XDG_STATE_HOME and
XDG_RUNTIME_DIR, so the user's config, mappings and running daemon are never touched.
The installed models are read from the real XDG_DATA_HOME. Inputs are built from the
fake texts of the evaluation corpora (no real personal data).

Modes measured, each on inputs of 200 characters to 2 MB:
- warm engine: one loaded ScrubEngine, as inside the hook daemon or the gateway;
- hook, cold: `pii-airlock hook user-prompt-submit` in a new process, no daemon
  (also what happens when the daemon is down and hook_fallback is inprocess);
- hook, daemon warm: the same command while a daemon is up;
- hook, regex fallback: hook_fallback regex, no model loaded;
- gateway: a 50-turn Anthropic conversation through the ASGI app, upstream mocked;
- CLI start: `pii-airlock --version` and `--help`.
"""

from __future__ import annotations

import argparse
import cProfile
import io
import json
import os
import pstats
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPORA = ("tests/eval/dev_content.jsonl", "tests/eval/corpus.jsonl")
SIZES = {"200 B": 200, "2 KB": 2_000, "20 KB": 20_000, "200 KB": 200_000, "2 MB": 2_000_000}
CLI = str(Path(sys.executable).with_name("pii-airlock"))


# --- inputs -------------------------------------------------------------------


def corpus_text() -> str:
    texts = []
    for name in CORPORA:
        for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
            if line.strip():
                texts.append(json.loads(line)["text"])
    return "\n\n".join(texts)


def sized_text(size: int, run: int) -> str:
    """About `size` characters of corpus text, cut at a line end, unique per run.

    The run number in the first line keeps the analysis cache from answering.
    """
    base = corpus_text()
    text = f"Note {run}.\n"
    while len(text) < size:
        text += base + "\n\n"
    cut = text.rfind("\n", 0, size)
    return text[:cut if cut > 0 else size]


# --- statistics ---------------------------------------------------------------


def percentile(values: list[float], share: float) -> float:
    """Nearest-rank percentile."""
    ordered = sorted(values)
    rank = max(1, round(share * len(ordered)))
    return ordered[min(rank, len(ordered)) - 1]


def summary(values: list[float]) -> dict:
    return {
        "runs": len(values),
        "p50": percentile(values, 0.50),
        "p95": percentile(values, 0.95),
        "p99": percentile(values, 0.99),
    }


def max_rss_mb(rusage: resource.struct_rusage) -> float:
    """Peak resident memory: ru_maxrss is in bytes on macOS, kilobytes on Linux."""
    scale = 1 if sys.platform == "darwin" else 1024
    return rusage.ru_maxrss * scale / 1_048_576


# --- isolated environment -------------------------------------------------------


def isolated_env(home: Path) -> dict[str, str]:
    data = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    env = dict(os.environ)
    env.update({
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / "config"),
        "XDG_STATE_HOME": str(home / "state"),
        "XDG_RUNTIME_DIR": str(home / "run"),
        "XDG_DATA_HOME": data,
    })
    return env


def write_user_config(env: dict[str, str], settings: dict[str, str]) -> None:
    path = Path(env["XDG_CONFIG_HOME"]) / "pii-airlock" / "config.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{key}: {value}\n" for key, value in settings.items()),
                    encoding="utf-8")


def run_measured(
    cmd: list[str], env: dict[str, str], stdin: bytes = b""
) -> tuple[float, float, bytes]:
    """(seconds, peak MB, stdout) of one child process."""
    with tempfile.TemporaryFile() as out:
        start = time.perf_counter()
        child = subprocess.Popen(cmd, env=env, cwd=str(ROOT), stdin=subprocess.PIPE,
                                 stdout=out, stderr=subprocess.DEVNULL)
        child.stdin.write(stdin)
        child.stdin.close()
        _, status, rusage = os.wait4(child.pid, 0)
        seconds = time.perf_counter() - start
        child.returncode = os.waitstatus_to_exitcode(status)
        if child.returncode != 0:
            raise RuntimeError(f"{cmd[1:3]} exited with {child.returncode}")
        out.seek(0)
        return seconds, max_rss_mb(rusage), out.read()


# --- hook modes (child processes) ---------------------------------------------------


def hook_runs(env: dict[str, str], project: Path, runs: dict[str, int]) -> dict:
    results = {}
    for label, size in SIZES.items():
        count = runs.get(label, 0)
        if not count:
            continue
        seconds, peaks, decided = [], [], 0
        for run in range(count):
            event = {"hook_event_name": "UserPromptSubmit", "cwd": str(project),
                     "prompt": sized_text(size, run)}
            took, peak, out = run_measured([CLI, "hook", "user-prompt-submit"], env,
                                           json.dumps(event).encode())
            seconds.append(took * 1000)
            peaks.append(peak)
            decided += bool(out.strip())
        results[label] = {**summary(seconds), "peak_mb": max(peaks), "decided": decided}
    return results


# --- in-process modes (run inside a child, so memory is its own) ---------------------


def child_engine(runs: dict[str, int], profiled: tuple[str, ...]) -> dict:
    from pii_scrub.config import load_config
    from pii_scrub.engine import ScrubEngine
    from pii_scrub.hooks._common import _chunks

    start = time.perf_counter()
    engine = ScrubEngine(load_config())
    engine.prime(["Warm up with Jean Dupont in Paris."])
    engine.detect("Warm up with Jean Dupont in Paris.")
    load_ms = (time.perf_counter() - start) * 1000

    results: dict = {"load_ms": load_ms, "sizes": {}}
    for label, size in SIZES.items():
        times = []
        for run in range(runs.get(label, 0)):
            chunks = _chunks(sized_text(size, 1000 + run))
            start = time.perf_counter()
            engine.prime(chunks)
            for chunk in chunks:
                engine.detect(chunk)
            times.append((time.perf_counter() - start) * 1000)
        if times:
            results["sizes"][label] = summary(times)

    results["profiles"] = {}
    for label in profiled:
        chunks = _chunks(sized_text(SIZES[label], 9999))
        profiler = cProfile.Profile()
        profiler.enable()
        engine.prime(chunks)
        for chunk in chunks:
            engine.detect(chunk)
        profiler.disable()
        results["profiles"][label] = profile_rows(profiler)
    return results


def profile_rows(profiler: cProfile.Profile) -> dict:
    stream = io.StringIO()
    stats = pstats.Stats(profiler, stream=stream)
    total = stats.total_tt
    rows: dict[str, list] = {"total_ms": total * 1000, "own": [], "cumulative": []}
    entries = stats.stats.items()  # type: ignore[attr-defined]
    for key, sort_index in (("own", 2), ("cumulative", 3)):
        ranked = sorted(entries, key=lambda item: item[1][sort_index], reverse=True)
        for (path, line, name), values in ranked:
            if key == "cumulative" and "pii_scrub" not in path:
                continue
            where = f"{Path(path).parent.name}/{Path(path).name}:{line}" if line else path
            rows[key].append([f"{name} ({where})", values[sort_index] * 1000])
            if len(rows[key]) == (5 if key == "own" else 8):
                break
    return rows


def child_gateway(turns: int) -> dict:
    import warnings

    import httpx

    from pii_scrub.config import load_config
    from pii_scrub.engine import ScrubEngine
    from pii_scrub.proxy import build_app

    texts = [json.loads(line)["text"]
             for line in (ROOT / CORPORA[0]).read_text(encoding="utf-8").splitlines() if line]

    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "id": "msg_1", "type": "message", "role": "assistant", "model": "bench",
            "content": [{"type": "text", "text": "Done. I checked the files you sent."}],
            "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1},
        })

    engine = ScrubEngine(load_config())
    engine.detect("Warm up with Jean Dupont in Paris.")
    app = build_app(config=engine.config, engine=engine,
                    client=httpx.AsyncClient(transport=httpx.MockTransport(upstream)))
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message=r"Using `httpx` with `starlette\.testclient`")
        from starlette.testclient import TestClient

        client = TestClient(app)
        messages: list[dict] = []
        times, sizes = [], []
        for turn in range(turns):
            messages.append({"role": "user", "content": texts[turn % len(texts)]})
            body = {"model": "bench", "max_tokens": 256,
                    "system": "You are a coding agent. Working directory: /home/dev/app.",
                    "messages": messages}
            start = time.perf_counter()
            reply = client.post("/anthropic/v1/messages", json=body)
            times.append((time.perf_counter() - start) * 1000)
            sizes.append(len(json.dumps(body)))
            if reply.status_code != 200:
                raise RuntimeError(f"gateway answered {reply.status_code}")
            messages.append({"role": "assistant", "content": reply.json()["content"]})
    return {**summary(times), "first_ms": times[0], "last_ms": times[-1],
            "last_body_kb": sizes[-1] / 1000}


def run_child(mode: str, env: dict[str, str], args: list[str]) -> tuple[dict, float]:
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
        out = Path(handle.name)
    try:
        _, peak, _ = run_measured(
            [sys.executable, __file__, "--child", mode, "--out", str(out), *args], env)
        return json.loads(out.read_text(encoding="utf-8")), peak
    finally:
        out.unlink(missing_ok=True)


# --- daemon ---------------------------------------------------------------------------


def daemon_call(env: dict[str, str], op: str) -> dict | None:
    """Ping or stop the daemon of the isolated home, from a child with that environment."""
    code = ("import json; from pii_scrub import daemon; "
            f"print(json.dumps(daemon.wait_until_up(120) if {op!r} == 'ping' "
            f"else daemon.call({{'op': 'stop'}})))")
    out = subprocess.run([sys.executable, "-c", code], env=env, cwd=str(ROOT),
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def rss_mb(pid: int) -> float:
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True,
                         text=True, check=False).stdout.strip()
    return int(out) / 1024 if out else 0.0


def daemon_runs(env: dict[str, str], project: Path, runs: dict[str, int]) -> tuple[dict, float]:
    subprocess.run([sys.executable, "-c",
                    f"from pii_scrub import daemon; daemon.spawn({str(project)!r})"],
                   env=env, cwd=str(ROOT), check=True)
    try:
        reply = daemon_call(env, "ping")
        if not reply:
            raise RuntimeError("the daemon did not start")
        hook_runs(env, project, {"200 B": 1})  # first request loads the models
        results = hook_runs(env, project, runs)
        return results, rss_mb(reply["pid"])
    finally:
        daemon_call(env, "stop")


# --- CLI start ------------------------------------------------------------------------


def cli_runs(env: dict[str, str], count: int) -> dict:
    results = {}
    for flag in ("--version", "--help"):
        times = [run_measured([CLI, flag], env)[0] * 1000 for _ in range(count)]
        results[flag] = summary(times)
    code = ("import sys, pii_scrub.cli; "
            "print(sorted(m for m in ('spacy', 'presidio_analyzer', 'torch') if m in sys.modules))")
    results["heavy_imports"] = subprocess.run(
        [sys.executable, "-c", code], env=env, cwd=str(ROOT), capture_output=True,
        text=True, check=True).stdout.strip()
    return results


# --- report -------------------------------------------------------------------------


def latency_table(title: str, rows: dict, with_memory: bool) -> list[str]:
    head = "| Input | Runs | p50 ms | p95 ms | p99 ms |" + (" Peak MB |" if with_memory else "")
    lines = [f"### {title}", "", head, "|---" * (6 if with_memory else 5) + "|"]
    for label, row in rows.items():
        line = (f"| {label} | {row['runs']} | {row['p50']:.0f} | {row['p95']:.0f} "
                f"| {row['p99']:.0f} |")
        if with_memory:
            line += f" {row['peak_mb']:.0f} |"
        lines.append(line)
    return [*lines, ""]


def report(data: dict) -> str:
    engine, gateway, cli = data["engine"], data["gateway"], data["cli"]
    out = [
        "# pii-airlock performance baseline",
        "",
        f"Machine: {data['machine']}. Python {data['python']}. Models: default config "
        f"({data['models']}).",
        "",
        f"Warm engine: models loaded in {engine['load_ms']:.0f} ms; process peak "
        f"{data['engine_peak_mb']:.0f} MB.",
        "",
        *latency_table("Warm engine (inside the daemon or the gateway)", engine["sizes"], False),
        *latency_table("Hook, cold process, no daemon (also: daemon down, inprocess fallback)",
                       data["hook_cold"], True),
        *latency_table("Hook with the daemon warm (hook process only)", data["hook_daemon"],
                       True),
        f"Daemon resident memory after the runs: {data['daemon_rss_mb']:.0f} MB.",
        "",
        *latency_table("Hook, regex fallback, no daemon", data["hook_regex"], True),
        "### Gateway, 50-turn Anthropic conversation, upstream mocked",
        "",
        f"Per request: p50 {gateway['p50']:.0f} ms, p95 {gateway['p95']:.0f} ms, "
        f"p99 {gateway['p99']:.0f} ms; first turn {gateway['first_ms']:.0f} ms, last turn "
        f"{gateway['last_ms']:.0f} ms (body {gateway['last_body_kb']:.0f} KB). "
        f"Process peak {data['gateway_peak_mb']:.0f} MB.",
        "",
        "### CLI start",
        "",
        f"`--version` p50 {cli['--version']['p50']:.0f} ms, `--help` p50 "
        f"{cli['--help']['p50']:.0f} ms. Heavy modules imported by the CLI module: "
        f"{cli['heavy_imports']}.",
        "",
    ]
    for label, profile in engine["profiles"].items():
        out += [
            f"### Profile of one {label} detection ({profile['total_ms']:.0f} ms)",
            "",
            "Own time, top 5:",
            "",
            *[f"- {name}: {ms:.0f} ms" for name, ms in profile["own"]],
            "",
            "Cumulative time, pii_scrub functions:",
            "",
            *[f"- {name}: {ms:.0f} ms" for name, ms in profile["cumulative"]],
            "",
        ]
    return "\n".join(out)


# --- main ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--quick", action="store_true", help="fewer runs, no 2 MB input")
    parser.add_argument("--json", type=Path, help="also write the raw numbers here")
    parser.add_argument("--child", help=argparse.SUPPRESS)
    parser.add_argument("--out", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--runs", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.child:
        runs = json.loads(args.runs)
        result = (child_engine(runs, ("20 KB", "200 KB")) if args.child == "engine"
                  else child_gateway(runs["turns"]))
        args.out.write_text(json.dumps(result), encoding="utf-8")
        return

    if args.quick:
        warm = {"200 B": 10, "2 KB": 10, "20 KB": 5, "200 KB": 2}
        cold = {"200 B": 3, "2 KB": 3, "20 KB": 2, "200 KB": 1}
    else:
        warm = {"200 B": 50, "2 KB": 50, "20 KB": 20, "200 KB": 5, "2 MB": 1}
        cold = {"200 B": 10, "2 KB": 10, "20 KB": 5, "200 KB": 2, "2 MB": 1}

    with tempfile.TemporaryDirectory(prefix="pab") as tmp:
        home = Path(tmp)
        env = isolated_env(home)
        project = home / "project"
        project.mkdir()
        init = f"from pii_scrub.project import init_project; init_project({str(project)!r})"
        subprocess.run([sys.executable, "-c", init], env=env, cwd=str(ROOT), check=True)
        data: dict = {
            "machine": " ".join(os.uname()[i] for i in (0, 2, 4)),
            "python": sys.version.split()[0],
        }
        data["models"] = subprocess.run(
            [sys.executable, "-c", "from pii_scrub.config import load_config; "
             "print(load_config().models)"],
            env=env, cwd=str(ROOT), capture_output=True, text=True, check=True).stdout.strip()

        write_user_config(env, {"hook_daemon": "off"})
        data["engine"], data["engine_peak_mb"] = run_child("engine", env,
                                                            ["--runs", json.dumps(warm)])
        data["gateway"], data["gateway_peak_mb"] = run_child(
            "gateway", env, ["--runs", json.dumps({"turns": 50})])
        data["hook_cold"] = hook_runs(env, project, cold)
        write_user_config(env, {"hook_daemon": "off", "hook_fallback": "regex"})
        data["hook_regex"] = hook_runs(env, project, warm)
        write_user_config(env, {"hook_daemon": "auto"})
        data["hook_daemon"], data["daemon_rss_mb"] = daemon_runs(env, project, warm)
        data["cli"] = cli_runs(env, 5 if args.quick else 10)

    if args.json:
        args.json.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(report(data))


if __name__ == "__main__":
    main()

"""Run the k6 ops API load against a fresh copy of the seeded database; k6's thresholds gate.

Seeds Postgres from `perf/seed.py` (the same volumes the query layer uses), copies it so the
mutating scenarios get a clean database, starts `traust-server` over it beside a `--role
reports` worker (production builds reports in their own process; role all only queues them),
mints a runner and a reader token, runs `ops.js`, prints one line per request family, and
exits with k6's exit code — k6 exits non-zero when a threshold fails. The default capacity run
bounds the whole mix; `--duress` instead runs seven dashboard readers, a writer and a report
request for 3 minutes, proving the dashboards hold their budget. `--breakpoint` runs
`breakpoint.js` instead: a reader ramp that reports where the API stops holding, not gated.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import sqlalchemy as sa

from perf.progress import phase, say
from perf.seed import seeded_database
from traust_core.v1.context import Config, Context

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "ops.js"
BREAKPOINT_SCRIPT = HERE / "breakpoint.js"
HERD_SCRIPT = HERE / "herd.js"
SUMMARY = HERE.parent.parent / ".perf" / "api-summary.json"
DURESS_SUMMARY = HERE.parent.parent / ".perf" / "api-duress-summary.json"
BREAKPOINT_SUMMARY = HERE.parent.parent / ".perf" / "api-breakpoint.json"
HERD_SUMMARY = HERE.parent.parent / ".perf" / "api-herd.json"
SWEEP_SUMMARY = HERE.parent.parent / ".perf" / "api-sweep.json"
# Every read SCI calls, herded one at a time over one server (herd.js READS).
SWEEP_TARGETS = (
    "dashboard",
    "findings_page",
    "findings_count",
    "findings_summaries",
    "review_queue",
    "repo_findings",
    "repo_summary",
    "repo_timeline",
    "feed",
    "orders",
    "report_request",
)
API_DATABASE = "traust_perf_api"
QUEUE_DEPTH = 70_000  # the breakpoint ramp must claim against a queue, not an empty pool


def _admin(url: str) -> sa.Engine:
    return sa.create_engine(sa.make_url(url).set(database="postgres"), isolation_level="AUTOCOMMIT")


def fresh_copy(url: str, template: str) -> sa.URL:
    """A clean copy of the seeded template; the scenarios commit, so each run owns its own."""
    engine = _admin(url)
    with engine.connect() as conn:
        conn.exec_driver_sql(f"DROP DATABASE IF EXISTS {API_DATABASE} WITH (FORCE)")
        conn.exec_driver_sql(f"CREATE DATABASE {API_DATABASE} TEMPLATE {template}")
    engine.dispose()
    return sa.make_url(url).set(database=API_DATABASE)


def drop_copy(url: str) -> None:
    engine = _admin(url)
    with engine.connect() as conn:
        conn.exec_driver_sql(f"DROP DATABASE IF EXISTS {API_DATABASE} WITH (FORCE)")
    engine.dispose()


def config_file(home: Path, database_url: sa.URL) -> Path:
    path = home / "perf-api.yaml"
    path.write_text(
        f"home: {home}\n"
        f"database:\n  url: {database_url.render_as_string(hide_password=False)}\n"
        f"identity:\n  trust_local: true\n"
    )
    return path


def tokens(config: Path) -> tuple[str, str]:
    context = Context(Config.from_file(config))
    runner = context.local_issuer.mint("perf-runner", machine=True)
    reader = context.local_issuer.mint("perf-reader@example.com")
    return runner.token.get_secret_value(), reader.token.get_secret_value()


def serve(config: Path, port: int) -> subprocess.Popen[bytes]:
    server = subprocess.Popen(["traust-server", "--config", str(config), "--port", str(port)])
    health = f"http://127.0.0.1:{port}/v1/healthz"
    for _ in range(60):
        if server.poll() is not None:
            raise RuntimeError(f"traust-server exited early ({server.returncode})")
        try:
            with urllib.request.urlopen(health, timeout=1) as response:
                if response.status == 200:
                    return server
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            time.sleep(0.5)
    server.terminate()
    raise RuntimeError("traust-server did not become healthy within 30s")


def serve_reports(config: Path) -> subprocess.Popen[bytes]:
    """The reports worker beside the API server: it builds what the mix queues."""
    worker = subprocess.Popen(["traust-server", "--config", str(config), "--role", "reports"])
    time.sleep(1)
    if worker.poll() is not None:
        raise RuntimeError(f"the reports worker exited early ({worker.returncode})")
    return worker


def k6_binary(explicit: str | None) -> str:
    local = HERE.parent.parent / ".perf" / "bin" / "k6"
    found = explicit or (str(local) if local.exists() else shutil.which("k6"))
    if not found:
        sys.exit("k6 not found: run `make k6` to fetch it, or pass --k6 <path>")
    return found


def run_k6(
    k6: str,
    port: int,
    runner: str,
    reader: str,
    duration: str,
    script: Path,
    summary: Path,
    mode: str = "capacity",
) -> int:
    summary.parent.mkdir(exist_ok=True)
    env = {
        **os.environ,
        "BASE_URL": f"http://127.0.0.1:{port}",
        "RUNNER_TOKEN": runner,
        "READER_TOKEN": reader,
        "SUMMARY": str(summary),
        "DURATION": duration,
        "MODE": mode,
    }
    with phase(f"k6 {script.name}"):
        code = subprocess.run([k6, "run", str(script)], env=env, check=False).returncode
    if code:
        say(f"k6 {script.name} exited {code}: a threshold was crossed or the run failed")
    return code


def reset_queue(url: sa.URL) -> int:
    """Open every unfinished order and top the queue up from finished ones; returns its depth."""
    engine = sa.create_engine(url)
    cleared = (
        "state = 'queued', lease_holder = NULL, lease_expires_at = NULL,"
        " completed_by = NULL, started_at = NULL, finished_at = NULL"
    )
    with engine.begin() as conn:
        conn.exec_driver_sql(
            f"UPDATE traust_ops.run_order SET {cleared}"
            " WHERE state IN ('planned', 'awaiting_approval', 'leased')"
        )
        queued = conn.exec_driver_sql(
            "SELECT count(*) FROM traust_ops.run_order WHERE state = 'queued'"
        ).scalar_one()
        conn.exec_driver_sql(
            f"UPDATE traust_ops.run_order o SET {cleared}"
            f" FROM (SELECT id FROM traust_ops.run_order WHERE state = 'succeeded'"
            f"     ORDER BY created_at DESC LIMIT {QUEUE_DEPTH - queued}) t"
            " WHERE o.id = t.id"
        )
        queued = conn.exec_driver_sql(
            "SELECT count(*) FROM traust_ops.run_order WHERE state = 'queued'"
        ).scalar_one()
    engine.dispose()
    return queued


def kind_line(kind: str, stats: dict[str, float | int | None]) -> str:
    """One row per request family: `kind p50 p95 p99 n`, a dash where the run measured none."""

    def ms(value: float | None) -> str:
        return f"{value:7.0f} ms" if value is not None else f"{'-':>7} ms"

    return (
        f"{kind:10s} p50 {ms(stats.get('p50_ms'))}  p95 {ms(stats.get('p95_ms'))}"
        f"  p99 {ms(stats.get('p99_ms'))}  n={'-' if stats.get('n') is None else stats['n']}"
    )


def sweep(k6: str, port: int, runner: str, reader: str, duration: str) -> int:
    """Herd each SCI read in turn; print one row per read and keep them all."""
    rows = []
    chosen = os.environ.get("TARGETS")
    targets = tuple(chosen.split(",")) if chosen else SWEEP_TARGETS
    for target in targets:
        os.environ["TARGET"] = target
        run_k6(k6, port, runner, reader, duration, HERD_SCRIPT, HERD_SUMMARY)
        row = json.loads(HERD_SUMMARY.read_text())
        rows.append(row)
        p50, p95 = row["herd_p50_ms"] or 0, row["herd_p95_ms"] or 0
        failed = row["herd_failed_rate"] or 0
        print(
            f"{target:20s} p50 {p50:8.0f} ms  p95 {p95:8.0f} ms"
            f"  failed {failed:6.1%}  n={row['herd_requests']}",
            flush=True,
        )
    SWEEP_SUMMARY.write_text(json.dumps(rows, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="perf-api", description=__doc__)
    parser.add_argument(
        "--duress",
        action="store_true",
        help="seven dashboard readers, a writer and a report request for 3m; the dashboards "
        "must hold their budget beside the write door",
    )
    parser.add_argument(
        "--breakpoint",
        action="store_true",
        help="run the reader ramp instead of the gate; reports the edge, doesn't gate",
    )
    parser.add_argument(
        "--herd",
        action="store_true",
        help="HERD users (env, default 50) hit the landing card at once; reports, doesn't gate",
    )
    parser.add_argument(
        "--sweep",
        action="store_true",
        help="herd every read SCI calls, one at a time over one server; reports, no gate",
    )
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--duration", help="k6 duration (default: 3m for --duress, else 20s)")
    parser.add_argument("--k6", help="path to the k6 binary (default: .perf/bin/k6 or $PATH)")
    args = parser.parse_args(argv)

    url = os.environ.get("TRAUST_TEST_DATABASE_URL")
    if not url:
        sys.exit("TRAUST_TEST_DATABASE_URL not set (run `make db-up`)")
    k6 = k6_binary(args.k6)
    duration = args.duration or ("3m" if args.duress else "20s")

    with phase("seeded database"):
        seeded = seeded_database(url)
    template = seeded.url.database
    seeded.dispose()  # CREATE DATABASE ... TEMPLATE needs the template idle
    with phase("copy the seeded database"):
        database_url = fresh_copy(url, template)
    if args.breakpoint:
        print(f"queued orders: {reset_queue(database_url)}")
    script, summary_path = (
        (BREAKPOINT_SCRIPT, BREAKPOINT_SUMMARY)
        if args.breakpoint
        else (HERD_SCRIPT, HERD_SUMMARY)
        if args.herd
        else (SCRIPT, DURESS_SUMMARY if args.duress else SUMMARY)
    )
    server = reports = None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            config = config_file(Path(tmp), database_url)
            runner, reader = tokens(config)
            with phase("start traust-server"):
                server = serve(config, args.port)
                reports = serve_reports(config)
            if args.sweep:
                return sweep(k6, args.port, runner, reader, duration)
            mode = "duress" if args.duress else "capacity"
            code = run_k6(k6, args.port, runner, reader, duration, script, summary_path, mode)
    finally:
        for process in (server, reports):
            if process is not None:
                process.terminate()
                process.wait(timeout=10)
        drop_copy(url)

    if not summary_path.exists():
        sys.exit(f"k6 wrote no summary at {summary_path}")
    summary = json.loads(summary_path.read_text())
    if args.breakpoint or args.herd:
        # discovery runs: their summary prints what they measured, no gate
        print(json.dumps(summary, indent=2))
        return code
    for kind, stats in summary.get("kinds", {}).items():
        print(kind_line(kind, stats))
    return code


if __name__ == "__main__":
    raise SystemExit(main())

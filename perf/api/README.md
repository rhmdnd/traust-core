# perf/api

k6 load over the REST API (`traust-server`) at fixture volume, so we know it holds the runners
and a year of data. The query layer (`../queries`) asks whether each query uses its index; this
layer asks whether the endpoints hold up under concurrency. The budgets are fixed and live in
`ops.js` as k6 thresholds: k6 exits non-zero the moment one is crossed, and `run.py` exits with
that code.

```bash
make db-up && make perf-api            # fetch k6, seed, run the full mix (capacity)
make db-up && make perf-api-duress     # the dashboards under duress: 7 readers, a writer, a report request (3m)
make db-up && make perf-api-breakpoint # reader ramp to find where the API stops holding
make db-up && uv run --extra postgres --extra rest python -m perf.api.run --herd   # the herd: 50 users hit one read at once (reports, no gate)
make db-up && uv run --extra postgres --extra rest python -m perf.api.run --sweep # herd every read SCI calls, one target at a time
```

| File | What |
|---|---|
| `ops.js` | the scenarios, their weights and the budgets (the only place those live). `capacity` (the default): runners claim + complete while readers page `/v1/orders`, read `/v1/feed`, request a scoped report (`POST /v1/reports`: the last ready build or a queued one, never the build itself), and drive `POST /v1/dashboards:query` as personas — a grant × an app area × a cadence (findings subject only so far): poll personas re-read a card at its own cadence, visit personas read once, each with a staggered start. `MODE=duress`: seven dashboard readers (one persona per iteration, chosen by rotation), a writer and a report request. The thresholds are the gate: no request failures, every claim 200/204 (capacity), p95 < 3000 ms per request family (capacity), and under duress dashboard p95 < 300 ms, p99 < 1000 ms and at least 200 dashboard reads |
| `breakpoint.js` | discovery ramp: the runners keep claiming while readers climb to the ramp's ceiling. Correctness gates only; `run.py --breakpoint` prints where latency and throughput land, no gate |
| `herd.js` | the herd: `HERD` users (default 50) hit one read at the same instant in waves, each over its own scope — a few repositories, a 366-repository grant, or the whole estate. `TARGET` picks the read (default `dashboard`, the landing card); `TARGET=dashboard_page` loads a whole page — five cards fired in parallel, so 50 users is 250 queries at once. Correctness gate only; `run.py --herd` reports latency, no gate; `--sweep` herds every read SCI calls this way to find the ones that collapse |
| `lib.js` | the scenarios and summary both scripts share (endpoints, metrics, the per-kind and per-persona numbers) |
| `run.py` | copies the seeded database (`../seed.py`) so the mutating scenarios get a clean one, starts `traust-server` over it beside a `--role reports` worker (production builds reports in their own process; role all only queues them), mints a runner and a reader token, runs k6, prints one line per request family (`kind p50 p95 p99 n`), and exits with k6's code; `--duress` runs the duress mode for 3m by default; `--breakpoint` resets the order queue to ~70k queued first, so the ramp claims against a queue, not an empty pool |

The nightly `perf-api` workflow runs the gate on a Postgres service; `workflow_dispatch` runs it on
demand. While the rewrite lives on `development` (not the default branch), the schedule cannot fire
from here, so `perf-api-schedule.yml` on `main` dispatches this workflow nightly on `development`.
Fixing a slow query is a separate PR on the owning repository or a contracts index, not here.

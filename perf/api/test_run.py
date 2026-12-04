from perf.api import run


def test_kind_line_formats_p50_p95_p99_n():
    stats = {"p50_ms": 123.4, "p95_ms": 250.6, "p99_ms": 900.2, "n": 431}
    assert run.kind_line("dashboard", stats) == (
        "dashboard  p50     123 ms  p95     251 ms  p99     900 ms  n=431"
    )


def test_kind_line_dashes_where_the_run_measured_none():
    stats = {"p50_ms": None, "p95_ms": None, "p99_ms": None, "n": None}
    assert (
        run.kind_line("claim", stats)
        == "claim      p50       - ms  p95       - ms  p99       - ms  n=-"
    )


def test_kind_line_keeps_a_measured_zero():
    stats = {"p50_ms": None, "p95_ms": None, "p99_ms": None, "n": 0}
    assert run.kind_line("claim", stats).endswith("n=0")

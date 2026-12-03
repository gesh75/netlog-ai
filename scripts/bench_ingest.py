#!/usr/bin/env python3
"""Throughput and latency benchmark for the netlog-ai ingest pipeline.

Benchmarks:
  1. parsers + classifier (`adapters.file.parse_lines` + `classifier.iter_classify`)
  2. sanitize (standard public-IP masking)
  3. sanitize (prefix-preserving IPv4 pseudonymization)
  4. dedup + correlate (`dedup.deduplicate_logs` + `correlate.correlate_entities`)

Runs on synthetic multi-vendor syslog datasets (RFC 5737 documentation IPs and
synthetic hostnames only) at 10k and 50k lines by default, printing a Markdown
table of events/sec, p95 batch latency, and top ``cProfile`` hotspots.
"""
from __future__ import annotations

import argparse
import cProfile
import io
import math
import pstats
import time
from collections.abc import Callable
from dataclasses import dataclass

from ai_log_analyzer.adapters.file import parse_lines
from ai_log_analyzer.classifier import ClassifiedEvent, iter_classify
from ai_log_analyzer.correlate import correlate_entities
from ai_log_analyzer.dedup import deduplicate_logs
from ai_log_analyzer.sanitize import sanitize


@dataclass(frozen=True)
class BenchRow:
    stage: str
    size: int
    elapsed_s: float
    events_per_sec: float
    p95_batch_ms: float


def generate_synthetic_syslog(count: int) -> list[str]:
    """Generate ``count`` synthetic multi-vendor syslog lines using RFC 5737 IPs."""
    templates = (
        "<134>Oct 14 12:{mm:02d}:{ss:02d} bench-leaf-{dev:02d} %BGP-5-ADJCHANGE: "
        "neighbor 198.51.100.{peer} (AS 65101) Down Hold Timer Expired",
        "<133>Oct 14 12:{mm:02d}:{ss:02d} bench-spine-{dev:02d} %LINEPROTO-5-UPDOWN: "
        "Line protocol on Interface Ethernet{intf}, changed state to down",
        "<134>Oct 14 12:{mm:02d}:{ss:02d} bench-edge-{dev:02d} rpd[1204]: "
        "BGP_PREFIX_THRESH_EXCEEDED 203.0.113.{peer} (External AS 65200): 9500 prefixes",
        "<132>Oct 14 12:{mm:02d}:{ss:02d} bench-fw-{dev:02d} date=2026-10-14 time=12:{mm:02d}:{ss:02d} "
        'devname="bench-fw-{dev:02d}" type="event" subtype="vpn" level="error" '
        'remip=192.0.2.{peer} vpntunnel="HQ-DC1" msg="IPsec phase2 down"',
        "<131>Oct 14 12:{mm:02d}:{ss:02d} bench-pan-{dev:02d} 1,2026/10/14 12:{mm:02d}:{ss:02d},"
        "001801000001,SYSTEM,ha,0,2026/10/14 12:{mm:02d}:{ss:02d},high-availability,"
        "peer 198.51.100.{peer} heartbeat lost,0",
        "<134>Oct 14 12:{mm:02d}:{ss:02d} bench-frr-{dev:02d} bgpd[812]: "
        "%NOTIFICATION: sent to neighbor 192.0.2.{peer} 4/0 (Hold Timer Expired)",
    )
    lines: list[str] = []
    n_tpl = len(templates)
    for i in range(count):
        tpl = templates[i % n_tpl]
        lines.append(
            tpl.format(
                mm=(i // 60) % 60,
                ss=i % 60,
                dev=(i % 12) + 1,
                peer=(i % 200) + 10,
                intf=(i % 48) + 1,
            )
        )
    return lines


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def _bench_batched(
    stage: str,
    items: list[str],
    batch_size: int,
    fn: Callable[[list[str]], object],
) -> BenchRow:
    batch_latencies_ms: list[float] = []
    t0 = time.perf_counter()
    for start in range(0, len(items), batch_size):
        chunk = items[start : start + batch_size]
        b0 = time.perf_counter()
        fn(chunk)
        batch_latencies_ms.append((time.perf_counter() - b0) * 1000.0)
    elapsed = max(1e-9, time.perf_counter() - t0)
    return BenchRow(
        stage=stage,
        size=len(items),
        elapsed_s=elapsed,
        events_per_sec=len(items) / elapsed,
        p95_batch_ms=_percentile(batch_latencies_ms, 95.0),
    )


def run_benchmark(sizes: list[int], *, batch_size: int = 1000, top_hotspots: int = 10) -> tuple[list[BenchRow], str]:
    """Execute all pipeline benchmarks for each requested dataset size."""
    rows: list[BenchRow] = []
    profiler = cProfile.Profile()

    for size in sizes:
        lines = generate_synthetic_syslog(size)
        classified_all: list[ClassifiedEvent] = []

        def _parse_and_classify(chunk: list[str]) -> None:
            parsed = parse_lines(chunk)
            classified_all.extend(iter_classify(parsed))

        profiler.enable()
        rows.append(_bench_batched("parsers + classifier", lines, batch_size, _parse_and_classify))

        rows.append(
            _bench_batched(
                "sanitize (standard)",
                lines,
                batch_size,
                lambda chunk: sanitize("\n".join(chunk), mask_pii=True, prefix_preserving=False),
            )
        )
        rows.append(
            _bench_batched(
                "sanitize (prefix-preserving)",
                lines,
                batch_size,
                lambda chunk: sanitize("\n".join(chunk), mask_pii=True, prefix_preserving=True),
            )
        )

        # Dedup + correlate benchmarked across batches of classified events.
        batch_ms: list[float] = []
        t0 = time.perf_counter()
        for start in range(0, len(lines), batch_size):
            line_chunk = lines[start : start + batch_size]
            ev_chunk = classified_all[start : start + batch_size]
            b0 = time.perf_counter()
            deduplicate_logs(line_chunk)
            correlate_entities(ev_chunk)
            batch_ms.append((time.perf_counter() - b0) * 1000.0)
        elapsed = max(1e-9, time.perf_counter() - t0)
        rows.append(
            BenchRow(
                stage="dedup + correlate",
                size=size,
                elapsed_s=elapsed,
                events_per_sec=size / elapsed,
                p95_batch_ms=_percentile(batch_ms, 95.0),
            )
        )
        profiler.disable()

    buf = io.StringIO()
    stats = pstats.Stats(profiler, stream=buf).sort_stats("cumtime")
    stats.print_stats(top_hotspots)
    return rows, buf.getvalue()


def format_markdown(rows: list[BenchRow], profile_text: str, *, batch_size: int) -> str:
    """Format benchmark results and cProfile hotspots as Markdown."""
    out = [
        "# netlog-ai Ingest Throughput Benchmark",
        "",
        f"Batch size for p95 latency: `{batch_size}` events.",
        "",
        "| Stage | Lines | Elapsed (s) | Events/sec | p95 Batch Latency (ms) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for r in rows:
        out.append(
            f"| {r.stage} | {r.size:,} | {r.elapsed_s:.3f} | {r.events_per_sec:,.0f} | {r.p95_batch_ms:.2f} |"
        )
    out.extend([
        "",
        "## Top cProfile Hotspots (cumulative time)",
        "",
        "```text",
        profile_text.strip(),
        "```",
    ])
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark netlog-ai ingest throughput.")
    parser.add_argument(
        "--sizes",
        type=int,
        nargs="+",
        default=[10_000, 50_000],
        help="Dataset line counts to benchmark (default: 10000 50000).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=1000,
        help="Events per batch for p95 latency measurement (default: 1000).",
    )
    parser.add_argument(
        "--top-hotspots",
        type=int,
        default=10,
        help="Number of cProfile hotspots to print (default: 10).",
    )
    args = parser.parse_args(argv)
    rows, profile_text = run_benchmark(
        args.sizes,
        batch_size=max(1, args.batch_size),
        top_hotspots=max(1, args.top_hotspots),
    )
    print(format_markdown(rows, profile_text, batch_size=max(1, args.batch_size)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

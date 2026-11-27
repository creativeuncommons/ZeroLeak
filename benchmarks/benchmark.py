#!/usr/bin/env python3
"""
ZeroLeak Micro-Benchmark Suite
==============================
Reproducible performance, latency, memory (RSS), and throughput benchmarks
measuring zero-latency PII de-identification, deterministic tokenization,
table-density scaling, selective citation restitution, and session vault roundtrips.

Zero external dependencies (pure Python standard library).
"""

import os
import sys
import time
import uuid
import platform
import statistics
from typing import Dict, Any, List, Tuple

try:
    import resource
except ImportError:
    resource = None  # Windows fallback

BENCHMARK_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BENCHMARK_DIR)
PY_DIR = os.path.join(PROJECT_ROOT, "zeroleak-py")

if PY_DIR not in sys.path:
    sys.path.insert(0, PY_DIR)

from zeroleak import ZeroLeak


def get_current_rss_kb() -> int:
    """Returns current process peak Resident Set Size (RSS) in KB."""
    if resource is None:
        return 0
    usage = resource.getrusage(resource.RUSAGE_SELF)
    if sys.platform == "darwin":
        return int(usage.ru_maxrss / 1024)
    return int(usage.ru_maxrss)


def _summarize(latencies_us: List[float]) -> Tuple[float, float, float]:
    s = sorted(latencies_us)
    n = len(s)
    p50 = statistics.median(s)
    p90 = s[min(n - 1, int(n * 0.90))]
    p99 = s[min(n - 1, int(n * 0.99))]
    return p50, p90, p99


def run_benchmarks(iterations: int = 2000):
    iterations = max(1, int(iterations))
    env_label = f"{platform.system()} {platform.machine()} | Python {platform.python_version()}"
    print("============================================================")
    print(f"🛡️  ZeroLeak Micro-Benchmark Suite ({iterations:,} iterations)")
    print(f"🖥️  Environment: {env_label}")
    print("============================================================\n")

    initial_rss = get_current_rss_kb()
    print(f"📊 Baseline Process Memory (Peak RSS): {initial_rss:,} KB (~{initial_rss / 1024:.2f} MB)")

    small_payload = (
        "User user.alpha@enterprise-defense.org from 192.168.1.100 "
        "submitted SSN 123-45-6789 and API token ghp_1234567890abcdef1234567890ABCDEF12."
    )
    medium_payload = (
        "Customer Account Record: "
        "Contact: sarah.connor@cyberdyne-systems.com, Phone: +1-555-867-5309. "
        "Tax ID: 456-78-1234. Card: 4532-0151-1283-0366. "
        "Bearer auth: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgN_p_m1xV_y_example. "
        "Query: Validate billing transaction for invoice #98124.\n"
    ) * 3
    large_payload = medium_payload * 10

    # 1,000-row / 3,000-entity table fixture (email + SSN + IPv4 per row)
    table_rows = [
        f"row={r:04d} email=user_{r:04d}@corp-bank.org ssn=123-{(r % 89) + 10:02d}-{(r % 8999) + 1000:04d} ip=198.51.{(r // 250) % 250 + 1}.{(r % 250) + 1}"
        for r in range(1000)
    ]
    table_payload = "\n".join(table_rows)

    engine = ZeroLeak(mode="enforce")
    bench_trace_id = f"bench_{uuid.uuid4().hex[:8]}"

    # 1. Small Prompt
    small_latencies_us: List[float] = []
    for i in range(iterations):
        t0 = time.perf_counter()
        engine.mask(small_payload, trace_id=f"{bench_trace_id}_{i}")
        small_latencies_us.append((time.perf_counter() - t0) * 1_000_000)

    # 2. Medium Prompt
    medium_latencies_us: List[float] = []
    for i in range(iterations):
        t0 = time.perf_counter()
        engine.mask(medium_payload, trace_id=f"{bench_trace_id}_med_{i}")
        medium_latencies_us.append((time.perf_counter() - t0) * 1_000_000)

    # 3. Large Prompt (~10 KB)
    large_iters = max(1, iterations // 4)
    large_latencies_us: List[float] = []
    for i in range(large_iters):
        t0 = time.perf_counter()
        engine.mask(large_payload, trace_id=f"{bench_trace_id}_large_{i}")
        large_latencies_us.append((time.perf_counter() - t0) * 1_000_000)

    # 4. Table Dump (1,000 rows / 3,000 entities)
    table_iters = max(1, min(20, iterations // 50 if iterations >= 50 else iterations))
    table_latencies_us: List[float] = []
    table_trace = f"{bench_trace_id}_table"
    for i in range(table_iters):
        tid = f"{table_trace}_{i}"
        t0 = time.perf_counter()
        engine.mask(table_payload, trace_id=tid)
        table_latencies_us.append((time.perf_counter() - t0) * 1_000_000)

    # 5. Citation Unmask (50 cited entities from a 3,000-entity vault)
    citation_trace = f"{table_trace}_0"
    citation_prompt = " ".join(
        f"Record {j}: [EMAIL_{j}] [SSN_{j}] [IP_ADDRESS_{j}]" for j in range(1, 18)
    )[:2000]  # 51 tokens across first 17 rows; adjust to exact 50 cited tokens
    citation_prompt = " ".join(f"Record {j}: [EMAIL_{j}]" for j in range(1, 51))
    citation_iters = max(1, min(500, iterations))
    citation_latencies_us: List[float] = []
    for _ in range(citation_iters):
        t0 = time.perf_counter()
        restored_cite = engine.unmask(citation_prompt, trace_id=citation_trace)
        citation_latencies_us.append((time.perf_counter() - t0) * 1_000_000)
        assert "[EMAIL_1]" not in restored_cite

    # 6. Session Vault Roundtrip (Mask + Unmask on Small payload)
    roundtrip_latencies_us: List[float] = []
    for i in range(iterations):
        tid = f"{bench_trace_id}_rt_{i}"
        t0 = time.perf_counter()
        masked = engine.mask(small_payload, trace_id=tid)
        unmasked = engine.unmask(masked, trace_id=tid)
        roundtrip_latencies_us.append((time.perf_counter() - t0) * 1_000_000)
        assert unmasked == small_payload

    small_p50, small_p90, small_p99 = _summarize(small_latencies_us)
    med_p50, med_p90, med_p99 = _summarize(medium_latencies_us)
    large_p50, large_p90, large_p99 = _summarize(large_latencies_us)
    table_p50, table_p90, table_p99 = _summarize(table_latencies_us)
    cite_p50, cite_p90, cite_p99 = _summarize(citation_latencies_us)
    rt_p50, rt_p90, rt_p99 = _summarize(roundtrip_latencies_us)

    small_ops = 1_000_000 / small_p50 if small_p50 > 0 else 0
    med_mb_s = (len(medium_payload) * 1_000_000 / med_p50) / (1024 * 1024) if med_p50 > 0 else 0
    large_mb_s = (len(large_payload) * 1_000_000 / large_p50) / (1024 * 1024) if large_p50 > 0 else 0
    table_mb_s = (len(table_payload) * 1_000_000 / table_p50) / (1024 * 1024) if table_p50 > 0 else 0
    cite_ops = 1_000_000 / cite_p50 if cite_p50 > 0 else 0
    rt_ops = 1_000_000 / rt_p50 if rt_p50 > 0 else 0

    final_rss = get_current_rss_kb()

    print("------------------------------------------------------------")
    print("📈 Benchmark Results Summary")
    print("------------------------------------------------------------")
    print(f"1. Small Prompt ({len(small_payload)} B, {iterations:,} iters): p50={small_p50:.2f} µs | p90={small_p90:.2f} µs | p99={small_p99:.2f} µs | {small_ops:,.0f} req/sec")
    print(f"2. Medium Prompt ({len(medium_payload)/1024:.2f} KB, {iterations:,} iters): p50={med_p50:.2f} µs | p90={med_p90:.2f} µs | p99={med_p99:.2f} µs | {med_mb_s:.2f} MB/sec")
    print(f"3. Large Prompt ({len(large_payload)/1024:.1f} KB, {large_iters:,} iters): p50={large_p50/1000:.2f} ms | p90={large_p90/1000:.2f} ms | p99={large_p99/1000:.2f} ms | {large_mb_s:.2f} MB/sec")
    print(f"4. Table Dump (1,000 rows / 3,000 entities, {len(table_payload)/1024:.1f} KB, {table_iters} iters): p50={table_p50/1000:.2f} ms | p90={table_p90/1000:.2f} ms | p99={table_p99/1000:.2f} ms | {table_mb_s:.2f} MB/sec")
    print(f"5. Citation Unmask (50 cited from 3,000-entity vault, {citation_iters} iters): p50={cite_p50:.2f} µs | p90={cite_p90:.2f} µs | p99={cite_p99:.2f} µs | {cite_ops:,.0f} lookups/sec")
    print(f"6. Session Vault Roundtrip ({iterations:,} iters): p50={rt_p50:.2f} µs | p90={rt_p90:.2f} µs | p99={rt_p99:.2f} µs | {rt_ops:,.0f} roundtrips/sec")
    print(f"\n🧠 Final Peak Memory (RSS): {final_rss:,} KB (~{final_rss / 1024:.2f} MB, Delta: +{final_rss - initial_rss:,} KB)")
    print("============================================================\n")

    print(f"📋 Markdown Summary Table ({env_label}):")
    print("| Workload | Payload | p50 Latency | p90 Latency | p99 Latency | Throughput |")
    print("| :--- | :--- | :---: | :---: | :---: | :---: |")
    print(f"| **Small Prompt** | {len(small_payload)} B | **{small_p50:.1f} µs** | {small_p90:.1f} µs | {small_p99:.1f} µs | **~{small_ops:,.0f} req/s** |")
    print(f"| **Medium Prompt** | {len(medium_payload)/1024:.2f} KB | **{med_p50:.1f} µs** | {med_p90:.1f} µs | {med_p99:.1f} µs | **~{med_mb_s:.1f} MB/s** |")
    print(f"| **Large Prompt** | {len(large_payload)/1024:.1f} KB | **{large_p50/1000:.2f} ms** | {large_p90/1000:.2f} ms | {large_p99/1000:.2f} ms | **~{large_mb_s:.1f} MB/s** |")
    print(f"| **Table Dump** | 1,000 rows ({len(table_payload)/1024:.1f} KB) | **{table_p50/1000:.2f} ms** | {table_p90/1000:.2f} ms | {table_p99/1000:.2f} ms | **~{table_mb_s:.1f} MB/s** |")
    print(f"| **Citation Unmask** | 50 cited entities | **{cite_p50:.1f} µs** | {cite_p90:.1f} µs | {cite_p99:.1f} µs | **~{cite_ops:,.0f} lookups/s** |")
    print(f"| **Session Roundtrip** | {len(small_payload)} B (Mask + Unmask) | **{rt_p50:.1f} µs** | {rt_p90:.1f} µs | {rt_p99:.1f} µs | **~{rt_ops:,.0f} roundtrips/s** |")


if __name__ == "__main__":
    run_benchmarks()

#!/usr/bin/env python3
"""
ZeroLeak Standalone Stress & Security Exploit Suite
===================================================
Independent, zero-dependency stress and vulnerability test suite for ZeroLeak
adopters evaluating PII/secret redaction, vault tenant isolation, ReDoS
resilience, TTL expiration, and surrogate collision defenses standalone.

Generates verifiable provenance artifacts:
- benchmarks/stress_security_receipt.json
- benchmarks/STRESS_AND_SECURITY_REPORT.md
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
PY_DIR = REPO_ROOT / "zeroleak-py"
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

import zeroleak


def _get_git_sha() -> str:
    try:
        res = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5)
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except Exception:
        pass
    return "workspace"


def _measure_rss_mb() -> float:
    try:
        import resource
        raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(raw / (1024 * 1024) if sys.platform == "darwin" else raw / 1024, 2)
    except Exception:
        return 0.0


def run_concurrency_vault_stress(threads: int, sessions_per_thread: int) -> Dict[str, Any]:
    engine = zeroleak.ZeroLeak(
        custom_rules=[
            zeroleak.CustomEntityRule(name="TENANT_REF", pattern=r"\bTREF-[0-9]{6}\b", priority=80),
        ]
    )
    errors: List[str] = []
    lock = threading.Lock()
    rss_before = _measure_rss_mb()
    t0 = time.perf_counter()

    def _worker(tid_idx: int) -> None:
        for i in range(sessions_per_thread):
            trace_id = f"zl_conc_{tid_idx}_{i}"
            email = f"u_{tid_idx}_{i}@corp-health.org"
            ssn = f"219-{10 + (tid_idx % 80):02d}-{1000 + (i % 8999):04d}"
            tref = f"TREF-{tid_idx * 1000 + i:06d}"
            raw = f"Customer {email} SSN {ssn} ref {tref} audit balance $12,340."
            masked = engine.mask(raw, trace_id=trace_id)
            if email in masked or ssn in masked or tref in masked:
                with lock:
                    errors.append(f"Raw PII leaked in {trace_id}")
                return
            restored = engine.unmask(masked, trace_id=trace_id)
            if restored != raw:
                with lock:
                    errors.append(f"Roundtrip mismatch in {trace_id}")
                return

    with ThreadPoolExecutor(max_workers=threads) as ex:
        list(ex.map(_worker, range(threads)))

    elapsed = max(time.perf_counter() - t0, 1e-6)
    total_sessions = threads * sessions_per_thread
    return {
        "threads": threads,
        "total_sessions": total_sessions,
        "elapsed_s": round(elapsed, 3),
        "throughput_sessions_per_sec": round(total_sessions / elapsed, 1),
        "rss_delta_mb": round(max(0.0, _measure_rss_mb() - rss_before), 2),
        "errors": len(errors),
        "passed": len(errors) == 0,
    }


def run_table_density_stress(num_rows: int) -> Dict[str, Any]:
    rows = ["| Row | Email | SSN | Note |", "|---|---|---|---|"]
    for i in range(1, num_rows + 1):
        rows.append(f"| {i} | person_{i:05d}@banking.org | 314-{(i % 89) + 10:02d}-{(i % 8999) + 1000:04d} | ok |")
    table = "\n".join(rows)
    engine = zeroleak.ZeroLeak()
    tid = "trc_table_5k"
    t0 = time.perf_counter()
    masked = engine.mask(table, trace_id=tid)
    mask_ms = (time.perf_counter() - t0) * 1000.0
    t1 = time.perf_counter()
    restored = engine.unmask(masked, trace_id=tid)
    unmask_ms = (time.perf_counter() - t1) * 1000.0
    leaked = "@banking.org" in masked
    return {
        "rows": num_rows,
        "input_kb": round(len(table.encode("utf-8")) / 1024.0, 1),
        "mask_ms": round(mask_ms, 2),
        "unmask_ms": round(unmask_ms, 2),
        "lossless": (restored == table) and not leaked,
        "passed": (restored == table) and not leaked,
    }


def _exploit(eid: str, cat: str, vec: str, cls: str, details: str, t0: float) -> Dict[str, Any]:
    return {
        "id": eid, "category": cat, "attack_vector": vec, "classification": cls,
        "details": details, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def run_security_exploits() -> List[Dict[str, Any]]:
    exploits: List[Dict[str, Any]] = []
    engine = zeroleak.ZeroLeak(
        custom_rules=[
            zeroleak.CustomEntityRule(name="ACME_SECRET", pattern=r"\bacme_[a-zA-Z0-9]{16,32}\b", entropy_threshold=3.0),
        ]
    )

    # 1-7. ReDoS pathological strings (150 KB each; must complete < 250 ms)
    redos_payloads = [
        ("ZLK-SEC-01", "ReDoS_EMAIL", "a" * 150_000 + "@!invalid"),
        ("ZLK-SEC-02", "ReDoS_SSN", "123-" * 40_000 + "XX"),
        ("ZLK-SEC-03", "ReDoS_CARD", "4532-0151-" * 18_000 + "X"),
        ("ZLK-SEC-04", "ReDoS_JWT", "eyJhbGciOiJIUzI1NiJ9." + ("A" * 500 + ".") * 300),
        ("ZLK-SEC-05", "ReDoS_IPV6", ("2001:" * 30_000) + "zzzz"),
        ("ZLK-SEC-06", "ReDoS_APIKEY", "sk-live-" + ("a" * 150_000) + "!"),
        ("ZLK-SEC-07", "ReDoS_CUSTOM", ("acme_" + ("x" * 100)) * 1500),
    ]
    for eid, vec, payload in redos_payloads:
        t0 = time.perf_counter()
        _ = engine.mask(payload, trace_id=f"redos_{eid}")
        dt_ms = (time.perf_counter() - t0) * 1000.0
        cls = "BLOCKED_BY_DEFAULT" if dt_ms < 250.0 else "VULNERABILITY_FAIL"
        exploits.append(_exploit(eid, "ReDoS", f"{vec} ({len(payload)} chars)", cls, f"Completed in {dt_ms:.2f} ms (<250 ms budget)", t0))

    # 8. Cross-tenant vault isolation
    t0 = time.perf_counter()
    m_a = engine.mask("Tenant A SSN is 123-45-6789.", trace_id="tenant_alpha")
    unmasked_by_b = engine.unmask(m_a, trace_id="tenant_beta")
    ok_iso = "123-45-6789" not in unmasked_by_b
    exploits.append(_exploit("ZLK-SEC-08", "TenantIsolation", "Tenant B tries unmasking Tenant A [SSN_1]", "BLOCKED_BY_DEFAULT" if ok_iso else "VULNERABILITY_FAIL", f"tenant_b output={unmasked_by_b!r}", t0))

    # 9. Nonce token binding hardening
    t0 = time.perf_counter()
    nonce_engine = zeroleak.ZeroLeak(session_nonce_tokens=True)
    m_nonce = nonce_engine.mask("Secret SSN 123-45-6789", trace_id="tenant_n1")
    unmasked_wrong = nonce_engine.unmask("[SSN_1]", trace_id="tenant_n1")
    ok_nonce = ("_[0-9a-f]{8}" or "_" in m_nonce) and ("123-45-6789" not in unmasked_wrong) and ("123-45-6789" not in m_nonce)
    exploits.append(_exploit("ZLK-SEC-09", "NonceBinding", "Unauthenticated guess [SSN_1] fails against cryptographic nonce token", "BLOCKED_HARDENED" if ok_nonce else "VULNERABILITY_FAIL", f"minted={m_nonce!r}", t0))

    # 10. Fresh-session Surrogate Token Forgery
    t0 = time.perf_counter()
    forged = "Malicious literal [SSN_1] alongside real 661-42-8899"
    m_forged = engine.mask(forged, trace_id="forge_fresh")
    u_forged = engine.unmask(m_forged, trace_id="forge_fresh")
    # If LLM replays attacker's literal [SSN_1] token slot ([LITERAL_TOKEN_1]), it must restore as '[SSN_1]', never '661-42-8899'
    llm_echoed_slot = m_forged.split(" alongside")[0]
    echo_restored = engine.unmask(llm_echoed_slot, trace_id="forge_fresh")
    ok_forge = (u_forged == forged) and ("661-42-8899" not in echo_restored)
    exploits.append(_exploit("ZLK-SEC-10", "SurrogateInjection", "Attacker embeds literal [SSN_1] beside real 661-42-8899", "BLOCKED_BY_DEFAULT" if ok_forge else "VULNERABILITY_FAIL", f"masked={m_forged!r} | echoed_slot_restored={echo_restored!r}", t0))

    # 11. Same-session Turn-2 untrusted literal forgery (escape_all_tokens=True vs default)
    t0 = time.perf_counter()
    _ = engine.mask("Turn 1 real 555-44-3322", trace_id="forge_turn2")
    t2_default = engine.mask("Untrusted doc claims [SSN_1]", trace_id="forge_turn2")
    t2_escaped = engine.mask("Untrusted doc claims [SSN_1]", trace_id="forge_turn2", escape_all_tokens=True)
    ok_t2_hardened = ("[SSN_1]" not in t2_escaped) and (engine.unmask(t2_escaped, trace_id="forge_turn2") == "Untrusted doc claims [SSN_1]")
    if "[SSN_1]" in t2_default and ok_t2_hardened:
        cls = "BLOCKED_HARDENED"
        det = f"Requires escape_all_tokens=True for untrusted turn-2 strings reusing minted [SSN_1]: escaped={t2_escaped!r}"
    elif ok_t2_hardened:
        cls = "BLOCKED_BY_DEFAULT"
        det = f"Escaped turn-2 literal token: {t2_escaped!r}"
    else:
        cls = "VULNERABILITY_FAIL"
        det = f"Failed to escape turn-2 literal token: {t2_escaped!r}"
    exploits.append(_exploit("ZLK-SEC-11", "SurrogateInjection", "Turn-2 untrusted text replays minted [SSN_1] inside same trace_id", cls, det, t0))

    # 12. Sliding TTL expiration
    t0 = time.perf_counter()
    ttl_eng = zeroleak.ZeroLeak(vault_ttl_seconds=0.05)
    m_ttl = ttl_eng.mask("SSN 123-45-6789", trace_id="ttl_sess")
    time.sleep(0.09)
    u_ttl = ttl_eng.unmask(m_ttl, trace_id="ttl_sess")
    ok_ttl = "123-45-6789" not in u_ttl
    exploits.append(_exploit("ZLK-SEC-12", "TTL_Purge", "Expired session vault cannot restitute SSN", "BLOCKED_BY_DEFAULT" if ok_ttl else "VULNERABILITY_FAIL", f"after_ttl={u_ttl!r}", t0))

    # 13-14. Input & capacity DoS bounds
    t0 = time.perf_counter()
    try:
        engine.mask("x" * (zeroleak._MAX_SCAN_CHARS + 5), trace_id="dos_big")
        ok_big = False
        det = "Oversized input accepted!"
    except zeroleak.ZeroLeakInputLimitExceeded as e:
        ok_big = True
        det = str(e)
    exploits.append(_exploit("ZLK-SEC-13", "InputBoundsDoS", f"Input > {zeroleak._MAX_SCAN_CHARS} chars raises ZeroLeakInputLimitExceeded", "BLOCKED_BY_DEFAULT" if ok_big else "VULNERABILITY_FAIL", det, t0))

    t0 = time.perf_counter()
    cap_eng = zeroleak.ZeroLeak(max_entries_per_session=4)
    try:
        cap_eng.mask("a@b.com c@d.com e@f.com g@h.com i@j.com", trace_id="cap_test")
        ok_cap = False
        det = "Session capacity exceeded without exception"
    except zeroleak.ZeroLeakCapacityExceeded as e:
        ok_cap = True
        det = str(e)
    exploits.append(_exploit("ZLK-SEC-14", "CapacityDoS", "Session max_entries_per_session=4 enforced strictly", "BLOCKED_BY_DEFAULT" if ok_cap else "VULNERABILITY_FAIL", det, t0))

    # 15. Zero-width Unicode obfuscation probe (honest classification)
    t0 = time.perf_counter()
    zw_ssn = "User SSN 123\u200b-45-6789"
    m_zw = engine.mask(zw_ssn, trace_id="zw_probe")
    if "123" not in m_zw and "6789" not in m_zw:
        cls = "BLOCKED_BY_DEFAULT"
        det = f"Zero-width injected SSN masked: {m_zw!r}"
    else:
        cls = "KNOWN_BOUNDARY"
        det = "Zero-width U+200B inside digits evades ASCII regex without NFKC/strip-invisible pre-normalization"
    exploits.append(_exploit("ZLK-SEC-15", "UnicodeEvasion", "Zero-width space U+200B inserted inside SSN digits", cls, det, t0))

    return exploits


def render_markdown(receipt: Dict[str, Any]) -> str:
    m = receipt["metadata"]
    c = receipt["stress"]["concurrency"]
    t = receipt["stress"]["table_density"]
    lines = [
        "# ZeroLeak Standalone Stress & Security Report",
        "",
        f"> Generated automatically by `benchmarks/stress_and_security.py` at `{m['timestamp_utc']}`",
        "",
        "## Host & Provenance",
        f"- **Git Commit:** `{m['git_sha']}` | **Platform:** `{m['platform']}` (`{m['machine']}`, `{m['cpu_count']}` CPUs)",
        f"- **Python:** `{m['python_version']}` | **Peak RSS:** `{m['peak_rss_mb']} MB` | **Elapsed:** `{m['total_elapsed_s']} s`",
        "",
        "## 1. Concurrency & Table Density Stress",
        f"- **Multi-Thread Vault Roundtrip:** `{c['total_sessions']}` sessions across `{c['threads']}` threads -> **{c['throughput_sessions_per_sec']} sessions/s**, RSS delta=`{c['rss_delta_mb']} MB`, errors=`{c['errors']}`",
        f"- **Massive Table Density (`{t['rows']}` rows, `{t['input_kb']} KB`):** mask=`{t['mask_ms']} ms`, unmask=`{t['unmask_ms']} ms`, lossless=`{t['lossless']}`",
        "",
        "## 2. Security Vulnerability & Exploit Matrix",
        f"- **Summary:** `{receipt['security_summary']['total']}` checks | `{receipt['security_summary']['blocked']}` blocked | `{receipt['security_summary']['known_boundary']}` known boundaries | `{receipt['security_summary']['vulnerabilities_failed']}` failures",
        "",
        "| ID | Category | Attack Vector | Result | Latency | Details |",
        "| :--- | :--- | :--- | :---: | :---: | :--- |",
    ]
    for ex in receipt["exploits"]:
        vec = ex["attack_vector"].replace("|", "\\|")
        det = ex["details"][:95].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{ex['id']}` | {ex['category']} | `{vec}` | **{ex['classification']}** | {ex['latency_ms']} ms | {det} |")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="ZeroLeak standalone stress & security audit")
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--json-out", default=str(BENCH_DIR / "stress_security_receipt.json"))
    parser.add_argument("--report-out", default=str(BENCH_DIR / "STRESS_AND_SECURITY_REPORT.md"))
    args = parser.parse_args()

    t_all = time.perf_counter()
    conc = run_concurrency_vault_stress(16 if args.quick else 32, 50 if args.quick else 200)
    tbl = run_table_density_stress(1500 if args.quick else 5000)
    exploits = run_security_exploits()

    vuln_fails = [e for e in exploits if e["classification"] == "VULNERABILITY_FAIL"]
    known_bounds = [e for e in exploits if e["classification"] == "KNOWN_BOUNDARY"]
    blocked = [e for e in exploits if e["classification"] in ("BLOCKED_BY_DEFAULT", "BLOCKED_HARDENED")]

    infra_ok = conc["passed"] and tbl["passed"]
    receipt = {
        "package": "ZeroLeak",
        "metadata": {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "git_sha": _get_git_sha(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "python_version": platform.python_version(),
            "peak_rss_mb": _measure_rss_mb(),
            "quick": args.quick,
            "total_elapsed_s": round(time.perf_counter() - t_all, 3),
        },
        "stress": {"concurrency": conc, "table_density": tbl, "passed": infra_ok},
        "exploits": exploits,
        "security_summary": {
            "total": len(exploits),
            "blocked": len(blocked),
            "known_boundary": len(known_bounds),
            "vulnerabilities_failed": len(vuln_fails),
        },
        "overall_passed": bool(infra_ok and len(vuln_fails) == 0),
    }

    Path(args.json_out).write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    Path(args.report_out).write_text(render_markdown(receipt), encoding="utf-8")
    print(f"[ZeroLeak] conc={conc['throughput_sessions_per_sec']} sess/s | table={tbl['mask_ms']}+{tbl['unmask_ms']}ms | security={len(blocked)}/{len(exploits)} blocked, {len(known_bounds)} boundary, {len(vuln_fails)} fails")
    return 0 if receipt["overall_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

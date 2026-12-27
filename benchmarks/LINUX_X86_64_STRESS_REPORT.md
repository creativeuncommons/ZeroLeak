# ZeroLeak Standalone Stress & Security Report

> Generated automatically by `benchmarks/stress_and_security.py` at `2026-12-27T14:01:47.568592+00:00`

## Host & Provenance
- **Git Commit:** `workspace` | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **Python:** `3.13.18` | **Peak RSS:** `46.15 MB` | **Elapsed:** `2.185 s`

## 1. Concurrency & Table Density Stress
- **Multi-Thread Vault Roundtrip:** `6400` sessions across `32` threads -> **4582.5 sessions/s**, RSS delta=`18.25 MB`, errors=`0`
- **Massive Table Density (`5000` rows, `267.5 KB`):** mask=`185.7 ms`, unmask=`12.71 ms`, lossless=`True`

## 2. Security Vulnerability & Exploit Matrix
- **Summary:** `15` checks | `14` blocked | `1` known boundaries | `0` failures

| ID | Category | Attack Vector | Result | Latency | Details |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ZLK-SEC-01` | ReDoS | `ReDoS_EMAIL (150009 chars)` | **BLOCKED_BY_DEFAULT** | 53.809 ms | Completed in 53.80 ms (<250 ms budget) |
| `ZLK-SEC-02` | ReDoS | `ReDoS_SSN (160002 chars)` | **BLOCKED_BY_DEFAULT** | 93.576 ms | Completed in 93.57 ms (<250 ms budget) |
| `ZLK-SEC-03` | ReDoS | `ReDoS_CARD (180001 chars)` | **BLOCKED_BY_DEFAULT** | 143.349 ms | Completed in 143.34 ms (<250 ms budget) |
| `ZLK-SEC-04` | ReDoS | `ReDoS_JWT (150321 chars)` | **BLOCKED_BY_DEFAULT** | 43.651 ms | Completed in 43.65 ms (<250 ms budget) |
| `ZLK-SEC-05` | ReDoS | `ReDoS_IPV6 (150004 chars)` | **BLOCKED_BY_DEFAULT** | 64.179 ms | Completed in 64.17 ms (<250 ms budget) |
| `ZLK-SEC-06` | ReDoS | `ReDoS_APIKEY (150009 chars)` | **BLOCKED_BY_DEFAULT** | 39.842 ms | Completed in 39.83 ms (<250 ms budget) |
| `ZLK-SEC-07` | ReDoS | `ReDoS_CUSTOM (157500 chars)` | **BLOCKED_BY_DEFAULT** | 39.579 ms | Completed in 39.57 ms (<250 ms budget) |
| `ZLK-SEC-08` | TenantIsolation | `Tenant B tries unmasking Tenant A [SSN_1]` | **BLOCKED_BY_DEFAULT** | 0.096 ms | tenant_b output='Tenant A SSN is [SSN_1].' |
| `ZLK-SEC-09` | NonceBinding | `Unauthenticated guess [SSN_1] fails against cryptographic nonce token` | **BLOCKED_HARDENED** | 0.182 ms | minted='Secret SSN [SSN_1_132fd18d]' |
| `ZLK-SEC-10` | SurrogateInjection | `Attacker embeds literal [SSN_1] beside real 661-42-8899` | **BLOCKED_BY_DEFAULT** | 0.13 ms | masked='Malicious literal [LITERAL_TOKEN_1] alongside real [SSN_1]' \| echoed_slot_restored='Mal |
| `ZLK-SEC-11` | SurrogateInjection | `Turn-2 untrusted text replays minted [SSN_1] inside same trace_id` | **BLOCKED_HARDENED** | 0.143 ms | Requires escape_all_tokens=True for untrusted turn-2 strings reusing minted [SSN_1]: escaped='U |
| `ZLK-SEC-12` | TTL_Purge | `Expired session vault cannot restitute SSN` | **BLOCKED_BY_DEFAULT** | 90.279 ms | after_ttl='SSN [SSN_1]' |
| `ZLK-SEC-13` | InputBoundsDoS | `Input > 2000000 chars raises ZeroLeakInputLimitExceeded` | **BLOCKED_BY_DEFAULT** | 1.282 ms | ZeroLeak mask input exceeds max limit (2000005 > 2000000 chars) |
| `ZLK-SEC-14` | CapacityDoS | `Session max_entries_per_session=4 enforced strictly` | **BLOCKED_BY_DEFAULT** | 0.329 ms | ZeroLeak session cap_test exceeded max entries (4) |
| `ZLK-SEC-15` | UnicodeEvasion | `Zero-width space U+200B inserted inside SSN digits` | **KNOWN_BOUNDARY** | 0.058 ms | Zero-width U+200B inside digits evades ASCII regex without NFKC/strip-invisible pre-normalizati |

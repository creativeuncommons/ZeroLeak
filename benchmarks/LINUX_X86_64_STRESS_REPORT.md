# ZeroLeak Standalone Stress & Security Report

> Generated automatically by `benchmarks/stress_and_security.py` at `2026-12-28T07:59:38.829916+00:00`

## Host & Provenance
- **Git Commit:** `workspace` | **Platform:** `Linux-6.6.159+-x86_64-with-glibc2.39` (`x86_64`, `2` CPUs)
- **Python:** `3.13.18` | **Peak RSS:** `45.27 MB` | **Elapsed:** `2.275 s`

## 1. Concurrency & Table Density Stress
- **Multi-Thread Vault Roundtrip:** `6400` sessions across `32` threads -> **4983.9 sessions/s**, RSS delta=`18.56 MB`, errors=`0`
- **Massive Table Density (`5000` rows, `267.5 KB`):** mask=`338.12 ms`, unmask=`23.31 ms`, lossless=`True`

## 2. Security Vulnerability & Exploit Matrix
- **Summary:** `15` checks | `14` blocked | `1` known boundaries | `0` failures

| ID | Category | Attack Vector | Result | Latency | Details |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ZLK-SEC-01` | ReDoS | `ReDoS_EMAIL (150009 chars)` | **BLOCKED_BY_DEFAULT** | 69.351 ms | Completed in 69.34 ms (<250 ms budget) |
| `ZLK-SEC-02` | ReDoS | `ReDoS_SSN (160002 chars)` | **BLOCKED_BY_DEFAULT** | 110.081 ms | Completed in 110.07 ms (<250 ms budget) |
| `ZLK-SEC-03` | ReDoS | `ReDoS_CARD (180001 chars)` | **BLOCKED_BY_DEFAULT** | 141.208 ms | Completed in 141.20 ms (<250 ms budget) |
| `ZLK-SEC-04` | ReDoS | `ReDoS_JWT (150321 chars)` | **BLOCKED_BY_DEFAULT** | 43.095 ms | Completed in 43.09 ms (<250 ms budget) |
| `ZLK-SEC-05` | ReDoS | `ReDoS_IPV6 (150004 chars)` | **BLOCKED_BY_DEFAULT** | 64.624 ms | Completed in 64.62 ms (<250 ms budget) |
| `ZLK-SEC-06` | ReDoS | `ReDoS_APIKEY (150009 chars)` | **BLOCKED_BY_DEFAULT** | 36.915 ms | Completed in 36.91 ms (<250 ms budget) |
| `ZLK-SEC-07` | ReDoS | `ReDoS_CUSTOM (157500 chars)` | **BLOCKED_BY_DEFAULT** | 39.853 ms | Completed in 39.85 ms (<250 ms budget) |
| `ZLK-SEC-08` | TenantIsolation | `Tenant B tries unmasking Tenant A [SSN_1]` | **BLOCKED_BY_DEFAULT** | 0.094 ms | tenant_b output='Tenant A SSN is [SSN_1].' |
| `ZLK-SEC-09` | NonceBinding | `Unauthenticated guess [SSN_1] fails against cryptographic nonce token` | **BLOCKED_HARDENED** | 0.192 ms | minted='Secret SSN [SSN_1_cb77449f]' |
| `ZLK-SEC-10` | SurrogateInjection | `Attacker embeds literal [SSN_1] beside real 661-42-8899` | **BLOCKED_BY_DEFAULT** | 0.104 ms | masked='Malicious literal [LITERAL_TOKEN_1] alongside real [SSN_1]' \| echoed_slot_restored='Mal |
| `ZLK-SEC-11` | SurrogateInjection | `Turn-2 untrusted text replays minted [SSN_1] inside same trace_id` | **BLOCKED_HARDENED** | 0.127 ms | Requires escape_all_tokens=True for untrusted turn-2 strings reusing minted [SSN_1]: escaped='U |
| `ZLK-SEC-12` | TTL_Purge | `Expired session vault cannot restitute SSN` | **BLOCKED_BY_DEFAULT** | 90.244 ms | after_ttl='SSN [SSN_1]' |
| `ZLK-SEC-13` | InputBoundsDoS | `Input > 2000000 chars raises ZeroLeakInputLimitExceeded` | **BLOCKED_BY_DEFAULT** | 1.095 ms | ZeroLeak mask input exceeds max limit (2000005 > 2000000 chars) |
| `ZLK-SEC-14` | CapacityDoS | `Session max_entries_per_session=4 enforced strictly` | **BLOCKED_BY_DEFAULT** | 0.306 ms | ZeroLeak session cap_test exceeded max entries (4) |
| `ZLK-SEC-15` | UnicodeEvasion | `Zero-width space U+200B inserted inside SSN digits` | **KNOWN_BOUNDARY** | 0.055 ms | Zero-width U+200B inside digits evades ASCII regex without NFKC/strip-invisible pre-normalizati |

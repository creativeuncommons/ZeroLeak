# ZeroLeak Standalone Stress & Security Report

> Generated automatically by `benchmarks/stress_and_security.py` at `2026-12-03T18:32:31.653605+00:00`

## Host & Provenance
- **Git Commit:** `3a83f25` | **Platform:** `macOS-27.0.1-arm64-arm-64bit` (`arm64`, `12` CPUs)
- **Python:** `3.12.2` | **Peak RSS:** `47.36 MB` | **Elapsed:** `0.878 s`

## 1. Concurrency & Table Density Stress
- **Multi-Thread Vault Roundtrip:** `6400` sessions across `32` threads -> **15868.1 sessions/s**, RSS delta=`18.66 MB`, errors=`0`
- **Massive Table Density (`5000` rows, `267.5 KB`):** mask=`90.79 ms`, unmask=`6.1 ms`, lossless=`True`

## 2. Security Vulnerability & Exploit Matrix
- **Summary:** `15` checks | `14` blocked | `1` known boundaries | `0` failures

| ID | Category | Attack Vector | Result | Latency | Details |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `ZLK-SEC-01` | ReDoS | `ReDoS_EMAIL (150009 chars)` | **BLOCKED_BY_DEFAULT** | 19.9 ms | Completed in 19.89 ms (<250 ms budget) |
| `ZLK-SEC-02` | ReDoS | `ReDoS_SSN (160002 chars)` | **BLOCKED_BY_DEFAULT** | 51.194 ms | Completed in 51.19 ms (<250 ms budget) |
| `ZLK-SEC-03` | ReDoS | `ReDoS_CARD (180001 chars)` | **BLOCKED_BY_DEFAULT** | 74.675 ms | Completed in 74.67 ms (<250 ms budget) |
| `ZLK-SEC-04` | ReDoS | `ReDoS_JWT (150321 chars)` | **BLOCKED_BY_DEFAULT** | 22.471 ms | Completed in 22.47 ms (<250 ms budget) |
| `ZLK-SEC-05` | ReDoS | `ReDoS_IPV6 (150004 chars)` | **BLOCKED_BY_DEFAULT** | 32.896 ms | Completed in 32.89 ms (<250 ms budget) |
| `ZLK-SEC-06` | ReDoS | `ReDoS_APIKEY (150009 chars)` | **BLOCKED_BY_DEFAULT** | 19.576 ms | Completed in 19.57 ms (<250 ms budget) |
| `ZLK-SEC-07` | ReDoS | `ReDoS_CUSTOM (157500 chars)` | **BLOCKED_BY_DEFAULT** | 21.522 ms | Completed in 21.50 ms (<250 ms budget) |
| `ZLK-SEC-08` | TenantIsolation | `Tenant B tries unmasking Tenant A [SSN_1]` | **BLOCKED_BY_DEFAULT** | 0.156 ms | tenant_b output='Tenant A SSN is [SSN_1].' |
| `ZLK-SEC-09` | NonceBinding | `Unauthenticated guess [SSN_1] fails against cryptographic nonce token` | **BLOCKED_HARDENED** | 0.162 ms | minted='Secret SSN [SSN_1_c4e8bfdd]' |
| `ZLK-SEC-10` | SurrogateInjection | `Attacker embeds literal [SSN_1] beside real 661-42-8899` | **BLOCKED_BY_DEFAULT** | 0.055 ms | masked='Malicious literal [LITERAL_TOKEN_1] alongside real [SSN_1]' \| echoed_slot_restored='Mal |
| `ZLK-SEC-11` | SurrogateInjection | `Turn-2 untrusted text replays minted [SSN_1] inside same trace_id` | **BLOCKED_HARDENED** | 0.119 ms | Requires escape_all_tokens=True for untrusted turn-2 strings reusing minted [SSN_1]: escaped='U |
| `ZLK-SEC-12` | TTL_Purge | `Expired session vault cannot restitute SSN` | **BLOCKED_BY_DEFAULT** | 95.108 ms | after_ttl='SSN [SSN_1]' |
| `ZLK-SEC-13` | InputBoundsDoS | `Input > 2000000 chars raises ZeroLeakInputLimitExceeded` | **BLOCKED_BY_DEFAULT** | 0.198 ms | ZeroLeak mask input exceeds max limit (2000005 > 2000000 chars) |
| `ZLK-SEC-14` | CapacityDoS | `Session max_entries_per_session=4 enforced strictly` | **BLOCKED_BY_DEFAULT** | 0.158 ms | ZeroLeak session cap_test exceeded max entries (4) |
| `ZLK-SEC-15` | UnicodeEvasion | `Zero-width space U+200B inserted inside SSN digits` | **KNOWN_BOUNDARY** | 0.076 ms | Zero-width U+200B inside digits evades ASCII regex without NFKC/strip-invisible pre-normalizati |

# ZeroLeak Specification & Technical Architecture

## 1. Overview & Objectives

**ZeroLeak** is a zero-external-dependency, reversible de-identification and security sanitization engine for autonomous AI agents, tool invocation graphs, and LLM gateways.

### Primary Compliance Scope
* **HIPAA / GDPR / SOC 2 / PCI-DSS Boundary Support**: In `mode="enforce"`, entities matched by active built-in and custom rules are tokenized in memory before leaving the local trust boundary. Unmatched text, disabled detectors, and `mode="observe"` pass-through payloads remain unmodified and must not be forwarded to untrusted external endpoints as sanitized output.
* **Deterministic Reversibility**: Preserves co-reference fidelity across multi-turn LLM reasoning so internal tools and final responses can deterministically restitute vaulted tokens within the authorized session trace.

---

## 2. Core Architectural Invariants

### Invariant 1: Zero External Dependencies
* The Python core executes exclusively on the Python 3.10+ standard library (`re`, `json`, `uuid`, `secrets`, `hashlib`, `math`, `threading`, `dataclasses`, `ipaddress`, `contextvars`, `contextlib`, `asyncio`, `bisect`, `collections`, `functools`, `inspect`, `argparse`, `time`, `os`, `sys`).
* No binary C-extensions or external packages are required for `zeroleak-py`.

### Invariant 2: ReDoS Immunity, Validators, & Entropy Bounds
* Regex patterns avoid nested exponential backtracking and operate within a strict scan ceiling (`_MAX_SCAN_CHARS = 2,000,000`, raising `ZeroLeakInputLimitExceeded(ValueError)` if exceeded).
* Credit card candidates (`13–19` digits) require Luhn Mod-10 verification.
* IPv4 octets reject values `> 255` and leading zeros; IPv6 candidates (full, leading/trailing/interior compressed, and IPv4-mapped) are validated using Python stdlib `ipaddress.ip_address` (or `std::net::Ipv6Addr` in Rust).
* **Generic high-entropy secret detector (`API_KEY_HIGH_ENTROPY`)**: Matches `[A-Za-z0-9_-]` runs of **30 to 4096 characters** exhibiting Shannon entropy $H \ge 3.3$ bits/symbol. By contrast, explicit `API_KEY_KNOWN` prefix patterns (`AKIA...`, `ghp_...`, `sk-proj-...`, etc.) match regardless of generic entropy cutoff, and `CustomEntityRule.entropy_threshold` is configurable per rule.

### Invariant 3: Ephemeral Vault Isolation & Zero Disk Serialization
* Mappings between synthetic tokens (`[EMAIL_1]`, `[API_KEY_1]`) and raw plaintext are stored exclusively in volatile RAM inside `SessionVault`. ZeroLeak never writes vault tables or secrets to disk journals, temp files, or `__repr__`.
* Each `SessionVault` generates a **per-vault 256-bit cryptographic salt** (`secrets.token_bytes(32)`) used to compute SHA-256 lookup digests, while token maps, hash indexes, counters, and TTL timestamps are partitioned **per `trace_id`**.
* Session lifetimes use a **monotonic clock** (`time.monotonic()`) with `ZEROLEAK_VAULT_TTL_SECONDS` (default: `1800`s) and locked expiry-before-read/refresh enforcement on all read, unmask, touch, and inspect paths.
* Operator note: ZeroLeak's zero-disk guarantee covers vault serialization itself; host OS swap encryption, core-dump restrictions, and downstream logging hygiene (avoiding `--unsafe-show-plaintext` on real data) remain host configuration responsibilities.

### Invariant 4: Dual Operation Modes (`enforce` vs `observe`)
* `mode="enforce"`: Replaces all entities matched by enabled rules (plus unminted `[TYPE_N]` literal tokens) with vaulted tokens and supports single-pass restitution.
* `mode="observe"`: Leaves input text completely unmodified (`masked_count = 0`) and records dry-run compliance advisories containing **only** entity type, character length, and an 8-hex-char salted SHA-256 digest (`hash=<8hex>`), never raw substrings. Advisories are capped at `MAX_ADVISORIES_PER_RECEIPT = 100` with additional detections counted in `advisories_overflow`. Plaintext returned by `mask()` in `observe` mode is raw unmasked text and must never be sent to an external LLM expecting redaction.

### Invariant 5: Enterprise Sensitivity Extensibility
* Organizations can register bespoke detectors (`CustomEntityRule`) via Python code, declarative JSON strings, or JSON rule files (`register_rules_from_file`, `ZEROLEAK_CUSTOM_RULES_PATH`, CLI `--custom-rules-file`).
* Explicit file paths in `ZEROLEAK_CUSTOM_RULES_PATH` or `--custom-rules-file` fail fast at startup (`FileNotFoundError`, `ValueError`, or `ZeroLeakInputLimitExceeded` above 1 MiB).
* Built-in entity selection is tracked independently from custom rules so `unregister_custom_rule(name)` never disables an enabled built-in detector.

### Invariant 6: High-Density Scaling & Resource Budgets
* `scan_entities()` processes 1,000-row / 3,000-entity structured tables in **24.85 ms ($p_{50}$)** using $O(M \log M)$ candidate sorting and linear sweep-line union merging.
* Input and memory ceilings:
  - Scan / firewall string limit: `_MAX_SCAN_CHARS = 2,000,000` chars (`ZeroLeakInputLimitExceeded`).
  - Unmask / mask expansion limit: `_MAX_UNMASK_CHARS = 4,000,000` chars checked before every appended replacement (`ZeroLeakInputLimitExceeded`).
  - Recursive object traversal limit: max depth `32` (`ValueError`), cumulative nodes `100,000`, cumulative chars `4,000,000` (`ZeroLeakInputLimitExceeded`), plus explicit `ValueError` on dictionary key collision after masking, unmasking, or firewall sanitization.
  - Per-session entry limit: `ZEROLEAK_MAX_ENTRIES` (default `50,000`), raising `ZeroLeakCapacityExceeded(RuntimeError)`.
  - Global session cap: `SessionVault.MAX_SESSIONS = 10,000` with LRU eviction of the oldest idle session.
  - Receipts cache cap: `MAX_RECEIPTS = 10,000` Bounded LRU in both Python and Rust.

### Invariant 7: Fourfold Spillover Protection
1. **Cross-Session Partitioning & Trace Binding**: Vault entries are strictly partitioned by `trace_id`; mismatched lookups fail closed leaving tokens unresolved. `@protect_tool` requires trusted binding via `engine.trace_context(trace_id)` (ContextVar) and rejects caller/LLM-supplied `_trace_id` kwargs (`PermissionError`). Callers must always bind `trace_id` to the authenticated tenant/session before calling `unmask()`. Optional `ZEROLEAK_SESSION_NONCE_TOKENS=1` appends an unguessable 8-hex-char per-session random nonce (`[EMAIL_1_a9c3f01b]`).
2. **Co-Reference & Literal/Reuse Collision Immunity**: Per-vault salted SHA-256 deduplication guarantees deterministic co-reference within a live session, while literal `[TYPE_N]` escaping (`[LITERAL_TOKEN_N]`) and retired high-water counters preserved across `purge()` / TTL eviction prevent literal forging or stale-token collisions upon `trace_id` reuse.
3. **Zero Vault Disk Serialization**: `SessionVault` never writes plaintext or mappings to disk or error messages.
4. **Inter-Agent Firewall & Redacted Fault Boundary**: `sanitize_tool_output()` / `_sanitize_object()` neutralizes injection vectors in strings and dictionary keys; `@protect_tool` strips handler exception chains (`from None`) into bounded secret-free `RuntimeError`s while preserving `asyncio.CancelledError`, and forces `escape_all_tokens=True` on untrusted tool return values.

---

## 3. Protocol & Data Schemas

### 3.1 Reserved Token Format & Literal Escaping
Standard synthetic tokens match:
```text
^\[[A-Z0-9_]{1,32}_\d{1,9}(?:_[0-9a-f]{8})?\]$
```
Examples: `[EMAIL_1]`, `[PHONE_1]`, `[SSN_1]`, `[CREDIT_CARD_1]`, `[IP_ADDRESS_1]`, `[API_KEY_1]`, `[JWT_1]`, `[CRYPTO_KEY_1]`, `[PATIENT_MRN_1]`, or nonce-bound `[EMAIL_1_7b2f91e0]` when `ZEROLEAK_SESSION_NONCE_TOKENS=1`.

**Literal Token Escaping (`LITERAL_TOKEN`)**: Any pre-existing token-shaped substring matching `_TOKEN_RE` that is **not** an already-minted live token in the current session (or **all** `_TOKEN_RE` strings when `escape_all_tokens=True`, such as untrusted tool outputs) is vaulted under reserved type `LITERAL_TOKEN` (`[LITERAL_TOKEN_1]`) in `enforce` mode. Because `unmask()` performs a single non-recursive substitution pass, `[LITERAL_TOKEN_1]` restores strictly to the literal input text (e.g. `"[EMAIL_1]"`) and never expands into vaulted PII. `LITERAL_TOKEN` escapes preserve roundtrip fidelity without inflating `masked_count` or `types_detected`.

### 3.2 Audit Receipt Schema (`AuditReceipt`)
```json
{
  "trace_id": "trc_4a9f81bc029e",
  "mode": "observe",
  "masked_count": 0,
  "restituted_count": 0,
  "types_detected": {
    "EMAIL": 1,
    "API_KEY": 1
  },
  "advisories": [
    "[ZeroLeak OBSERVE] Would mask EMAIL (len=22, hash=9d41c0ab)",
    "[ZeroLeak OBSERVE] Would mask API_KEY (len=48, hash=3f77e120)"
  ],
  "advisories_overflow": 0,
  "duration_ms": 0.12,
  "zero_disk_leakage": true,
  "timestamp": "2026-11-27T01:35:00Z"
}
```

### 3.3 Custom Entity Rule Schema & Overlap Resolution (`CustomEntityRule`)
```json
{
  "rules": [
    {
      "name": "PATIENT_MRN",
      "pattern": "\\bMRN-[0-9]{4}-[0-9]{4}\\b",
      "validator": null,
      "entropy_threshold": null,
      "priority": 70,
      "description": "Hospital medical record number"
    },
    {
      "name": "ACME_ACCESS_TOKEN",
      "pattern": "\\bacme_live_[0-9a-zA-Z]{24,40}\\b",
      "validator": null,
      "entropy_threshold": 3.2,
      "priority": 80,
      "description": "Proprietary internal API token"
    }
  ]
}
```

#### Rule Resolution Semantics
1. **Candidate Collection**: Scans text against all enabled built-in detectors (priority `10`) and registered custom rules (priority `rule.priority`).
2. **Filtering**: Discards allowlisted values (fail-closed for credentials), invalid Luhn / IPv4 / IPv6 candidates, failed `validator(val)` callbacks, and matches below `entropy_threshold` (or `H < 3.3` for `GENERIC_SECRET_CANDIDATE`).
3. **Union Overlap Scheduling**: Connected overlapping candidates `[start, end)` are merged into full union intervals `[union_start, union_end)` so a partial overlap never leaves a trailing secret fragment exposed. Within each overlapping cluster, the entity type label is chosen by the minimum `(-priority, start_index, -length)` key (higher priority first, then earlier start, then longer match).
4. **Text-Order Token Assignment**: Final disjoint spans are ordered by `start_index` and tokenized sequentially in `enforce` mode.

### 3.4 Multi-Phase Session Lifecycle & Capacity Failure Semantics
```mermaid
stateDiagram-v2
    [*] --> CREATED: mask(text, trace_id) in enforce mode
    CREATED --> ACTIVE: Session initialized in RAM (salted map)
    ACTIVE --> TOUCHED: mask() / unmask() / resolve_token() / touch() on live session
    TOUCHED --> ACTIVE: Monotonic sliding TTL extended (default 1800s)
    ACTIVE --> CAPACITY_ERROR: Unique entries >= ZEROLEAK_MAX_ENTRIES -> raise ZeroLeakCapacityExceeded
    CAPACITY_ERROR --> PURGED: Caller aborts forwarding & purges session
    ACTIVE --> EVICTED: Monotonic inactivity TTL > 1800s OR global sessions > 10,000 (LRU)
    EVICTED --> [*]: Vault wiped; retired counter HWM retained
    PURGED --> [*]: Explicit vault.purge(trace_id)
```

#### Lifecycle Guarantees
1. **Atomic Expiry-Before-Read/Refresh**: `unmask()`, `resolve_token()`, `get_session_entries()`, `get_active_tokens()`, and `touch()` verify `(time.monotonic() - last_ts) <= default_ttl` inside the `SessionVault` RLock **before** reading values, incrementing `access_count`, or refreshing TTL. Expired sessions are immediately evicted and lookups fail closed.
2. **Entry Limit vs. Global LRU Eviction**: Exceeding `ZEROLEAK_MAX_ENTRIES` (`50,000`) raises `ZeroLeakCapacityExceeded(RuntimeError)` rather than silently falling back or exhausting host memory. Because earlier tokens in the same payload may already have been added to RAM before the exception triggers, callers catching `ZeroLeakCapacityExceeded` **must stop processing, must never forward the unmasked payload**, and should call `engine.vault.purge(trace_id)`. Exceeding global `MAX_SESSIONS` (`10,000`) triggers cleanup of expired sessions followed by LRU eviction of the oldest idle session.
3. **Retired Watermarks**: Upon `purge()` or eviction, high-water per-entity counters for that `trace_id` are archived in a bounded retired map so reusing a previous `trace_id` advances token indices rather than re-minting stale `[TYPE_1]` mappings.

---

## 4. Ecosystem Integration Points

1. **HyperGate Bridge (`ZeroLeakHyperGateMiddleware`)**: Sanitizes inbound prompts before System-1 routing/cost estimation and restitutes completions post-inference.
2. **ZeroMCP / Tool Protection (`@engine.protect_tool`, `@protect_mcp_tool`)**: Unmasks surrogate tokens only under trusted `engine.trace_context(trace_id)`, redacts internal exceptions (`from None`), defangs indirect injections, and escapes any token-shaped strings (`escape_all_tokens=True`) in returned outputs.
3. **AgentTrace Bridge (`ZeroLeakTraceTelemetry`)**: Emits non-leaking metadata attributes (`pii.masked_count`, `pii.restituted_count`, `pii.types_detected`, `pii.zero_disk_leakage`) to active trace spans.

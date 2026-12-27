# 🛡️ ZeroLeak: Zero-Dependency Reversible PII & Secrets Sanitization Engine

[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Pure%20Stdlib)-brightgreen.svg)]()
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Latency](https://img.shields.io/badge/Latency-%3C%2050%20µs-purple.svg)](benchmarks/)
[![CI Build](https://github.com/creativeuncommons/ZeroLeak/actions/workflows/release.yml/badge.svg)](https://github.com/creativeuncommons/ZeroLeak/actions)

> **Ultra-fast, zero-external-dependency, reversible de-identification and security sanitization proxy for autonomous AI agents, multi-turn loops, and LLM gateways.**

---

## 1. Mission Statement

**ZeroLeak** is an ultra-fast, zero-external-dependency, reversible de-identification and security sanitization proxy for autonomous AI agents and LLM gateways.

Pairs directly with **ZeroMCP**, **HyperGate**, and **AgentTrace** to help satisfy enterprise compliance requirements (**HIPAA, GDPR, SOC 2, PCI-DSS**) for matches detected by active rules in `enforce` mode so sensitive entities do not cross the network boundary to frontier model APIs:

* **Pre-Inference Reversible Tokenization**: In `mode="enforce"`, intercepts user prompts, structured objects (values and string keys), and tool arguments, replacing detected PII (emails, phone numbers, SSNs, credit cards, IPv4/IPv6 addresses, crypto addresses) and security credentials (AWS keys, GitHub PATs, OpenAI keys, Stripe secrets, JWTs, Bearer tokens, high-entropy secrets) with deterministic, type-aware synthetic tokens (e.g. `[EMAIL_1]`, `[API_KEY_1]`), while safely escaping pre-existing token-shaped literals (`[LITERAL_TOKEN_N]`).
* **Ephemeral In-Memory Token Vault**: Manages a RAM-only, cryptographically salted session vault pairing synthetic tokens with original raw values; ZeroLeak never writes vault mappings to disk (`zero_disk_leakage = true` for vault storage; host OS swap encryption, core-dump limits, and application logging hygiene remain the operator's responsibility).
* **Post-Inference Restitution**: Restores synthetic tokens in single-pass $O(n)$ time inside a locked expiry-checked lookup, preserving literal-escaped strings safely without re-expanding forged tokens.
* **Inter-Agent Prompt-Injection Firewall**: Sanitizes untrusted tool outputs (including nested strings and dictionary string keys) to defang indirect prompt injection payloads, zero-width hiding characters, and markdown exfiltration tags before they cross subagent boundaries.

### Benchmark Performance

Measured via `python3 benchmarks/benchmark.py` on **Darwin arm64 | Python 3.12.2**:

| Workload | Payload | $p_{50}$ Latency | $p_{90}$ Latency | $p_{99}$ Latency | Throughput | Command |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Small Prompt** | 137 B (SSN + Email + Key + IPv4, 2,000 iters) | **46.5 µs** | 53.3 µs | 95.8 µs | **~21,486 req/s** | `python3 benchmarks/benchmark.py` |
| **Medium Prompt** | 0.90 KB (Multi-PII & JWT, 2,000 iters) | **221.8 µs** | 241.0 µs | 281.5 µs | **~4.0 MB/s** | `python3 benchmarks/benchmark.py` |
| **Large Prompt** | 9.0 KB (500 iters) | **2.12 ms** | 2.25 ms | 2.33 ms | **~4.1 MB/s** | `python3 benchmarks/benchmark.py` |
| **Table Dump** | 1,000 rows / 3,000 entities (68.9 KB, 20 iters) | **24.85 ms** | 31.59 ms | 34.19 ms | **~2.7 MB/s** | `python3 benchmarks/benchmark.py` |
| **Citation Unmask** | 50 cited entities from 3,000-entity vault (500 iters) | **27.7 µs** | 29.0 µs | 44.9 µs | **~36,145 lookups/s** | `python3 benchmarks/benchmark.py` |
| **Session Roundtrip** | 137 B (Mask + Unmask, 2,000 iters) | **49.3 µs** | 55.8 µs | 84.6 µs | **~20,270 roundtrips/s** | `python3 benchmarks/benchmark.py` |

*(Run `python3 benchmarks/benchmark.py` locally to reproduce on your hardware. No unmeasured external SDK figures are included.)*

---

## 2. Architecture & Ecosystem Workflow

ZeroLeak provides the data protection and privacy boundary in the **CreativeUnCommons** agent architecture suite. Each tool in the ecosystem operates under a **Zero-Third-Party-Dependency Mandate** for Python (standard library only), **Sub-Millisecond Core Execution Budgets**, and **Deterministic Correctness**:

```mermaid
flowchart TD
    subgraph S1["1. Durability & State Machine"]
        ZL["⚡ <b>ZeroLoop</b><br/>• Event-Sourced SQLite WAL<br/>• Idempotent Tool Execution<br/>• Deterministic Crash Recovery"]
    end

    subgraph S2["2. Privacy & Compliance Boundary"]
        ZLeak["🛡️ <b>ZeroLeak</b> (This Package)<br/>• Sub-50µs Reversible PII Masking<br/>• Ephemeral In-Memory Vault<br/>• Prompt-Injection Firewall"]
    end

    subgraph S3["3. Context & Cost Routing"]
        HG["🚪 <b>HyperGate</b><br/>• In-Memory BM25 Tool Pruning (&lt;1ms)<br/>• System-1 Fast Path (90/10 Split)<br/>• Budget Ceiling Circuit-Breaker"]
    end

    subgraph S4["4. Tool Execution & Wire Protocol"]
        ZMCP["🔌 <b>ZeroMCP</b><br/>• Raw JSON-RPC 2.0 Stdio/SSE Core<br/>• Content-Addressed Storage (CAS)<br/>• Scoped Capability Delegation"]
    end

    subgraph S5["5. Universal Observability"]
        AT["🌲 <b>AgentTrace</b><br/>• W3C Distributed Context (traceparent)<br/>• OpenTelemetry GenAI Semantics<br/>• Sub-ms JSONL / SQLite & OTLP Exporter"]
    end

    Task["User / Autonomous Task"] --> ZL
    ZL -->|"Step 1: Ingest State"| ZLeak
    ZLeak -->|"Step 2: Redacted Safe Prompt"| HG
    HG -->|"Step 3: Pruned Tool Schemas"| Model["Cloud / Local LLM"]
    Model -->|"Step 4: Tool Call"| ZMCP
    ZMCP -->|"Step 5: CAS Output Pointer"| ZLeak
    ZLeak -->|"Step 6: Restored Data"| ZL
    ZL -->|"Step 7: Verified Result"| Done["Task Completion"]

    ZL -.->|"State Transitions"| AT
    ZLeak -.->|"Sanitization Spans"| AT
    HG -.->|"Token & Cost Metrics"| AT
    ZMCP -.->|"Tool IPC Spans"| AT
```

### Complete Runtime Synergy

| Package | Role in Unified Stack | Standalone Capability | What You Achieve Together |
| :--- | :--- | :--- | :--- |
| **[⚡ ZeroLoop](https://github.com/creativeuncommons/ZeroLoop)** | **Durable Orchestrator** | Event-sourced state machine with crash recovery & async human pauses. | Tasks resume after crashes without double-charging cards, re-sending emails, or burning duplicate tokens. |
| **[🛡️ ZeroLeak](https://github.com/creativeuncommons/ZeroLeak)** | **Privacy Sentinel** *(This Package)* | Sub-$50\text{µs}$ reversible PII & credential redaction with in-memory vaulted restitution. | Keeps matched PII and raw API keys out of LLM prompts and persisted state logs in `enforce` mode. |
| **[🚪 HyperGate](https://github.com/creativeuncommons/HyperGate)** | **Inference Router & Tool Pruner** | Sub-millisecond BM25 inverted index tool pruner, System-1 classifier, and budget kill-switch. | Shrinks large tool catalogs down to relevant sets fast and hard-stops runaway agent spend. |
| **[🔌 ZeroMCP](https://github.com/creativeuncommons/ZeroMCP)** | **Tool Protocol & CAS Engine** | Zero-dependency Model Context Protocol (MCP) runtime (stdio/SSE) with CAS storage. | High-speed tool execution; offloads oversized tool outputs to CAS so LLM context stays bounded. |
| **[🌲 AgentTrace](https://github.com/creativeuncommons/AgentTrace)** | **Distributed Telemetry & Auditing** | W3C traceparent context propagation, GenAI semantic conventions, and native OTLP export. | Provides distributed end-to-end trace trees of every state change, redaction event, prompt token cost, and tool execution. |
| **[🔒 ZeroGuard](https://github.com/creativeuncommons/ZeroGuard)** | **Deterministic Policy Firewall** | Sub-millisecond shell argv lexer, `AGENTS.md` linter, killswitch, and surrogate egress blocking. | Blocks masked `[SSN_1]` / `[EMAIL_1]` surrogates from leaving via external egress tools. |

### Standalone `v2.0.0` Quickstart (No Full ZeroStack Required)

Use `ZeroLeak` alone (`PYTHONPATH=zeroleak-py`, `0` third-party Python deps) for Unicode 15.0.0 NFKC + `Cf` provenance masking (`ThreeRepMasker`) and streaming delta restoration (`TextDeltaUnmasker` / `StructuredStreamUnmasker`):

```bash
PYTHONPATH=zeroleak-py python3 -c '
from zeroleak import ZeroLeak
from zeroleak_v2 import ThreeRepMasker
masker = ThreeRepMasker(ZeroLeak())
res = masker.mask("SSN 123\u200b-45-6789", trace_id="demo")
print(res.redacted_transport)
'
```

> **Common 2-Package Pairing:** Pair **ZeroLeak + [ZeroGuard](https://github.com/creativeuncommons/ZeroGuard)** (masked prompts + surrogate egress block) or **ZeroLeak + [ZeroMCP](https://github.com/creativeuncommons/ZeroMCP)** (masked MCP tool outputs). Need the full 6-engine stack? See [ZeroStack](https://github.com/creativeuncommons/ZeroStack).

### Ecosystem Integration Points
* **ZeroMCP Awareness**: Provides `@protect_tool` / `@protect_mcp_tool` wrappers so internal handlers execute with restored parameters under trusted `trace_context(...)`, while external callers see defanged and re-masked outputs.
* **HyperGate Awareness**: Plugs into `HyperGateRouter` via `ZeroLeakHyperGateMiddleware` for pre-flight masking and post-flight restitution.
* **ZeroLoop Awareness**: Masks structured state before journaling so ZeroLoop WAL snapshots persist synthetic tokens rather than raw detected PII.
* **AgentTrace Awareness**: Integrates with `AgentTracer` (`ZeroLeakTraceTelemetry`) to log de-identification counts (`pii.masked_count`, `pii.types_detected`, `pii.restituted_count`) without logging plaintext secrets.

---

## 3. Production Invariants

1. **Zero External Dependencies**: Pure Python standard library (`re`, `json`, `uuid`, `hashlib`, `secrets`, `math`, `threading`, `dataclasses`, `ipaddress`, `contextvars`, `contextlib`, `asyncio`, `bisect`, `argparse`, `collections`, `functools`, `inspect`, `time`, `os`, `sys`). Runs out of the box with zero `pip install`.
2. **ReDoS Immunity & Checksum Validation**: Bounded non-backtracking regex patterns, Luhn mod-10 validation for credit cards, stdlib `ipaddress` validation for IPv4 & compressed/full IPv6 addresses, and Shannon entropy ($H \ge 3.3$ across `30–4096` chars of `[A-Za-z0-9_-]`) for generic high-entropy credentials.
3. **Configurable Sensitivity & Observation Mode**:
   - `mode="enforce"`: Actively masks entities matched by enabled built-in and custom rules, escapes pre-existing `[TYPE_N]` literals (`[LITERAL_TOKEN_N]`), and supports single-pass restitution.
   - `mode="observe"`: Dry-run staging mode that leaves text unchanged (so callers must treat text returned in `observe` mode as raw plaintext) and logs secret-free hashed advisories (`entity_type`, character length, 8-hex-char salted SHA-256 prefix) capped at `100` per receipt.
4. **Ephemeral Vault Safety & Zero Disk Serialization**: Volatile RAM storage partitioned per `trace_id` with monotonic sliding TTL cleanup (default: `1800` seconds), locked expiry-before-read/refresh checks, and detached `VaultEntry` audit copies. ZeroLeak never serializes vault mappings to disk (`--test` also hides raw plaintext and mappings by default unless `--unsafe-show-plaintext` is passed for synthetic local diagnostics); operators remain responsible for host swap encryption, core dumps, and downstream application logging.
5. **Organization-Specific Custom Entity Rules**: Extensible `CustomEntityRule` engine allowing enterprises to define custom rules with algorithmic validators, per-rule entropy thresholds, declarative JSON packs, and fail-fast environment auto-discovery (`ZEROLEAK_CUSTOM_RULES_PATH`).
6. **High-Density Table Scaling & Bounded Inputs/Capacity**: Sweep-line interval union merging processes 1,000-row / 3,000-entity tables in `24.85 ms` (`p50`), while input bounds (`_MAX_SCAN_CHARS = 2,000,000`, `_MAX_UNMASK_CHARS = 4,000,000`, object node/char limits, `1 MiB` rule pack cap -> `ZeroLeakInputLimitExceeded`) and `ZEROLEAK_MAX_ENTRIES` (default `50,000` -> `ZeroLeakCapacityExceeded`) bound RAM consumption.
7. **Fourfold Spillover Protection**: Enforces caller-bound `trace_id` isolation (plus optional `ZEROLEAK_SESSION_NONCE_TOKENS=1` unguessable per-session tokens and trusted `trace_context` binding for `@protect_tool`), per-vault 256-bit cryptographic salting + retired counter watermarks across evictions, zero vault disk persistence, and prompt-injection defanging on both string values and dictionary keys.

### Known Security Boundaries & Practical Mitigations

> **`ZLK-SEC-15` — Zero-Width & Compatibility Unicode Evasion (Verified Boundary):** Inserting invisible Unicode format characters (Unicode category `Cf`, such as zero-width space `U+200B`, joiners `U+200C`/`U+200D`, or BOM `U+FEFF` inside `"123-\u200b45-6789"`) or fullwidth digits (`"１２３-４５-６７８９"`) breaks ASCII regex token boundaries and evades raw `mask()` calls unless untrusted text is pre-normalized.

* **Why ZeroLeak Does Not Mutate Inputs by Default (Intentional Trade-Off):** `ZeroLeak.mask()` preserves exact bytes/characters so **lossless restitution** (`engine.unmask(engine.mask(x)) == x`) holds on arbitrary source code, YAML, and rich text without silently corrupting formatting.
* **Mitigation on Untrusted Ingress:** Normalize external/untrusted user prompts, uploaded documents, and RAG chunks before calling `mask()` using Python's stdlib `unicodedata` (`NFKC` folding + stripping `Cf` invisible format characters):

```python
import unicodedata
from zeroleak import ZeroLeak

def normalize_untrusted_text(text: str) -> str:
    """Fold compatibility glyphs (NFKC) and strip invisible Unicode format chars (Cf)."""
    return "".join(ch for ch in unicodedata.normalize("NFKC", text) if unicodedata.category(ch) != "Cf")

engine = ZeroLeak()
evasive_ssn = "SSN: 123-\u200b45-6789"
safe_masked = engine.mask(normalize_untrusted_text(evasive_ssn), trace_id="ingress_01")
assert safe_masked == "SSN: [SSN_1]"
```

* **Defense-in-Depth Companions:** Use `sanitize_tool_output()` on untrusted tool return values (already strips zero-width vectors, ANSI escapes, and markdown exfiltration links) and enable `ZEROLEAK_SESSION_NONCE_TOKENS=1` (unguessable surrogate suffixes) across untrusted channels.

See [USAGE.md §2.6](USAGE.md#26-known-security-boundary-invisible-unicode-evasion-zlk-sec-15--pre-normalization) for the full runnable ingress guide and trade-off table.

---

## 4. Multi-Language Implementations (Python & Rust)

ZeroLeak is provided in both a zero-dependency Python standard library edition and a native Rust core:

| Implementation | Location | Dependencies | Measured Latency ($p_{50}$) | Throughput | Use Case |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **`zeroleak-py`** | `zeroleak-py/zeroleak.py` | Pure Python stdlib (0 deps) | **46.5 µs** *(Small 137 B)* | **~21,486 req/s** | Agent loops, Python gateways, zero-install deployment |
| **`zeroleak-rs`** | `zeroleak-rs/` | Rust stdlib + `regex`, `serde`, `serde_json`, `sha2`, `rand` | *Build locally via `cargo build --release`* | *Run local binary* | High-throughput reverse proxies, edge sidecars, Rust runtimes |

### Building and Running the Rust Core
```bash
# Build release binary (requires Rust/Cargo toolchain)
cd zeroleak-rs && cargo build --release

# Run interactive masking verification (plaintext redacted by default)
./target/release/zeroleak --test 'Contact John at john@acme.com with API key sk-live-982138402100000000000000'

# Inspect active detectors & allowlist
./target/release/zeroleak --list-entities
```

---

## 5. Quick-Test & Verification

```bash
# Developer Quick-Test (pass --unsafe-show-plaintext only for synthetic local checks)
python3 zeroleak-py/zeroleak.py --test 'Contact John at john@acme.com with key sk-live-982138402100000000000000'

# Run automated production grader, security audit, and unit suites
./scripts/zeroleak-check --audit

# Run standalone high-concurrency & ReDoS/surrogate-exploit suite
python3 benchmarks/stress_and_security.py
```

Verified across both **Apple Silicon (`macOS arm64`)** and **Colab `Linux x86_64` (`Python 3.13.16`)**:
- **`macOS arm64`:** [STRESS_AND_SECURITY_REPORT.md](benchmarks/STRESS_AND_SECURITY_REPORT.md) / [stress_security_receipt.json](benchmarks/stress_security_receipt.json) — `14/15` blocked (`1` documented U+200B boundary, `0` fails); `15,868.1 sessions/s` across `32` threads, `5,000`-row lossless mask/unmask (`90.79 ms` + `6.1 ms`).
- **`Linux x86_64`:** [LINUX_X86_64_STRESS_REPORT.md](benchmarks/LINUX_X86_64_STRESS_REPORT.md) / [linux_x86_64_receipt.json](benchmarks/linux_x86_64_receipt.json) — `14/15` blocked (`1` documented U+200B boundary, `0` fails); `4,656.9 sessions/s` across `32` threads, `5,000`-row lossless mask/unmask (`203.79 ms` + `14.17 ms`).

See [USAGE.md](USAGE.md) for developer integration guides and [SPECIFICATION.md](SPECIFICATION.md) for protocol and state-machine specifications.

---

## 6. License

Dual-licensed under either of:
- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository shall be dual-licensed as above, without any additional terms or conditions.

Designed and maintained by J.C. Van Ocker / CreativeUnCommons.

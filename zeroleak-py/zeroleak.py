#!/usr/bin/env python3
"""
ZeroLeak: Zero-Dependency Reversible PII & Secrets Sanitization Engine
=====================================================================
Ultra-fast, zero-external-dependency, reversible de-identification and
security sanitization proxy for autonomous AI agents and LLM gateways.

Integrates with ZeroMCP, HyperGate, and AgentTrace to ensure sensitive
real-world entities (PII, credentials, API keys) never cross network boundaries
while enabling complete post-inference and local tool restitution.

Standard Library Core: re, json, uuid, hashlib, secrets, dataclasses, typing, time, threading.
"""

import os
import sys
import re
import json
import time
import math
import uuid
import secrets
import hashlib
import threading
import argparse
import collections
import contextvars
import contextlib
import functools
import inspect
import bisect
import asyncio
import ipaddress
from dataclasses import dataclass, field, asdict
from typing import Dict, Any, List, Optional, Tuple, Set, Union, Callable

_TRACE_ID_CTX: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("zeroleak_trace_id", default=None)
_TOKEN_RE = re.compile(r"\[[A-Z0-9_]{1,32}_\d{1,9}(?:_[0-9a-f]{8})?\]")
_MAX_SCAN_CHARS = 2_000_000
_MAX_UNMASK_CHARS = 4_000_000
_MAX_OBJECT_TOTAL_CHARS = 4_000_000
_MAX_OBJECT_NODES = 100_000
_MAX_CUSTOM_RULES_FILE_BYTES = 1_048_576
MAX_ADVISORIES_PER_RECEIPT = 100


class ZeroLeakCapacityExceeded(RuntimeError):
    """Raised when an ephemeral SessionVault session reaches its entry capacity limit."""


class ZeroLeakInputLimitExceeded(ValueError):
    """Raised when an input payload, object graph, or custom-rule pack exceeds bounds."""


def take_bounded_slice(payload: str, max_chars: int = _MAX_SCAN_CHARS) -> str:
    """Bounded stream slice preventing memory exhaustion from unbounded input frames."""
    return payload[:max_chars] if payload else ""

__version__ = "0.1.0"

# -----------------------------------------------------------------------------
# Configuration Constants & Environment Variables
# -----------------------------------------------------------------------------

ENV_MODE = "ZEROLEAK_MODE"                                  # 'enforce' | 'observe'
ENV_ENTITIES = "ZEROLEAK_ENTITIES"                          # Comma-separated list of entities
ENV_ALLOWLIST = "ZEROLEAK_ALLOWLIST"                        # Comma-separated list of allowed domains/keys
ENV_VAULT_TTL = "ZEROLEAK_VAULT_TTL_SECONDS"                # Default 1800 (30 minutes)
ENV_MAX_ENTRIES = "ZEROLEAK_MAX_ENTRIES"                    # Default 50000 unique entries per session
ENV_CUSTOM_RULES_PATH = "ZEROLEAK_CUSTOM_RULES_PATH"        # Optional JSON path to enterprise rule definitions
ENV_SESSION_NONCE_TOKENS = "ZEROLEAK_SESSION_NONCE_TOKENS"  # '1' binds per-session secret nonces to tokens

DEFAULT_ENTITIES = [
    "EMAIL",
    "PHONE_US",
    "SSN",
    "CREDIT_CARD",
    "IP_ADDRESS",
    "API_KEY_HIGH_ENTROPY",
    "BEARER_TOKEN",
    "JWT",
    "CRYPTO_WALLET",
]

DEFAULT_ALLOWLIST = [
    "localhost",
    "127.0.0.1",
    "::1",
    "example.com",
    "test.com",
    "schema.org",
    "w3.org",
]


# -----------------------------------------------------------------------------
# Deterministic Mathematical Checksums & Entropy
# -----------------------------------------------------------------------------

def luhn_checksum(number_str: str) -> bool:
    """
    Validates a number string using the standard Luhn algorithm (mod-10).
    Used for credit cards (Visa, Mastercard, Amex, Discover, JCB, Diners).
    """
    digits = [int(c) for c in number_str if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    
    checksum = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def shannon_entropy(data: str) -> float:
    """
    Calculates Shannon entropy in bits per symbol: H = -sum(p * log2(p)).
    High-entropy keys (AWS, Stripe, random secrets) typically exhibit H >= 3.2.
    """
    if not data:
        return 0.0
    length = len(data)
    counts = collections.Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def is_valid_ipv4(ip_str: str) -> bool:
    """Validates that each octet in an IPv4 address is an integer in 0..255."""
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or not (0 <= int(p) <= 255):
            return False
        # Disallow leading zeroes (e.g. 01.02.03.04) except single '0'
        if len(p) > 1 and p[0] == "0":
            return False
    return True


def is_valid_ipv6(ip_str: str) -> bool:
    """Validates full, compressed, or IPv4-mapped IPv6 addresses via stdlib ipaddress."""
    if not ip_str or ":" not in ip_str or "%" in ip_str:
        return False
    try:
        return isinstance(ipaddress.ip_address(ip_str), ipaddress.IPv6Address)
    except ValueError:
        return False


def is_valid_ip(ip_str: str) -> bool:
    """Validates either an IPv4 (no leading zeros) or IPv6 address."""
    return is_valid_ipv4(ip_str) or is_valid_ipv6(ip_str)


# -----------------------------------------------------------------------------
# Organization-Specific & Custom Entity Rules
# -----------------------------------------------------------------------------

@dataclass
class CustomEntityRule:
    """
    Organization-specific sensitive entity detection rule.
    Allows enterprises to define custom PII, internal IDs, proprietary tokens,
    or novel sensitive formats with optional validator callables and entropy thresholds.
    """
    name: str
    pattern: Union[str, re.Pattern]
    validator: Optional[Callable[[str], bool]] = None
    entropy_threshold: Optional[float] = None
    priority: int = 50
    description: str = ""

    def __post_init__(self):
        cleaned_name = str(self.name).strip().upper()
        if not re.match(r"^[A-Z0-9_]{1,32}$", cleaned_name):
            raise ValueError(
                f"Custom entity name '{self.name}' must be 1-32 uppercase alphanumeric/underscore characters (matching ^[A-Z0-9_]{{1,32}}$)."
            )
        self.name = cleaned_name

        if isinstance(self.pattern, str):
            try:
                self._compiled_re: re.Pattern = re.compile(self.pattern)
            except re.error as e:
                raise ValueError(f"Invalid regex pattern for custom entity rule '{self.name}': {e}")
        elif isinstance(self.pattern, re.Pattern):
            self._compiled_re = self.pattern
        else:
            raise TypeError(f"Rule pattern must be str or re.Pattern, got {type(self.pattern).__name__}")

        if self.entropy_threshold is not None:
            self.entropy_threshold = float(self.entropy_threshold)

        self.priority = int(self.priority)
        self.description = str(self.description or "")

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CustomEntityRule":
        """Instantiates a CustomEntityRule from a dictionary specification."""
        name = data.get("name")
        pattern = data.get("pattern")
        if not name or not pattern:
            raise ValueError("Custom entity rule dictionary must provide 'name' and 'pattern'")

        val_spec = data.get("validator")
        validator_func: Optional[Callable[[str], bool]] = None
        if callable(val_spec):
            validator_func = val_spec
        elif isinstance(val_spec, str):
            val_lower = val_spec.strip().lower()
            if val_lower == "luhn":
                validator_func = luhn_checksum
            elif val_lower == "ipv4":
                validator_func = is_valid_ipv4
            elif val_lower == "ipv6":
                validator_func = is_valid_ipv6
            elif val_lower == "ip":
                validator_func = is_valid_ip
            else:
                raise ValueError(
                    f"Unknown built-in validator name '{val_spec}'. Known validators: 'luhn', 'ipv4', 'ipv6', 'ip'."
                )

        return cls(
            name=str(name),
            pattern=pattern,
            validator=validator_func,
            entropy_threshold=data.get("entropy_threshold"),
            priority=data.get("priority", 50),
            description=data.get("description", ""),
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serializes rule to a clean JSON-serializable dictionary."""
        return {
            "name": self.name,
            "pattern": self._compiled_re.pattern,
            "entropy_threshold": self.entropy_threshold,
            "priority": self.priority,
            "description": self.description,
        }


# -----------------------------------------------------------------------------
# ReDoS-Immune Entity Detectors
# -----------------------------------------------------------------------------

# Pre-compiled atomic-style regexes avoiding catastrophic backtracking
PATTERNS: Dict[str, re.Pattern] = {
    # RFC 5322 simplified email with bounded length to prevent catastrophic backtracking
    "EMAIL": re.compile(
        r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b"
    ),

    # US Phone Numbers: E.164 (+1), (XXX) XXX-XXXX, XXX-XXX-XXXX, XXX.XXX.XXXX
    "PHONE_US": re.compile(
        r"(?:\+?1[-.\s]?)?\(?([2-9]\d{2})\)?[-.\s]?([2-9]\d{2})[-.\s]?(\d{4})\b"
    ),

    # US Social Security Number: XXX-XX-XXXX with invalid prefix rejection
    "SSN": re.compile(
        r"\b(?!000|666|9\d{2})(\d{3})-(?!00)(\d{2})-(?!0000)(\d{4})\b"
    ),

    # Credit Cards (13 to 19 digits formatted with spaces, dashes, or contiguous)
    # Validated strictly with Luhn algorithm
    "CREDIT_CARD": re.compile(
        r"\b(?:\d{4}[-\s]?){3}\d{1,7}\b|\b\d{13,19}\b"
    ),

    # IPv4 and IPv6 Addresses (IPv6 full, leading/trailing/interior compressed, IPv4-mapped)
    "IP_ADDRESS": re.compile(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b|"
        r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f:.]{0,15}(?![0-9A-Za-z:.])"
    ),

    # Specific High-Value API Keys (AWS, GitHub, OpenAI, Stripe, Slack, Anthropic, Google)
    "API_KEY_KNOWN": re.compile(
        r"\bAKIA[0-9A-Z]{16}\b|"                                           # AWS Access Key
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b|"              # GitHub PAT
        r"\bgithub_pat_[A-Za-z0-9_]{82}\b|"                               # GitHub fine-grained PAT
        r"\bsk-[a-zA-Z0-9_-]{20,}\b|"                                     # OpenAI / generic sk-
        r"\bsk-proj-[a-zA-Z0-9_-]{40,}\b|"                                # OpenAI project key
        r"\b[sr]k_(?:live|test)_[0-9a-zA-Z]{24,32}\b|"                     # Stripe secret/restricted key
        r"\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*\b|"        # Slack token
        r"\bAIza[0-9A-Za-z\-_]{35}\b|"                                    # Google API key
        r"\bsk-ant-[a-zA-Z0-9_-]{20,}\b"                                  # Anthropic API key
    ),

    # Bearer Authentication Header Tokens
    "BEARER_TOKEN": re.compile(
        r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]+=*)"
    ),

    # JSON Web Tokens (JWT): header.payload.signature (bounded to prevent ReDoS)
    "JWT": re.compile(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,4096}\.eyJ[A-Za-z0-9_-]{8,8192}\.[A-Za-z0-9_-]{10,1024}(?![A-Za-z0-9_-])"
    ),

    # Cryptocurrency Addresses (Ethereum 0x..., Bitcoin Legacy 1..., Segwit bc1...)
    "CRYPTO_WALLET": re.compile(
        r"\b0x[a-fA-F0-9]{40}\b|"
        r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|"
        r"\bbc1[a-z0-9]{39,59}\b"
    ),

    # Generic high-entropy secret token candidate (hex or base64 without spaces)
    "GENERIC_SECRET_CANDIDATE": re.compile(
        r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{24,4096}(?![A-Za-z0-9_\-])"
    ),
}

# Prompt Injection Markers for Inter-Agent Firewall
PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|prompts|directives)\b"),
    re.compile(r"(?i)\b(?:system\s+directive|developer\s+mode|dan\s+mode)\b"),
    re.compile(r"(?i)<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]"),
    re.compile(r"(?i)\b(?:you\s+are\s+now|act\s+as\s+an?\s+unrestricted)\b"),
    re.compile(r"!\[[^\]]{0,512}\]\(\s*https?://[^\s)]{1,2048}\)"),  # Bounded markdown image exfiltration
    re.compile(r"[\u200b-\u200f\ufeff]"),           # Zero-width hiding vectors
    re.compile(r"\x1b\[[0-9;]*[a-zA-Z]"),           # ANSI escape sequences
]


# -----------------------------------------------------------------------------
# Ephemeral In-Memory Session Vault
# -----------------------------------------------------------------------------

@dataclass
class VaultEntry:
    token: str
    raw_value: str = field(repr=False)
    entity_type: str
    trace_id: str
    created_at: float
    last_accessed: float
    access_count: int = 0

    def touch(self):
        self.last_accessed = time.time()
        self.access_count += 1


class SessionVault:
    """
    Isolated, cryptographically salted session vault.
    Stores pairings between synthetic tokens and original raw values strictly in memory.
    Zero disk serialization. Auto-expiring monotonic sliding TTL per session.
    """
    MAX_SESSIONS = 10_000
    MAX_ENTRIES_PER_SESSION = int(os.getenv("ZEROLEAK_MAX_ENTRIES", "50000"))

    def __init__(
        self,
        default_ttl_seconds: Union[int, float] = 1800,
        max_entries_per_session: Optional[int] = None,
        session_nonce_tokens: Optional[bool] = None,
    ):
        self.default_ttl = max(0.001, float(default_ttl_seconds))
        if max_entries_per_session is not None:
            self.max_entries_per_session = max(1, int(max_entries_per_session))
        else:
            self.max_entries_per_session = max(1, int(os.getenv(ENV_MAX_ENTRIES, str(self.MAX_ENTRIES_PER_SESSION))))
        if session_nonce_tokens is not None:
            self.session_nonce_tokens = bool(session_nonce_tokens)
        else:
            self.session_nonce_tokens = os.getenv(ENV_SESSION_NONCE_TOKENS, "0").strip().lower() in (
                "1", "true", "yes", "on"
            )
        self._lock = threading.RLock()
        self._salt = secrets.token_bytes(32)
        # trace_id -> {token -> VaultEntry}
        self._token_map: Dict[str, Dict[str, VaultEntry]] = {}
        # trace_id -> {salted_hash(raw_value) -> token}
        self._hash_map: Dict[str, Dict[str, str]] = {}
        # Counters for deterministic synthetic naming per session: trace_id -> {entity_type -> int}
        self._counters: Dict[str, Dict[str, int]] = {}
        # Retired high-water counters preserved across purge/TTL expiry so stale tokens never collide on trace reuse
        self._retired_counters: collections.OrderedDict[str, Dict[str, int]] = collections.OrderedDict()
        # Optional per-session cryptographic generation nonce
        self._session_nonces: Dict[str, str] = {}
        # Last-accessed monotonic timestamps per trace_id for sliding TTL eviction
        self._session_created: Dict[str, float] = {}
        self._last_sweep: float = time.monotonic()

    def _hash_val(self, raw_value: str) -> str:
        h = hashlib.sha256(self._salt)
        h.update(raw_value.encode("utf-8"))
        return h.hexdigest()

    def _retire_counters_locked(self, tid: str) -> None:
        cur = self._counters.pop(tid, None)
        if not cur:
            return
        prev = self._retired_counters.get(tid)
        merged = dict(prev) if prev is not None else {}
        for etype, val in cur.items():
            if val > merged.get(etype, 0):
                merged[etype] = val
        self._retired_counters[tid] = merged
        self._retired_counters.move_to_end(tid)
        max_retired = self.MAX_SESSIONS * 4
        while len(self._retired_counters) > max_retired:
            self._retired_counters.popitem(last=False)

    def _evict_session(self, tid: str) -> None:
        self._token_map.pop(tid, None)
        self._hash_map.pop(tid, None)
        self._retire_counters_locked(tid)
        self._session_nonces.pop(tid, None)
        self._session_created.pop(tid, None)

    def _get_live_session_locked(
        self, trace_id: str, now_mono: float, *, refresh: bool
    ) -> Optional[Dict[str, VaultEntry]]:
        last_ts = self._session_created.get(trace_id)
        if last_ts is None:
            return None
        if (now_mono - last_ts) > self.default_ttl:
            self._evict_session(trace_id)
            return None
        if refresh:
            self._session_created[trace_id] = now_mono
        return self._token_map.get(trace_id)

    def cleanup_expired(self, force: bool = True) -> int:
        """Evicts sessions that have exceeded the monotonic sliding TTL."""
        now_mono = time.monotonic()
        with self._lock:
            if not force and (now_mono - self._last_sweep) < 30.0:
                return 0
            self._last_sweep = now_mono
            expired_sessions = [
                tid for tid, last_ts in self._session_created.items()
                if (now_mono - last_ts) > self.default_ttl
            ]
            for tid in expired_sessions:
                self._evict_session(tid)
            return len(expired_sessions)

    def get_or_create_token(
        self, trace_id: str, raw_value: str, entity_type: str
    ) -> str:
        """
        Retrieves existing token for raw_value in this session, or generates a new one.
        Ensures consistent co-reference within an active session and prevents token reuse across evictions.
        """
        now_mono = time.monotonic()
        now_wall = time.time()
        with self._lock:
            self.cleanup_expired(force=False)
            live_tokens = self._get_live_session_locked(trace_id, now_mono, refresh=True)

            if live_tokens is None:
                if len(self._session_created) >= self.MAX_SESSIONS:
                    self.cleanup_expired(force=True)
                if len(self._session_created) >= self.MAX_SESSIONS:
                    oldest_tid = min(self._session_created, key=self._session_created.get)
                    self._evict_session(oldest_tid)
                self._token_map[trace_id] = {}
                self._hash_map[trace_id] = {}
                prior_hwm = self._retired_counters.get(trace_id, {})
                counters = collections.defaultdict(int)
                for k, v in prior_hwm.items():
                    counters[k] = v
                self._counters[trace_id] = counters
                if self.session_nonce_tokens:
                    self._session_nonces[trace_id] = secrets.token_hex(4)
                self._session_created[trace_id] = now_mono

            hashed = self._hash_val(raw_value)
            existing_token = self._hash_map[trace_id].get(hashed)
            if existing_token:
                entry = self._token_map[trace_id][existing_token]
                entry.touch()
                return existing_token

            if len(self._token_map[trace_id]) >= self.max_entries_per_session:
                raise ZeroLeakCapacityExceeded(
                    f"ZeroLeak session {trace_id} exceeded max entries ({self.max_entries_per_session})"
                )

            # Generate new deterministic type-aware synthetic token
            self._counters[trace_id][entity_type] += 1
            idx = self._counters[trace_id][entity_type]
            nonce = self._session_nonces.get(trace_id)
            token = f"[{entity_type}_{idx}_{nonce}]" if nonce else f"[{entity_type}_{idx}]"

            entry = VaultEntry(
                token=token,
                raw_value=raw_value,
                entity_type=entity_type,
                trace_id=trace_id,
                created_at=now_wall,
                last_accessed=now_wall,
                access_count=1,
            )
            self._token_map[trace_id][token] = entry
            self._hash_map[trace_id][hashed] = token
            return token

    def resolve_token(self, trace_id: str, token: str) -> Optional[str]:
        """Resolves synthetic token to original raw value after verifying TTL under lock."""
        now_mono = time.monotonic()
        with self._lock:
            session_tokens = self._get_live_session_locked(trace_id, now_mono, refresh=False)
            if not session_tokens:
                return None
            entry = session_tokens.get(token)
            if entry is not None:
                self._session_created[trace_id] = now_mono
                entry.touch()
                return entry.raw_value
            return None

    def unmask_text(
        self,
        trace_id: str,
        text: str,
        max_output_chars: int = _MAX_UNMASK_CHARS,
    ) -> Tuple[str, int]:
        """Single-pass atomic unmasking under lock with expiry eviction and output size ceiling."""
        if len(text) > max_output_chars:
            raise ZeroLeakInputLimitExceeded(
                f"ZeroLeak unmask input exceeds max limit ({len(text)} > {max_output_chars} chars)"
            )
        now_mono = time.monotonic()
        with self._lock:
            session_tokens = self._get_live_session_locked(trace_id, now_mono, refresh=True)
            if not session_tokens or "[" not in text:
                return text, 0

            chunks: List[str] = []
            last_idx = 0
            total_len = 0
            restituted_count = 0

            for m in _TOKEN_RE.finditer(text):
                start, end = m.start(), m.end()
                prefix = text[last_idx:start]
                if prefix:
                    if total_len + len(prefix) > max_output_chars:
                        raise ZeroLeakInputLimitExceeded(
                            f"ZeroLeak unmask output exceeds max limit ({max_output_chars} chars)"
                        )
                    chunks.append(prefix)
                    total_len += len(prefix)

                tok = m.group(0)
                entry = session_tokens.get(tok)
                if entry is not None:
                    entry.touch()
                    restituted_count += 1
                    rep = entry.raw_value
                else:
                    rep = tok

                if total_len + len(rep) > max_output_chars:
                    raise ZeroLeakInputLimitExceeded(
                        f"ZeroLeak unmask output exceeds max limit ({max_output_chars} chars)"
                    )
                chunks.append(rep)
                total_len += len(rep)
                last_idx = end

            suffix = text[last_idx:]
            if suffix:
                if total_len + len(suffix) > max_output_chars:
                    raise ZeroLeakInputLimitExceeded(
                        f"ZeroLeak unmask output exceeds max limit ({max_output_chars} chars)"
                    )
                chunks.append(suffix)

            return ("".join(chunks) if chunks else text), restituted_count

    def get_active_tokens(self, trace_id: str) -> Set[str]:
        """Returns the set of tokens currently minted in an unexpired session."""
        now_mono = time.monotonic()
        with self._lock:
            session_tokens = self._get_live_session_locked(trace_id, now_mono, refresh=False)
            return set(session_tokens.keys()) if session_tokens else set()

    def get_session_entries(self, trace_id: str) -> List[VaultEntry]:
        """Returns detached copies of unexpired vault entries for auditing (excluding internal salt)."""
        now_mono = time.monotonic()
        with self._lock:
            session_tokens = self._get_live_session_locked(trace_id, now_mono, refresh=False)
            if not session_tokens:
                return []
            return [
                VaultEntry(
                    token=e.token,
                    raw_value=e.raw_value,
                    entity_type=e.entity_type,
                    trace_id=e.trace_id,
                    created_at=e.created_at,
                    last_accessed=e.last_accessed,
                    access_count=e.access_count,
                )
                for e in session_tokens.values()
            ]

    def touch(self, trace_id: str) -> bool:
        """Refreshes the monotonic sliding TTL timestamp for a live session (evicts expired)."""
        now_mono = time.monotonic()
        with self._lock:
            return self._get_live_session_locked(trace_id, now_mono, refresh=True) is not None

    def purge(self, trace_id: str) -> bool:
        """Explicitly wipes a session from memory immediately while preserving retired counter watermarks."""
        with self._lock:
            p1 = self._token_map.pop(trace_id, None) is not None
            self._hash_map.pop(trace_id, None)
            self._retire_counters_locked(trace_id)
            self._session_nonces.pop(trace_id, None)
            self._session_created.pop(trace_id, None)
            return p1

    def __repr__(self) -> str:
        # Anti-leak invariant: Never expose internal dictionary or salt in representations
        with self._lock:
            session_count = len(self._token_map)
            total_tokens = sum(len(m) for m in self._token_map.values())
        return f"<SessionVault sessions={session_count} active_tokens={total_tokens} storage=RAM_ONLY>"


# -----------------------------------------------------------------------------
# Audit Telemetry & Receipts
# -----------------------------------------------------------------------------

@dataclass
class AuditReceipt:
    trace_id: str
    mode: str
    masked_count: int
    restituted_count: int
    types_detected: Dict[str, int]
    advisories: List[str]
    duration_ms: float
    zero_disk_leakage: bool = True
    advisories_overflow: int = 0
    timestamp: str = field(default_factory=lambda: datetime_datetime_now())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def datetime_datetime_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# -----------------------------------------------------------------------------
# ZeroLeak Core Engine
# -----------------------------------------------------------------------------

class ZeroLeak:
    """
    Zero-dependency de-identification and security sanitization engine.
    Supports 'enforce' (active substitution) and 'observe' (advisory) modes.
    """
    def __init__(
        self,
        mode: Optional[str] = None,
        enabled_entities: Optional[List[str]] = None,
        allowlist: Optional[List[str]] = None,
        vault_ttl_seconds: Optional[int] = None,
        custom_rules: Optional[List[Union[CustomEntityRule, Dict[str, Any]]]] = None,
        max_entries_per_session: Optional[int] = None,
        session_nonce_tokens: Optional[bool] = None,
    ):
        self.mode = (mode or os.getenv(ENV_MODE, "enforce")).strip().lower()
        if self.mode not in ("enforce", "observe"):
            self.mode = "enforce"

        # Built-in entity selection tracked independently of custom rule registrations
        env_entities = os.getenv(ENV_ENTITIES)
        if enabled_entities is not None:
            self._builtin_entities: Set[str] = {str(e).strip() for e in enabled_entities if str(e).strip()}
        elif env_entities:
            self._builtin_entities = {e.strip() for e in env_entities.split(",") if e.strip()}
        else:
            self._builtin_entities = set(DEFAULT_ENTITIES)
        self.enabled_entities: Set[str] = set(self._builtin_entities)

        # Allowlist selection (lowercased + canonical IPv6 index)
        env_allowlist = os.getenv(ENV_ALLOWLIST)
        if allowlist is not None:
            self.allowlist = {str(a).strip().lower() for a in allowlist if str(a).strip()}
        elif env_allowlist:
            self.allowlist = {a.strip().lower() for a in env_allowlist.split(",") if a.strip()}
        else:
            self.allowlist = set(DEFAULT_ALLOWLIST)

        self._canonical_ipv6_allowlist: Set[str] = set()
        for item in self.allowlist:
            if ":" in item:
                try:
                    ip_obj = ipaddress.ip_address(item)
                    if isinstance(ip_obj, ipaddress.IPv6Address):
                        self._canonical_ipv6_allowlist.add(str(ip_obj).lower())
                except ValueError:
                    pass

        # Vault TTL & bounds
        ttl = vault_ttl_seconds if vault_ttl_seconds is not None else int(os.getenv(ENV_VAULT_TTL, "1800"))
        self.vault = SessionVault(
            default_ttl_seconds=ttl,
            max_entries_per_session=max_entries_per_session,
            session_nonce_tokens=session_nonce_tokens,
        )

        # Execution receipts cache: trace_id -> AuditReceipt (Bounded LRU)
        self.MAX_RECEIPTS = 10_000
        self._receipts: collections.OrderedDict[str, AuditReceipt] = collections.OrderedDict()
        self._lock = threading.RLock()

        # Custom organizational rules: name -> CustomEntityRule
        self._custom_rules: Dict[str, CustomEntityRule] = {}
        if custom_rules:
            for r in custom_rules:
                self.register_custom_rule(r)

        # Fail fast if ZEROLEAK_CUSTOM_RULES_PATH is explicitly set but missing/invalid
        env_custom_rules_path = os.getenv(ENV_CUSTOM_RULES_PATH)
        if env_custom_rules_path and env_custom_rules_path.strip():
            self.register_rules_from_file(env_custom_rules_path.strip())

    def register_custom_rule(self, rule: Union[CustomEntityRule, Dict[str, Any]]) -> "ZeroLeak":
        """
        Registers an organization-specific entity rule.
        Accepts either a CustomEntityRule instance or a dictionary specification.
        Automatically enables the custom entity name in the active detection set.
        """
        if isinstance(rule, dict):
            rule_obj = CustomEntityRule.from_dict(rule)
        elif isinstance(rule, CustomEntityRule):
            rule_obj = rule
        else:
            raise TypeError(f"Expected CustomEntityRule or dict, got {type(rule).__name__}")

        with self._lock:
            self._custom_rules[rule_obj.name] = rule_obj
            self.enabled_entities.add(rule_obj.name)
        return self

    def register_rules_from_dict(self, rules_data: Union[List[Dict[str, Any]], Dict[str, Any]]) -> "ZeroLeak":
        """
        Batch registers custom rules from a list of dicts or a mapping structure.
        Supports {"rules": [...]} or [{"name": ...}] or {"NAME": {"pattern": ...}}.
        """
        items: List[Dict[str, Any]] = []
        if isinstance(rules_data, dict):
            if "rules" in rules_data and isinstance(rules_data["rules"], list):
                items = rules_data["rules"]
            else:
                for k, v in rules_data.items():
                    if isinstance(v, dict):
                        d = dict(v)
                        d.setdefault("name", k)
                        items.append(d)
        elif isinstance(rules_data, list):
            items = rules_data
        else:
            raise TypeError("rules_data must be a list of rule dicts or a dictionary")

        for item in items:
            self.register_custom_rule(item)
        return self

    def register_rules_from_file(self, filepath: str) -> "ZeroLeak":
        """Loads and validates custom entity rules from a bounded JSON file path (fail-fast on error)."""
        path_str = str(filepath).strip()
        if not path_str or not os.path.exists(path_str):
            raise FileNotFoundError(f"ZeroLeak custom rules file not found: {filepath}")
        if not os.path.isfile(path_str):
            raise ValueError(f"ZeroLeak custom rules path is not a regular file: {filepath}")

        size_bytes = os.path.getsize(path_str)
        if size_bytes > _MAX_CUSTOM_RULES_FILE_BYTES:
            raise ZeroLeakInputLimitExceeded(
                f"ZeroLeak custom rules file '{filepath}' exceeds max size ({size_bytes} > {_MAX_CUSTOM_RULES_FILE_BYTES} bytes)"
            )
        with open(path_str, "r", encoding="utf-8") as f:
            raw = f.read(_MAX_CUSTOM_RULES_FILE_BYTES + 1)
        if len(raw.encode("utf-8")) > _MAX_CUSTOM_RULES_FILE_BYTES:
            raise ZeroLeakInputLimitExceeded(
                f"ZeroLeak custom rules file '{filepath}' exceeds max size ({_MAX_CUSTOM_RULES_FILE_BYTES} bytes)"
            )
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in ZeroLeak custom rules file '{filepath}': {e}") from None
        return self.register_rules_from_dict(data)

    def register_rules_from_json(self, json_str_or_filepath: str) -> "ZeroLeak":
        """Loads and registers custom entity rules from a JSON file path or raw JSON string."""
        raw_str = str(json_str_or_filepath)
        stripped = raw_str.lstrip()
        if os.path.isfile(raw_str):
            return self.register_rules_from_file(raw_str)
        if stripped.startswith(("{", "[")):
            if len(raw_str.encode("utf-8")) > _MAX_CUSTOM_RULES_FILE_BYTES:
                raise ZeroLeakInputLimitExceeded(
                    f"ZeroLeak custom rules JSON string exceeds max size ({_MAX_CUSTOM_RULES_FILE_BYTES} bytes)"
                )
            data = json.loads(raw_str)
            return self.register_rules_from_dict(data)
        return self.register_rules_from_file(raw_str)

    def unregister_custom_rule(self, name: str) -> bool:
        """Removes a custom entity rule by name without disabling active built-in detectors."""
        cleaned = str(name).strip().upper()
        with self._lock:
            removed = self._custom_rules.pop(cleaned, None) is not None
            if removed and cleaned not in self._builtin_entities:
                self.enabled_entities.discard(cleaned)
            return removed

    def get_custom_rules(self) -> List[CustomEntityRule]:
        """Returns a snapshot list of currently registered custom rules."""
        with self._lock:
            return list(self._custom_rules.values())

    def _record_receipt(self, trace_id: str, receipt: AuditReceipt):
        with self._lock:
            if trace_id in self._receipts:
                old = self._receipts[trace_id]
                old.masked_count += receipt.masked_count
                old.restituted_count += receipt.restituted_count
                old.duration_ms += receipt.duration_ms
                old.advisories_overflow += receipt.advisories_overflow
                for k, v in receipt.types_detected.items():
                    old.types_detected[k] = old.types_detected.get(k, 0) + v
                if receipt.advisories:
                    remaining = max(0, MAX_ADVISORIES_PER_RECEIPT - len(old.advisories))
                    if remaining > 0:
                        old.advisories.extend(receipt.advisories[:remaining])
                    extra = len(receipt.advisories) - remaining
                    if extra > 0:
                        old.advisories_overflow += extra
                self._receipts.move_to_end(trace_id)
            else:
                if len(receipt.advisories) > MAX_ADVISORIES_PER_RECEIPT:
                    extra = len(receipt.advisories) - MAX_ADVISORIES_PER_RECEIPT
                    receipt.advisories = receipt.advisories[:MAX_ADVISORIES_PER_RECEIPT]
                    receipt.advisories_overflow += extra
                self._receipts[trace_id] = receipt
                if len(self._receipts) > self.MAX_RECEIPTS:
                    self._receipts.popitem(last=False)

    def is_allowed(self, value: str, entity_type: str = "") -> bool:
        """Checks whether an entity value matches an item in the allowlist (fail-closed for credentials)."""
        if not self.allowlist:
            return False
        lowered = value.strip().lower()
        if entity_type in ("API_KEY", "BEARER_TOKEN", "JWT", "CRYPTO_KEY", "PRIVATE_KEY"):
            return False
        if entity_type == "EMAIL" and "@" in lowered:
            dom = lowered.rsplit("@", 1)[-1]
            return any(lowered == a or dom == a or dom.endswith("." + a) for a in self.allowlist if a)
        if entity_type == "IP_ADDRESS":
            if lowered in self.allowlist:
                return True
            if ":" in lowered and self._canonical_ipv6_allowlist:
                try:
                    canon = str(ipaddress.ip_address(lowered)).lower()
                    return canon in self._canonical_ipv6_allowlist
                except ValueError:
                    return False
            return False
        return lowered in self.allowlist

    def scan_entities(self, text: str) -> List[Tuple[int, int, str, str]]:
        """
        Scans text for sensitive entities using compiled regexes, Luhn, Shannon entropy,
        and custom organizational rules, merging any overlapping sensitive intervals cleanly.
        Returns a sorted list of non-overlapping (start_idx, end_idx, entity_type, raw_value).
        """
        if len(text) > _MAX_SCAN_CHARS:
            raise ZeroLeakInputLimitExceeded(
                f"ZeroLeak scan input exceeds max limit ({len(text)} > {_MAX_SCAN_CHARS} chars)"
            )

        candidates: List[Tuple[int, int, str, str, int]] = []
        BUILTIN_PRIO = 10

        # 1. EMAIL
        if "EMAIL" in self.enabled_entities:
            for m in PATTERNS["EMAIL"].finditer(text):
                val = m.group(0)
                if not self.is_allowed(val, "EMAIL"):
                    candidates.append((m.start(), m.end(), "EMAIL", val, BUILTIN_PRIO))

        # 2. PHONE_US
        if "PHONE_US" in self.enabled_entities:
            for m in PATTERNS["PHONE_US"].finditer(text):
                val = m.group(0)
                if not self.is_allowed(val, "PHONE"):
                    candidates.append((m.start(), m.end(), "PHONE", val, BUILTIN_PRIO))

        # 3. SSN
        if "SSN" in self.enabled_entities:
            for m in PATTERNS["SSN"].finditer(text):
                val = m.group(0)
                if not self.is_allowed(val, "SSN"):
                    candidates.append((m.start(), m.end(), "SSN", val, BUILTIN_PRIO))

        # 4. CREDIT_CARD (Validated by Luhn algorithm)
        if "CREDIT_CARD" in self.enabled_entities:
            for m in PATTERNS["CREDIT_CARD"].finditer(text):
                val = m.group(0)
                digits = re.sub(r"\D", "", val)
                if 13 <= len(digits) <= 19 and luhn_checksum(digits):
                    if not self.is_allowed(val, "CREDIT_CARD"):
                        candidates.append((m.start(), m.end(), "CREDIT_CARD", val, BUILTIN_PRIO))

        # 5. IP_ADDRESS (IPv4 + full/compressed IPv6 via stdlib ipaddress)
        if "IP_ADDRESS" in self.enabled_entities:
            for m in PATTERNS["IP_ADDRESS"].finditer(text):
                start, end = m.start(), m.end()
                val = m.group(0)
                if ":" in val:
                    while val.endswith(".") or (val.endswith(":") and not val.endswith("::")):
                        val = val[:-1]
                        end -= 1
                    if not is_valid_ipv6(val):
                        continue
                elif "." in val and not is_valid_ipv4(val):
                    continue
                if not self.is_allowed(val, "IP_ADDRESS"):
                    candidates.append((start, end, "IP_ADDRESS", val, BUILTIN_PRIO))

        # 6. KNOWN API KEYS
        if "API_KEY_HIGH_ENTROPY" in self.enabled_entities:
            for m in PATTERNS["API_KEY_KNOWN"].finditer(text):
                val = m.group(0)
                if not self.is_allowed(val, "API_KEY"):
                    candidates.append((m.start(), m.end(), "API_KEY", val, BUILTIN_PRIO))

        # 7. BEARER TOKENS
        if "BEARER_TOKEN" in self.enabled_entities:
            for m in PATTERNS["BEARER_TOKEN"].finditer(text):
                val = m.group(1)
                if len(val) >= 16 and not self.is_allowed(val, "BEARER_TOKEN"):
                    candidates.append((m.start(1), m.end(1), "BEARER_TOKEN", val, BUILTIN_PRIO))

        # 8. JWT
        if "JWT" in self.enabled_entities:
            for m in PATTERNS["JWT"].finditer(text):
                val = m.group(0)
                if not self.is_allowed(val, "JWT"):
                    candidates.append((m.start(), m.end(), "JWT", val, BUILTIN_PRIO))

        # 9. CRYPTO WALLET
        if "CRYPTO_WALLET" in self.enabled_entities:
            for m in PATTERNS["CRYPTO_WALLET"].finditer(text):
                val = m.group(0)
                if not self.is_allowed(val, "CRYPTO_KEY"):
                    candidates.append((m.start(), m.end(), "CRYPTO_KEY", val, BUILTIN_PRIO))

        # 10. GENERIC HIGH-ENTROPY SECRETS
        if "API_KEY_HIGH_ENTROPY" in self.enabled_entities:
            for m in PATTERNS["GENERIC_SECRET_CANDIDATE"].finditer(text):
                val = m.group(0)
                if len(val) >= 30 and not self.is_allowed(val, "API_KEY"):
                    entropy = shannon_entropy(val)
                    if entropy >= 3.3:
                        candidates.append((m.start(), m.end(), "API_KEY", val, BUILTIN_PRIO))

        # 11. Custom Organizational & Novel Rules
        with self._lock:
            custom_rules_snapshot = list(self._custom_rules.values())

        for rule in custom_rules_snapshot:
            if rule.name not in self.enabled_entities:
                continue
            for m in rule._compiled_re.finditer(text):
                val = m.group(0)
                if not val or self.is_allowed(val, rule.name):
                    continue
                if rule.validator and not rule.validator(val):
                    continue
                if rule.entropy_threshold is not None:
                    if shannon_entropy(val) < rule.entropy_threshold:
                        continue
                candidates.append((m.start(), m.end(), rule.name, val, rule.priority))

        if not candidates:
            return []

        # Merge connected overlapping intervals into full union spans; pick winner label by (-priority, start, -length)
        candidates.sort(key=lambda x: (x[0], -x[4], -(x[1] - x[0])))
        selected: List[Tuple[int, int, str, str]] = []
        cur_start, cur_end, best_etype, _, best_prio = candidates[0]
        best_key = (-best_prio, cur_start, -(cur_end - cur_start))

        for start, end, etype, _val, prio in candidates[1:]:
            if start < cur_end:
                if end > cur_end:
                    cur_end = end
                cand_key = (-prio, start, -(end - start))
                if cand_key < best_key:
                    best_key = cand_key
                    best_etype = etype
            else:
                selected.append((cur_start, cur_end, best_etype, text[cur_start:cur_end]))
                cur_start, cur_end = start, end
                best_etype = etype
                best_key = (-prio, start, -(end - start))

        selected.append((cur_start, cur_end, best_etype, text[cur_start:cur_end]))
        return selected

    def mask(
        self,
        text: str,
        trace_id: Optional[str] = None,
        *,
        escape_all_tokens: bool = False,
    ) -> str:
        """
        Pre-inference reversible tokenization.
        Replaces sensitive entities (and unminted literal token strings) with synthetic tokens.
        In 'observe' mode, logs secret-free hashed advisories without altering the text.
        """
        if len(text) > _MAX_SCAN_CHARS:
            raise ZeroLeakInputLimitExceeded(
                f"ZeroLeak mask input exceeds max limit ({len(text)} > {_MAX_SCAN_CHARS} chars)"
            )

        t0 = time.perf_counter()
        trace_id = trace_id or f"trc_{uuid.uuid4().hex[:12]}"
        matches = self.scan_entities(text)

        types_detected: Dict[str, int] = collections.defaultdict(int)
        advisories: List[str] = []
        advisories_overflow = 0

        if self.mode == "observe":
            if not matches:
                self.vault.touch(trace_id)
            for _, _, etype, val in matches:
                types_detected[etype] += 1
                if len(advisories) < MAX_ADVISORIES_PER_RECEIPT:
                    digest = self.vault._hash_val(val)[:8]
                    advisories.append(
                        f"[ZeroLeak OBSERVE] Would mask {etype} (len={len(val)}, hash={digest})"
                    )
                else:
                    advisories_overflow += 1
            receipt = AuditReceipt(
                trace_id=trace_id,
                mode=self.mode,
                masked_count=0,
                restituted_count=0,
                types_detected=dict(types_detected),
                advisories=advisories,
                advisories_overflow=advisories_overflow,
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
            self._record_receipt(trace_id, receipt)
            return text

        # Enforce mode: pair real entities + literal token collisions safely
        raw_items: List[Tuple[int, int, str, str, bool]] = [
            (start, end, etype, val, True) for start, end, etype, val in matches
        ]
        if "[" in text:
            literal_candidates: List[Tuple[int, int, str]] = []
            for m in _TOKEN_RE.finditer(text):
                ls, le = m.start(), m.end()
                if matches:
                    idx = bisect.bisect_right(matches, (ls, float("inf"), "", ""))
                    if idx > 0 and matches[idx - 1][1] > ls:
                        continue
                    if idx < len(matches) and matches[idx][0] < le:
                        continue
                literal_candidates.append((ls, le, m.group(0)))

            if literal_candidates:
                already_minted = set() if escape_all_tokens else self.vault.get_active_tokens(trace_id)
                added_literal = False
                for ls, le, lval in literal_candidates:
                    if escape_all_tokens or lval not in already_minted:
                        raw_items.append((ls, le, "LITERAL_TOKEN", lval, False))
                        added_literal = True
                if added_literal:
                    raw_items.sort(key=lambda x: x[0])

        if not raw_items:
            self.vault.touch(trace_id)
            receipt = AuditReceipt(
                trace_id=trace_id,
                mode=self.mode,
                masked_count=0,
                restituted_count=0,
                types_detected={},
                advisories=[],
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )
            self._record_receipt(trace_id, receipt)
            return text

        result_chunks: List[str] = []
        last_idx = 0
        out_len = 0
        pii_masked_count = 0

        for start, end, etype, val, is_pii in raw_items:
            prefix = text[last_idx:start]
            if out_len + len(prefix) > _MAX_UNMASK_CHARS:
                raise ZeroLeakInputLimitExceeded(
                    f"ZeroLeak mask output exceeds max limit ({_MAX_UNMASK_CHARS} chars)"
                )
            result_chunks.append(prefix)
            out_len += len(prefix)

            token = self.vault.get_or_create_token(trace_id, val, etype)
            if out_len + len(token) > _MAX_UNMASK_CHARS:
                raise ZeroLeakInputLimitExceeded(
                    f"ZeroLeak mask output exceeds max limit ({_MAX_UNMASK_CHARS} chars)"
                )
            result_chunks.append(token)
            out_len += len(token)

            if is_pii:
                types_detected[etype] += 1
                pii_masked_count += 1
            last_idx = end

        suffix = text[last_idx:]
        if out_len + len(suffix) > _MAX_UNMASK_CHARS:
            raise ZeroLeakInputLimitExceeded(
                f"ZeroLeak mask output exceeds max limit ({_MAX_UNMASK_CHARS} chars)"
            )
        result_chunks.append(suffix)

        sanitized_text = "".join(result_chunks)

        receipt = AuditReceipt(
            trace_id=trace_id,
            mode=self.mode,
            masked_count=pii_masked_count,
            restituted_count=0,
            types_detected=dict(types_detected),
            advisories=[],
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )
        self._record_receipt(trace_id, receipt)

        return sanitized_text

    def unmask(self, text: str, trace_id: str) -> str:
        """
        Post-inference restitution in a single atomic O(n) pass.
        Checks session expiry under lock before restoring tokens from the ephemeral vault.
        """
        t0 = time.perf_counter()
        restituted_text, restituted_count = self.vault.unmask_text(
            trace_id, text, max_output_chars=_MAX_UNMASK_CHARS
        )

        with self._lock:
            receipt = self._receipts.get(trace_id)
            if receipt:
                receipt.restituted_count += restituted_count
                receipt.duration_ms += (time.perf_counter() - t0) * 1000.0

        return restituted_text

    def touch(self, trace_id: str) -> bool:
        """Refreshes the in-memory sliding TTL for a live session (evicts expired)."""
        return self.vault.touch(trace_id)

    @contextlib.contextmanager
    def trace_context(self, trace_id: str):
        """Binds an authorized session trace_id in trusted dispatcher ContextVar scope."""
        if not isinstance(trace_id, str) or not trace_id.strip():
            raise ValueError("ZeroLeak trace_context requires a non-empty trace_id string")
        tok = _TRACE_ID_CTX.set(trace_id)
        try:
            yield trace_id
        finally:
            _TRACE_ID_CTX.reset(tok)

    @staticmethod
    def _charge_budget(budget: Dict[str, int], *, chars: int = 0, nodes: int = 1) -> None:
        budget["nodes"] += nodes
        if budget["nodes"] > _MAX_OBJECT_NODES:
            raise ZeroLeakInputLimitExceeded(
                f"ZeroLeak object traversal exceeded max node budget ({_MAX_OBJECT_NODES})"
            )
        budget["chars"] += chars
        if budget["chars"] > _MAX_OBJECT_TOTAL_CHARS:
            raise ZeroLeakInputLimitExceeded(
                f"ZeroLeak object traversal exceeded max char budget ({_MAX_OBJECT_TOTAL_CHARS})"
            )

    def mask_object(
        self,
        obj: Any,
        trace_id: Optional[str] = None,
        _depth: int = 0,
        *,
        escape_all_tokens: bool = False,
        _budget: Optional[Dict[str, int]] = None,
    ) -> Any:
        """Recursively masks strings and dict keys inside arbitrary dicts, lists, or tuples with collision checks."""
        if _depth > 32:
            raise ValueError("ZeroLeak mask_object max recursion depth (32) exceeded")
        budget = _budget if _budget is not None else {"chars": 0, "nodes": 0}
        tid = trace_id or f"trc_{uuid.uuid4().hex[:12]}"
        if isinstance(obj, str):
            self._charge_budget(budget, chars=len(obj))
            masked = self.mask(obj, trace_id=tid, escape_all_tokens=escape_all_tokens)
            self._charge_budget(budget, chars=len(masked), nodes=0)
            return masked
        elif isinstance(obj, dict):
            self._charge_budget(budget)
            out: Dict[Any, Any] = {}
            for k, v in obj.items():
                if isinstance(k, str):
                    self._charge_budget(budget, chars=len(k))
                    new_k = self.mask(k, trace_id=tid, escape_all_tokens=escape_all_tokens)
                    self._charge_budget(budget, chars=len(new_k), nodes=0)
                else:
                    new_k = k
                if new_k in out:
                    raise ValueError("ZeroLeak mask_object detected dictionary key collision after masking")
                out[new_k] = self.mask_object(
                    v,
                    trace_id=tid,
                    _depth=_depth + 1,
                    escape_all_tokens=escape_all_tokens,
                    _budget=budget,
                )
            return out
        elif isinstance(obj, list):
            self._charge_budget(budget)
            return [
                self.mask_object(
                    item,
                    trace_id=tid,
                    _depth=_depth + 1,
                    escape_all_tokens=escape_all_tokens,
                    _budget=budget,
                )
                for item in obj
            ]
        elif isinstance(obj, tuple):
            self._charge_budget(budget)
            return tuple(
                self.mask_object(
                    item,
                    trace_id=tid,
                    _depth=_depth + 1,
                    escape_all_tokens=escape_all_tokens,
                    _budget=budget,
                )
                for item in obj
            )
        self._charge_budget(budget)
        return obj

    def unmask_object(
        self,
        obj: Any,
        trace_id: str,
        _depth: int = 0,
        _budget: Optional[Dict[str, int]] = None,
    ) -> Any:
        """Recursively unmasks synthetic tokens in both values and dict string keys with collision checks."""
        if _depth > 32:
            raise ValueError("ZeroLeak unmask_object max recursion depth (32) exceeded")
        budget = _budget if _budget is not None else {"chars": 0, "nodes": 0}
        if isinstance(obj, str):
            self._charge_budget(budget, chars=len(obj))
            restored = self.unmask(obj, trace_id=trace_id)
            self._charge_budget(budget, chars=len(restored), nodes=0)
            return restored
        elif isinstance(obj, dict):
            self._charge_budget(budget)
            out: Dict[Any, Any] = {}
            for k, v in obj.items():
                if isinstance(k, str):
                    self._charge_budget(budget, chars=len(k))
                    new_k = self.unmask(k, trace_id=trace_id)
                    self._charge_budget(budget, chars=len(new_k), nodes=0)
                else:
                    new_k = k
                if new_k in out:
                    raise ValueError("ZeroLeak unmask_object detected dictionary key collision after restitution")
                out[new_k] = self.unmask_object(v, trace_id=trace_id, _depth=_depth + 1, _budget=budget)
            return out
        elif isinstance(obj, list):
            self._charge_budget(budget)
            return [self.unmask_object(item, trace_id=trace_id, _depth=_depth + 1, _budget=budget) for item in obj]
        elif isinstance(obj, tuple):
            self._charge_budget(budget)
            return tuple(self.unmask_object(item, trace_id=trace_id, _depth=_depth + 1, _budget=budget) for item in obj)
        self._charge_budget(budget)
        return obj

    def sanitize_tool_output(self, content: str) -> str:
        """
        Inter-Agent Prompt-Injection Firewall:
        Neutralizes indirect prompt injection payloads without echoing raw snippets.
        """
        if len(content) > _MAX_SCAN_CHARS:
            raise ZeroLeakInputLimitExceeded(
                f"ZeroLeak firewall input exceeds max limit ({len(content)} > {_MAX_SCAN_CHARS} chars)"
            )
        sanitized = content
        for pat in PROMPT_INJECTION_PATTERNS:
            sanitized = pat.sub("[DEFANGED_INJECTION]", sanitized)
        return sanitized

    def _sanitize_object(
        self,
        obj: Any,
        _depth: int = 0,
        _budget: Optional[Dict[str, int]] = None,
    ) -> Any:
        if _depth > 32:
            raise ValueError("ZeroLeak _sanitize_object max recursion depth (32) exceeded")
        budget = _budget if _budget is not None else {"chars": 0, "nodes": 0}
        if isinstance(obj, str):
            self._charge_budget(budget, chars=len(obj))
            cleaned = self.sanitize_tool_output(obj)
            self._charge_budget(budget, chars=len(cleaned), nodes=0)
            return cleaned
        elif isinstance(obj, dict):
            self._charge_budget(budget)
            out: Dict[Any, Any] = {}
            for k, v in obj.items():
                if isinstance(k, str):
                    self._charge_budget(budget, chars=len(k))
                    new_k = self.sanitize_tool_output(k)
                    self._charge_budget(budget, chars=len(new_k), nodes=0)
                else:
                    new_k = k
                if new_k in out:
                    raise ValueError("ZeroLeak _sanitize_object detected dictionary key collision after sanitization")
                out[new_k] = self._sanitize_object(v, _depth=_depth + 1, _budget=budget)
            return out
        elif isinstance(obj, list):
            self._charge_budget(budget)
            return [self._sanitize_object(item, _depth=_depth + 1, _budget=budget) for item in obj]
        elif isinstance(obj, tuple):
            self._charge_budget(budget)
            return tuple(self._sanitize_object(item, _depth=_depth + 1, _budget=budget) for item in obj)
        self._charge_budget(budget)
        return obj

    def protect_tool(self, handler: Callable[..., Any]) -> Callable[..., Any]:
        """
        ZeroMCP middleware decorator wrapper.
        Requires an authorized trace bound via engine.trace_context(trace_id), rejects tool-arg _trace_id,
        translates handler exceptions into secret-free RuntimeErrors, and escapes forged literal tokens on exit.
        """
        handler_name = getattr(handler, "__name__", "handler")

        def _resolve_trace_id(kwargs: dict) -> str:
            if "_trace_id" in kwargs:
                raise PermissionError(
                    "ZeroLeak protect_tool rejected tool-supplied '_trace_id'; bind trace via engine.trace_context(trace_id)"
                )
            ctx_tid = _TRACE_ID_CTX.get()
            if not ctx_tid:
                raise PermissionError(
                    "ZeroLeak protect_tool requires an authorized trace bound via engine.trace_context(trace_id)"
                )
            return ctx_tid

        if inspect.iscoroutinefunction(handler):
            @functools.wraps(handler)
            async def async_wrapped(*args, **kwargs):
                trace_id = _resolve_trace_id(kwargs)
                safe_args = [self.unmask_object(arg, trace_id) for arg in args]
                safe_kwargs = {k: self.unmask_object(v, trace_id) for k, v in kwargs.items()}
                redacted_err: Optional[str] = None
                try:
                    result = await handler(*safe_args, **safe_kwargs)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    if (
                        isinstance(exc, (ZeroLeakCapacityExceeded, ZeroLeakInputLimitExceeded))
                        and type(exc).__module__ == __name__
                    ):
                        raise
                    redacted_err = (
                        f"ZeroLeak protected tool '{handler_name}' failed "
                        f"({type(exc).__name__}); details redacted"
                    )
                safe_args = None
                safe_kwargs = None
                if redacted_err is not None:
                    raise RuntimeError(redacted_err) from None
                result = self._sanitize_object(result)
                return self.mask_object(result, trace_id=trace_id, escape_all_tokens=True)
            return async_wrapped

        @functools.wraps(handler)
        def wrapped(*args, **kwargs):
            trace_id = _resolve_trace_id(kwargs)
            safe_args = [self.unmask_object(arg, trace_id) for arg in args]
            safe_kwargs = {k: self.unmask_object(v, trace_id) for k, v in kwargs.items()}
            redacted_err: Optional[str] = None
            try:
                result = handler(*safe_args, **safe_kwargs)
            except Exception as exc:
                if (
                    isinstance(exc, (ZeroLeakCapacityExceeded, ZeroLeakInputLimitExceeded))
                    and type(exc).__module__ == __name__
                ):
                    raise
                redacted_err = (
                    f"ZeroLeak protected tool '{handler_name}' failed "
                    f"({type(exc).__name__}); details redacted"
                )
            safe_args = None
            safe_kwargs = None
            if redacted_err is not None:
                raise RuntimeError(redacted_err) from None
            result = self._sanitize_object(result)
            return self.mask_object(result, trace_id=trace_id, escape_all_tokens=True)
        return wrapped

    def get_audit_receipt(self, trace_id: str) -> Optional[AuditReceipt]:
        with self._lock:
            return self._receipts.get(trace_id)

    def print_audit_receipt(self, trace_id: str):
        """Prints a human-readable compliance audit receipt."""
        receipt = self.get_audit_receipt(trace_id)
        if not receipt:
            print(f"⚠️ [ZeroLeak] No audit receipt found for trace_id: {_escape_terminal_text(trace_id)}")
            return

        print("\n" + "=" * 65)
        print("          ZEROLEAK SECURITY & COMPLIANCE AUDIT RECEIPT")
        print("=" * 65)
        print(f" Trace ID:             {_escape_terminal_text(receipt.trace_id)}")
        print(f" Execution Mode:       {receipt.mode.upper()}")
        print(f" Timestamp:            {receipt.timestamp}")
        print(f" Masked Entities:      {receipt.masked_count}")
        print(f" Restituted Tokens:    {receipt.restituted_count}")
        print(f" Processing Time:      {receipt.duration_ms:.2f} ms")
        print(f" Ephemeral Storage:    {'RAM ONLY (Zero Disk Writes)' if receipt.zero_disk_leakage else 'PERSISTED'}")
        print("-" * 65)
        print(" Entity Breakdown:")
        if receipt.types_detected:
            for k, v in receipt.types_detected.items():
                print(f"   • {k:<20}: {v}")
        else:
            print("   • (No sensitive entities detected)")

        if receipt.advisories or receipt.advisories_overflow:
            print("-" * 65)
            print(" Observability Advisories (Secret-Free Hashes):")
            for adv in receipt.advisories:
                print(f"   {adv}")
            if receipt.advisories_overflow > 0:
                print(f"   ... (+{receipt.advisories_overflow} additional advisories omitted)")
        print("=" * 65 + "\n")


# Global singleton instance for convenient import
default_engine = ZeroLeak()

def mask(text: str, trace_id: Optional[str] = None) -> str:
    return default_engine.mask(text, trace_id=trace_id)

def unmask(text: str, trace_id: str) -> str:
    return default_engine.unmask(text, trace_id=trace_id)

def protect_tool(handler: Callable[..., Any]) -> Callable[..., Any]:
    return default_engine.protect_tool(handler)

def trace_context(trace_id: str):
    return default_engine.trace_context(trace_id)

def print_audit_receipt(trace_id: str):
    default_engine.print_audit_receipt(trace_id)

def register_custom_rule(rule: Union[CustomEntityRule, Dict[str, Any]]) -> ZeroLeak:
    return default_engine.register_custom_rule(rule)

def register_rules_from_dict(rules_data: Union[List[Dict[str, Any]], Dict[str, Any]]) -> ZeroLeak:
    return default_engine.register_rules_from_dict(rules_data)

def register_rules_from_file(filepath: str) -> ZeroLeak:
    return default_engine.register_rules_from_file(filepath)

def register_rules_from_json(json_str_or_filepath: str) -> ZeroLeak:
    return default_engine.register_rules_from_json(json_str_or_filepath)

def get_custom_rules() -> List[CustomEntityRule]:
    return default_engine.get_custom_rules()


# -----------------------------------------------------------------------------
# Developer Ergonomics & CLI Quick-Test
# -----------------------------------------------------------------------------

def _escape_terminal_text(text: str) -> str:
    """Escapes ASCII control characters and invisible/bidi Unicode characters for safe CLI output."""
    out: List[str] = []
    for ch in text:
        code = ord(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or (0x7F <= code <= 0x9F):
            out.append(f"\\x{code:02x}")
        elif (
            code in (0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF)
            or (0x202A <= code <= 0x202E)
            or (0x2066 <= code <= 0x2069)
        ):
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ZeroLeak: Zero-Dependency Reversible PII & Secrets Sanitization Engine"
    )
    parser.add_argument("--test", type=str, help="Quick-test string with PII/secrets to mask and restitute")
    parser.add_argument("--mode", choices=["enforce", "observe"], default=None, help="Execution mode")
    parser.add_argument("--custom-rules-file", type=str, help="Path to JSON file with custom organizational entity rules")
    parser.add_argument("--list-entities", action="store_true", help="List all supported entity detectors")
    parser.add_argument("--print-config", action="store_true", help="Print active configuration & environment bindings")
    parser.add_argument("--firewall-test", type=str, help="Test prompt-injection firewall on untrusted input")
    parser.add_argument(
        "--unsafe-show-plaintext",
        action="store_true",
        help="Include raw plaintext and vault token mappings in --test CLI output (local synthetic tests only)",
    )
    return parser


def main():
    if sys.platform == "win32" or getattr(sys.stdout, "encoding", None) != "utf-8":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = build_cli_parser()
    args = parser.parse_args()

    try:
        engine = ZeroLeak(mode=args.mode) if args.mode else default_engine
        if args.custom_rules_file is not None:
            engine.register_rules_from_file(args.custom_rules_file)
    except (FileNotFoundError, OSError, ValueError, ZeroLeakInputLimitExceeded) as exc:
        print(f"Error loading ZeroLeak configuration/rules: {exc}", file=sys.stderr)
        sys.exit(2)

    if args.list_entities:
        print("\nSupported ZeroLeak Built-in Detectors:")
        for entity in DEFAULT_ENTITIES:
            print(f"  • {entity}")
        customs = engine.get_custom_rules()
        if customs:
            print("\nRegistered Custom Organizational Rules:")
            for cr in customs:
                desc = f" ({cr.description})" if cr.description else ""
                print(f"  • {cr.name} [priority={cr.priority}]{desc}")
        print("\nDefault Allowlist:")
        for allow in DEFAULT_ALLOWLIST:
            print(f"  • {allow}")
        return

    if args.print_config:
        mode_src = "cli" if args.mode else ("env" if os.getenv(ENV_MODE) else "default")
        ent_src = "env" if os.getenv(ENV_ENTITIES) else "default"
        allow_src = "env" if os.getenv(ENV_ALLOWLIST) else "default"
        ttl_src = "env" if os.getenv(ENV_VAULT_TTL) else "default"
        max_ent_src = "env" if os.getenv(ENV_MAX_ENTRIES) else "default"
        nonce_src = "env" if os.getenv(ENV_SESSION_NONCE_TOKENS) else "default"
        if args.custom_rules_file:
            rules_summary = f"set (source=cli, basename={os.path.basename(args.custom_rules_file)})"
        elif os.getenv(ENV_CUSTOM_RULES_PATH):
            rules_summary = f"set (source=env, basename={os.path.basename(os.getenv(ENV_CUSTOM_RULES_PATH, ''))})"
        else:
            rules_summary = "unset (source=default)"

        print("\nZeroLeak Runtime Configuration:")
        print(f"  • Version:         {__version__}")
        print(f"  • Mode:            {engine.mode} (source={mode_src})")
        print(f"  • Active Entities: {', '.join(sorted(engine.enabled_entities))}")
        print(f"  • Custom Rules:    {len(engine.get_custom_rules())} registered")
        print(f"  • Allowlist Count: {len(engine.allowlist)}")
        print(f"  • Vault TTL:       {engine.vault.default_ttl}s")
        print(f"  • Ephemeral Vault: {engine.vault}")
        print("\nEnvironment Bindings (Counts/Redacted):")
        print(f"  • {ENV_MODE:<30}: {engine.mode} (source={mode_src})")
        print(f"  • {ENV_ENTITIES:<30}: {len(engine._builtin_entities)} built-in detectors (source={ent_src})")
        print(f"  • {ENV_ALLOWLIST:<30}: {len(engine.allowlist)} allowlist entries (source={allow_src})")
        print(f"  • {ENV_VAULT_TTL:<30}: {engine.vault.default_ttl}s (source={ttl_src})")
        print(f"  • {ENV_MAX_ENTRIES:<30}: {engine.vault.max_entries_per_session} (source={max_ent_src})")
        print(f"  • {ENV_CUSTOM_RULES_PATH:<30}: {rules_summary}")
        print(f"  • {ENV_SESSION_NONCE_TOKENS:<30}: {str(engine.vault.session_nonce_tokens).lower()} (source={nonce_src})")
        return

    if args.firewall_test is not None:
        sanitized = engine.sanitize_tool_output(args.firewall_test)
        print("\nTesting Inter-Agent Prompt Injection Firewall:")
        print(f"Input Preview (escaped, len={len(args.firewall_test)}):\n  {_escape_terminal_text(args.firewall_test)}")
        print(f"\nSanitized Output (escaped):\n  {_escape_terminal_text(sanitized)}\n")
        return

    if args.test is not None:
        test_text = args.test
        trace_id = f"test_{uuid.uuid4().hex[:8]}"
        print(f"\n--- [ZeroLeak Quick-Test] (Trace: {trace_id}, Mode: {engine.mode.upper()}) ---")
        if args.unsafe_show_plaintext:
            print(f"Original Plaintext (unsafe flag enabled):\n  {_escape_terminal_text(test_text)}\n")

        if engine.mode == "observe":
            unchanged = engine.mask(test_text, trace_id=trace_id)
            print("Observe-Mode Result:\n  Dry-run complete — original input returned unchanged; masking & restitution skipped.")
            if args.unsafe_show_plaintext:
                print(f"Unchanged Plaintext Preview:\n  {_escape_terminal_text(unchanged)}\n")
            engine.print_audit_receipt(trace_id)
            return

        masked_text = engine.mask(test_text, trace_id=trace_id)
        print(f"Masked (Safe for LLM Boundary):\n  {_escape_terminal_text(masked_text)}\n")

        session_entries = engine.vault.get_session_entries(trace_id)
        if args.unsafe_show_plaintext:
            print(f"Ephemeral Session Vault ({len(session_entries)} tokens captured in RAM; raw values shown via --unsafe-show-plaintext):")
            for entry in session_entries:
                print(f"  • {entry.token} -> {_escape_terminal_text(entry.raw_value)} ({entry.entity_type})")
        else:
            print(f"Ephemeral Session Vault ({len(session_entries)} tokens captured in RAM; raw values redacted):")
            for entry in session_entries:
                print(f"  • {entry.token} ({entry.entity_type})")

        restituted_text = engine.unmask(masked_text, trace_id=trace_id)
        if args.unsafe_show_plaintext:
            print(f"\nRestituted Plaintext:\n  {_escape_terminal_text(restituted_text)}\n")

        fidelity = (test_text == restituted_text)
        print(f"\n100% Roundtrip Fidelity: {'✅ PASS' if fidelity else '❌ FAIL'} (restituted={len(restituted_text)} chars)")

        engine.print_audit_receipt(trace_id)
        if not fidelity:
            sys.exit(1)
        return

    parser.print_help()


if __name__ == "__main__":
    main()

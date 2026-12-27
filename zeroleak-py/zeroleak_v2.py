#!/usr/bin/env python3
"""
ZeroLeak v2.0 — 3-Representation Unicode Provenance Masking & Structured Streaming Unmasker
===========================================================================================
Implements ZeroStack v2.0 Gate G2 (CONFORMANCE_SPEC.md Sec 3 & ADR-018 Decision 11):
1. Three representations kept strictly distinct:
   - `original`: immutable exact input text (used exclusively for restoration).
   - `detection_shadow`: fixed order (1) NFKC normalization -> (2) Unicode `Cf` removal,
     backed by a monotonic normalization-segment provenance map (char + UTF-8 byte spans).
   - `redacted_transport`: built strictly by replacing mapped spans in `original`.
   Partial matches inside multi-character normalization segments (e.g. ligature `fi`)
   expand to cover the full enclosing original segment.
2. Structured streaming unmasker (NO raw SSE-wide string replacement):
   - Fail-closed `disclosure_authorizer(trace_id, token, field_kind) -> bool`.
   - `TextDeltaUnmasker`: incremental UTF-8 decoder + bounded placeholder holdback buffer.
   - `StructuredStreamUnmasker`: index-correlated OpenAI `(request_id, choice_index, tool_call_index)`
     and Anthropic `(message_id, content_block_index)` tool-call JSON argument buffering
     validated with strict `parse_json_strict` before authorized string-value restoration;
     Anthropic `thinking` / `redacted_thinking` / `signature` blocks and unknown blocks
     are preserved verbatim in exact order.

Zero third-party runtime dependencies: 100% Python standard library.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    from .zeroleak import (
        ZeroLeak,
        ZeroLeakInputLimitExceeded,
        _MAX_SCAN_CHARS,
        _MAX_UNMASK_CHARS,
        _TOKEN_RE,
    )
except ImportError:
    from zeroleak import (
        ZeroLeak,
        ZeroLeakInputLimitExceeded,
        _MAX_SCAN_CHARS,
        _MAX_UNMASK_CHARS,
        _TOKEN_RE,
    )

try:
    try:
        from zeromcp_jcs import JCSValidationError, parse_json_strict
    except ImportError:
        from zeromcp.zeromcp_jcs import JCSValidationError, parse_json_strict
except ImportError:  # pragma: no cover - fallback when ZeroLeak is imported standalone
    JCSValidationError = ValueError  # type: ignore[misc,assignment]
    parse_json_strict = None  # type: ignore[assignment]


DEFAULT_MAX_PLACEHOLDER_LEN = 64
MIN_PLACEHOLDER_LEN = 56  # max length of ^\[[A-Z][A-Z0-9_]{1,40}_[0-9]{1,12}\]$
UNICODE_VERSION_EXPECTED = "15.0.0"
SUPPORTED_UNICODE_VERSIONS = frozenset({"13.0.0", "14.0.0", "15.0.0", "15.1.0"})  # Python 3.10-3.13
DEFAULT_MAX_TOOL_ARG_BYTES = 256 * 1024  # 256 KiB per tool call
DEFAULT_MAX_AGG_TOOL_ARG_BYTES = 1024 * 1024  # 1 MiB aggregate across active stream
DEFAULT_MAX_JSON_RESTORE_DEPTH = 64
DEFAULT_MAX_JSON_RESTORE_NODES = 100_000

_PLACEHOLDER_EXACT_RE = re.compile(r"^\[[A-Z][A-Z0-9_]{1,40}_[0-9]{1,12}\]$")
_TEXT_PLACEHOLDER_SCAN_RE = re.compile(r"\[[A-Z][A-Z0-9_]{1,40}_[0-9]{1,12}\]")

# Hangul Jamo constants per Unicode Standard Sec 3.12 (UAX #15)
_HANGUL_L_BASE, _HANGUL_L_END = 0x1100, 0x1112
_HANGUL_V_BASE, _HANGUL_V_END = 0x1161, 0x1175
_HANGUL_T_BASE, _HANGUL_T_END = 0x11A8, 0x11C2
_HANGUL_S_BASE, _HANGUL_S_END = 0xAC00, 0xD7A3


class UnmappableProvenanceError(ValueError):
    """Raised when Unicode normalization-segment provenance cannot be established safely."""


class StreamToolJsonError(ValueError):
    """Raised when buffered tool-call arguments are incomplete, oversized, or invalid strict JSON."""


class StreamProtocolError(ValueError):
    """Raised when a streaming provider response violates index/ID/name immutability invariants."""


def _assert_exact_str_no_surrogates(text: Any, label: str = "text") -> str:
    if type(text) is not str:
        raise TypeError(f"{label} must be an exact built-in str, got {type(text).__name__}")
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise UnmappableProvenanceError(f"Lone UTF-16 surrogate U+{cp:04X} forbidden in {label}")
    return text


def _is_hangul_pair_composable(prev_cp: int, cur_cp: int) -> bool:
    if _HANGUL_L_BASE <= prev_cp <= _HANGUL_L_END and _HANGUL_V_BASE <= cur_cp <= _HANGUL_V_END:
        return True
    if _HANGUL_V_BASE <= prev_cp <= _HANGUL_V_END and _HANGUL_T_BASE <= cur_cp <= _HANGUL_T_END:
        return True
    if _HANGUL_S_BASE <= prev_cp <= _HANGUL_S_END and ((prev_cp - _HANGUL_S_BASE) % 28 == 0):
        if _HANGUL_T_BASE <= cur_cp <= _HANGUL_T_END:
            return True
    return False


def _starts_with_non_starter_nfkd(ch: str) -> bool:
    dec = unicodedata.normalize("NFKD", ch)
    return bool(dec) and unicodedata.combining(dec[0]) != 0


def _initial_nfkc_segments(original: str) -> List[Tuple[int, int]]:
    """Partitions `original` into candidate NFKC-independent `[start, end)` char segments."""
    if not original:
        return []
    segments: List[Tuple[int, int]] = []
    seg_start = 0
    prev_cp = ord(original[0])
    for i in range(1, len(original)):
        ch = original[i]
        cp = ord(ch)
        ccc = unicodedata.combining(ch)
        # Treat chars whose NFKD starts with CCC != 0 (e.g. U+0F73, U+FF9E) as continuations
        # to prevent quadratic merging passes on adversarial sequences.
        if ccc != 0 or _starts_with_non_starter_nfkd(ch) or _is_hangul_pair_composable(prev_cp, cp):
            prev_cp = cp
            continue
        segments.append((seg_start, i))
        seg_start = i
        prev_cp = cp
    segments.append((seg_start, len(original)))
    return segments


@dataclass(frozen=True)
class ShadowSegmentMap:
    """Immutable 3-representation provenance map linking `detection_shadow` -> `original`."""

    original: str
    detection_shadow: str
    unicode_version: str
    shadow_to_orig_char: Tuple[Tuple[int, int], ...]
    shadow_to_orig_byte: Tuple[Tuple[int, int], ...]
    segments: Tuple[Tuple[int, int], ...]

    def map_shadow_span(self, shadow_start: int, shadow_end: int) -> Tuple[int, int]:
        """Maps `[shadow_start, shadow_end)` in `detection_shadow` to enclosing `[orig_s, orig_e)` in `original`."""
        if type(shadow_start) is not int or type(shadow_end) is not int:
            raise TypeError("shadow span indices must be exact ints")
        if shadow_start < 0 or shadow_end <= shadow_start or shadow_end > len(self.detection_shadow):
            raise ValueError(
                f"Invalid shadow span [{shadow_start}, {shadow_end}) for shadow len={len(self.detection_shadow)}"
            )
        orig_s = self.shadow_to_orig_char[shadow_start][0]
        orig_e = self.shadow_to_orig_char[shadow_end - 1][1]
        if orig_s < 0 or orig_e <= orig_s or orig_e > len(self.original):
            raise UnmappableProvenanceError("Mapped original span is out of bounds")
        return (orig_s, orig_e)

    def map_shadow_span_bytes(self, shadow_start: int, shadow_end: int) -> Tuple[int, int]:
        """Maps `[shadow_start, shadow_end)` to enclosing UTF-8 `[byte_s, byte_e)` in `original`."""
        if type(shadow_start) is not int or type(shadow_end) is not int:
            raise TypeError("shadow span indices must be exact ints")
        if shadow_start < 0 or shadow_end <= shadow_start or shadow_end > len(self.detection_shadow):
            raise ValueError(
                f"Invalid shadow span [{shadow_start}, {shadow_end}) for shadow len={len(self.detection_shadow)}"
            )
        return (self.shadow_to_orig_byte[shadow_start][0], self.shadow_to_orig_byte[shadow_end - 1][1])


def _linear_nfkc(text: str) -> str:
    """
    Linear-time UAX #15 NFKC avoiding CPython's quadratic insertion sort on long
    adversarial combining-mark runs (e.g. 'a' + U+0301*200k + U+0316*200k).
    """
    if not text or text.isascii():
        return text
    # Decompose per char into NFKD, stable-sort each non-starter run by CCC, then compose via NFKC
    nfkd_chars: List[str] = []
    has_non_starter = False
    for ch in text:
        dec = unicodedata.normalize("NFKD", ch)
        for dch in dec:
            if unicodedata.combining(dch) != 0:
                has_non_starter = True
            nfkd_chars.append(dch)
    if has_non_starter:
        i = 0
        n = len(nfkd_chars)
        while i < n:
            if unicodedata.combining(nfkd_chars[i]) == 0:
                i += 1
                continue
            start = i
            while i < n and unicodedata.combining(nfkd_chars[i]) != 0:
                i += 1
            if i - start > 1:
                nfkd_chars[start:i] = sorted(nfkd_chars[start:i], key=unicodedata.combining)
    return unicodedata.normalize("NFKC", "".join(nfkd_chars))


def _assert_runtime_unicode_version() -> None:
    if unicodedata.unidata_version != UNICODE_VERSION_EXPECTED:
        raise RuntimeError(
            f"Runtime Unicode version {unicodedata.unidata_version!r} != expected {UNICODE_VERSION_EXPECTED!r}"
        )


def build_shadow_segments(original: str, *, max_chars: int = _MAX_SCAN_CHARS) -> ShadowSegmentMap:
    """
    Constructs `detection_shadow` in strict CONFORMANCE_SPEC.md Sec 3 order:
      (1) Unicode NFKC normalization with verified segment independence
      (2) Unicode `Cf` format-character removal
    Maintains both codepoint and UTF-8 byte provenance back to `original`.
    """
    _assert_exact_str_no_surrogates(original, "original")
    if type(max_chars) is not int or max_chars < 0:
        raise ValueError("max_chars must be a non-negative exact int")
    if len(original) > max_chars:
        raise ZeroLeakInputLimitExceeded(
            f"ZeroLeak v2 input exceeds max limit ({len(original)} > {max_chars} chars)"
        )

    full_nfkc = _linear_nfkc(original)
    segments = _initial_nfkc_segments(original)

    # Verify segment-wise NFKC matches full-string NFKC; cap merge passes at 32 then collapse
    max_merges = 32
    seg_nfkc: List[str] = [_linear_nfkc(original[s:e]) for s, e in segments]
    merges = 0
    while "".join(seg_nfkc) != full_nfkc:
        merges += 1
        if merges > max_merges or len(segments) <= 1:
            segments = [(0, len(original))]
            seg_nfkc = [full_nfkc]
            break
        merged = False
        new_segments: List[Tuple[int, int]] = []
        new_nfkc: List[str] = []
        i = 0
        while i < len(segments):
            if i + 1 < len(segments):
                s1, e1 = segments[i]
                s2, e2 = segments[i + 1]
                combined_nfkc = _linear_nfkc(original[s1:e2])
                if combined_nfkc != seg_nfkc[i] + seg_nfkc[i + 1]:
                    new_segments.append((s1, e2))
                    new_nfkc.append(combined_nfkc)
                    i += 2
                    merged = True
                    continue
            new_segments.append(segments[i])
            new_nfkc.append(seg_nfkc[i])
            i += 1
        if not merged:
            # Fallback: collapse all segments into a single verifiable enclosing segment
            segments = [(0, len(original))]
            seg_nfkc = [full_nfkc]
            break
        segments = new_segments
        seg_nfkc = new_nfkc

    if "".join(seg_nfkc) != full_nfkc:
        raise UnmappableProvenanceError("NFKC segment provenance mismatch")

    # Precompute cumulative UTF-8 byte offsets for `original`
    orig_byte_offsets: List[int] = [0]
    running_bytes = 0
    for ch in original:
        running_bytes += len(ch.encode("utf-8"))
        orig_byte_offsets.append(running_bytes)

    # Step (2): remove Unicode `Cf` format chars from NFKC output while recording provenance
    shadow_chars: List[str] = []
    shadow_to_orig_char: List[Tuple[int, int]] = []
    shadow_to_orig_byte: List[Tuple[int, int]] = []
    for (s, e), norm_chunk in zip(segments, seg_nfkc):
        b_span = (orig_byte_offsets[s], orig_byte_offsets[e])
        c_span = (s, e)
        for ch in norm_chunk:
            if unicodedata.category(ch) == "Cf":
                continue
            shadow_chars.append(ch)
            shadow_to_orig_char.append(c_span)
            shadow_to_orig_byte.append(b_span)

    detection_shadow = "".join(shadow_chars)
    expected_shadow = "".join(ch for ch in full_nfkc if unicodedata.category(ch) != "Cf")
    if detection_shadow != expected_shadow:
        raise UnmappableProvenanceError("Cf-stripped detection_shadow verification failed")

    return ShadowSegmentMap(
        original=original,
        detection_shadow=detection_shadow,
        unicode_version=unicodedata.unidata_version,
        shadow_to_orig_char=tuple(shadow_to_orig_char),
        shadow_to_orig_byte=tuple(shadow_to_orig_byte),
        segments=tuple(segments),
    )


@dataclass(frozen=True)
class MappedSpan:
    orig_start: int
    orig_end: int
    entity_type: str
    token: str
    is_pii: bool


@dataclass(frozen=True)
class ThreeRepMaskResult:
    """Result holding all three distinct ZeroLeak v2 representations."""

    trace_id: str
    unicode_version: str
    original: str
    detection_shadow: str
    redacted_transport: str
    mapped_spans: Tuple[MappedSpan, ...] = field(default_factory=tuple)
    provenance_map: Optional[ShadowSegmentMap] = None


class ThreeRepMasker:
    """Masks sensitive spans detected in `detection_shadow` by replacing mapped spans in `original`."""

    def __init__(self, zeroleak_engine: ZeroLeak):
        self.engine = zeroleak_engine

    def mask(
        self,
        original: str,
        trace_id: str,
        *,
        extra_shadow_spans: Sequence[Tuple[int, int, str]] = (),
        escape_all_tokens: bool = False,
        fail_mode: str = "reject",
    ) -> ThreeRepMaskResult:
        if type(trace_id) is not str or not trace_id.strip(" "):
            raise ValueError("trace_id must be a non-empty built-in str")
        if type(escape_all_tokens) is not bool:
            raise TypeError("escape_all_tokens must be a real bool")
        if fail_mode not in ("reject", "redact_field"):
            raise ValueError("fail_mode must be 'reject' or 'redact_field'")

        try:
            smap = build_shadow_segments(original)
        except UnmappableProvenanceError:
            if fail_mode == "redact_field":
                # Avoid raw lone-surrogate UTF-8 errors inside SessionVault._hash_val and never
                # re-emit unmappable surrogate text during downstream unmasking.
                fp = hashlib.sha256(original.encode("utf-8", errors="surrogatepass")).hexdigest()
                tok = self.engine.vault.get_or_create_token(trace_id, f"__UNMAPPABLE__:{fp}", "UNMAPPABLE_FIELD")
                return ThreeRepMaskResult(
                    trace_id=trace_id,
                    unicode_version=unicodedata.unidata_version,
                    original=original,
                    detection_shadow="",
                    redacted_transport=tok,
                    mapped_spans=(MappedSpan(0, len(original), "UNMAPPABLE_FIELD", tok, True),),
                    provenance_map=None,
                )
            raise

        # Scan on `detection_shadow` (catches NFKC/Cf obfuscation) AND `original`
        # (prevents NFKC/Cf removal from erasing regex `\b` boundaries like "123-45-6789\u200b1")
        shadow_matches = self.engine.scan_entities(smap.detection_shadow)
        raw_orig: List[Tuple[int, int, str, int, bool]] = []
        for ss, se, etype, _val in shadow_matches:
            os_, oe_ = smap.map_shadow_span(ss, se)
            raw_orig.append((os_, oe_, etype, 100, True))
        for os_, oe_, etype, _val in self.engine.scan_entities(original):
            raw_orig.append((os_, oe_, etype, 95, True))
        for ss, se, etype in extra_shadow_spans:
            if type(etype) is not str or not etype:
                raise ValueError("extra_shadow_spans entity_type must be a non-empty str")
            os_, oe_ = smap.map_shadow_span(ss, se)
            raw_orig.append((os_, oe_, etype, 110, True))

        # Merge overlapping mapped original spans deterministically (union span, highest priority label)
        merged_pii: List[Tuple[int, int, str, bool]] = []
        if raw_orig:
            raw_orig.sort(key=lambda x: (x[0], -x[3], -(x[1] - x[0])))
            cs, ce, cetype, cprio, cis_pii = raw_orig[0]
            for s, e, etype, prio, is_pii in raw_orig[1:]:
                if s < ce:
                    if e > ce:
                        ce = e
                    if (-prio, s, -(e - s)) < (-cprio, cs, -(ce - cs)):
                        cetype = etype
                        cprio = prio
                else:
                    merged_pii.append((cs, ce, cetype, cis_pii))
                    cs, ce, cetype, cprio, cis_pii = s, e, etype, prio, is_pii
            merged_pii.append((cs, ce, cetype, cis_pii))

        # Escape unminted literal placeholder strings using O(N+M) two-pointer overlap sweep
        all_items: List[Tuple[int, int, str, bool]] = list(merged_pii)
        if "[" in original:
            already_minted = set() if escape_all_tokens else self.engine.vault.get_active_tokens(trace_id)
            p_idx = 0
            p_len = len(merged_pii)
            for m in _TOKEN_RE.finditer(original):
                ls, le = m.start(), m.end()
                while p_idx < p_len and merged_pii[p_idx][1] <= ls:
                    p_idx += 1
                if p_idx < p_len and merged_pii[p_idx][0] < le:
                    continue
                lit = m.group(0)
                if escape_all_tokens or lit not in already_minted:
                    all_items.append((ls, le, "LITERAL_TOKEN", False))
            all_items.sort(key=lambda x: x[0])

        if not all_items:
            self.engine.vault.touch(trace_id)
            return ThreeRepMaskResult(
                trace_id=trace_id,
                unicode_version=smap.unicode_version,
                original=original,
                detection_shadow=smap.detection_shadow,
                redacted_transport=original,
                mapped_spans=(),
                provenance_map=smap,
            )

        out_parts: List[str] = []
        mapped_spans: List[MappedSpan] = []
        cursor = 0
        out_len = 0
        for s, e, etype, is_pii in all_items:
            prefix = original[cursor:s]
            out_len += len(prefix)
            if out_len > _MAX_UNMASK_CHARS:
                raise ZeroLeakInputLimitExceeded("ZeroLeak v2 mask output exceeds limit")
            out_parts.append(prefix)
            orig_slice = original[s:e]
            token = self.engine.vault.get_or_create_token(trace_id, orig_slice, etype)
            out_len += len(token)
            if out_len > _MAX_UNMASK_CHARS:
                raise ZeroLeakInputLimitExceeded("ZeroLeak v2 mask output exceeds limit")
            out_parts.append(token)
            mapped_spans.append(MappedSpan(s, e, etype, token, is_pii))
            cursor = e

        suffix = original[cursor:]
        out_len += len(suffix)
        if out_len > _MAX_UNMASK_CHARS:
            raise ZeroLeakInputLimitExceeded("ZeroLeak v2 mask output exceeds limit")
        out_parts.append(suffix)

        return ThreeRepMaskResult(
            trace_id=trace_id,
            unicode_version=smap.unicode_version,
            original=original,
            detection_shadow=smap.detection_shadow,
            redacted_transport="".join(out_parts),
            mapped_spans=tuple(mapped_spans),
            provenance_map=smap,
        )


def _authorize_disclosure(
    authorizer: Optional[Callable[[str, str, str], bool]],
    trace_id: str,
    token: str,
    field_kind: str,
) -> bool:
    """Fail-closed disclosure gate: requires explicit callable returning strict bool True."""
    if authorizer is None:
        return False
    try:
        return authorizer(trace_id, token, field_kind) is True
    except Exception:
        return False


def _restore_string_authorized(
    text: str,
    trace_id: str,
    zeroleak_engine: ZeroLeak,
    field_kind: str,
    disclosure_authorizer: Optional[Callable[[str, str, str], bool]],
    *,
    budget: Optional[List[int]] = None,
) -> str:
    """Restores ONLY tokens explicitly authorized by `disclosure_authorizer` within cumulative output budget."""
    if "[" not in text or disclosure_authorizer is None:
        if budget is not None:
            budget[0] -= len(text)
            if budget[0] < 0:
                raise ZeroLeakInputLimitExceeded("Cumulative restored output budget exceeded")
        return text

    def _repl(m: re.Match[str]) -> str:
        tok = m.group(0)
        if not _authorize_disclosure(disclosure_authorizer, trace_id, tok, field_kind):
            return tok
        rem = budget[0] + len(tok) if budget is not None else _MAX_UNMASK_CHARS
        if rem < 0:
            raise ZeroLeakInputLimitExceeded("Cumulative restored output budget exceeded")
        restored, count = zeroleak_engine.vault.unmask_text(trace_id, tok, max_output_chars=max(len(tok), rem))
        if count > 0 and budget is not None:
            delta = len(restored) - len(tok)
            if delta > budget[0]:
                raise ZeroLeakInputLimitExceeded("Cumulative restored output budget exceeded")
            budget[0] -= delta
        return restored if count > 0 else tok

    if budget is not None:
        budget[0] -= len(text)
        if budget[0] < 0:
            raise ZeroLeakInputLimitExceeded("Cumulative restored output budget exceeded")
    return _TEXT_PLACEHOLDER_SCAN_RE.sub(_repl, text)


def _restore_json_values_iterative(
    root: Any,
    trace_id: str,
    zeroleak_engine: ZeroLeak,
    field_kind: str,
    disclosure_authorizer: Optional[Callable[[str, str, str], bool]],
    *,
    max_depth: int = DEFAULT_MAX_JSON_RESTORE_DEPTH,
    max_nodes: int = DEFAULT_MAX_JSON_RESTORE_NODES,
    budget: Optional[List[int]] = None,
) -> Any:
    """Restores authorized placeholders inside JSON string VALUES only (object keys remain untouched)."""
    nodes = 1

    def _copy_val(val: Any, depth: int) -> Any:
        t = type(val)
        if t is dict:
            if depth >= max_depth:
                raise StreamToolJsonError(f"Tool JSON nesting depth exceeds {max_depth}")
            return {}
        if t is list:
            if depth >= max_depth:
                raise StreamToolJsonError(f"Tool JSON nesting depth exceeds {max_depth}")
            return []
        if t is str:
            return _restore_string_authorized(val, trace_id, zeroleak_engine, field_kind, disclosure_authorizer, budget=budget)
        if val is None or t is bool or t is int or t is float:
            return val
        raise StreamToolJsonError(f"Unsupported value type in tool JSON: {t.__name__}")

    out_root = _copy_val(root, 0)
    if type(root) is not dict and type(root) is not list:
        return out_root

    stack: List[Tuple[Any, Any, int]] = [(root, out_root, 0)]
    while stack:
        src, dst, depth = stack.pop()
        if type(src) is dict:
            for k, v in src.items():
                if type(k) is not str:
                    raise StreamToolJsonError("Tool JSON object key must be a built-in str")
                nodes += 1
                if nodes > max_nodes:
                    raise StreamToolJsonError(f"Tool JSON node budget exceeded ({max_nodes})")
                child = _copy_val(v, depth + 1)
                dst[k] = child
                if type(v) is dict or type(v) is list:
                    stack.append((v, child, depth + 1))
        else:
            for item in src:
                nodes += 1
                if nodes > max_nodes:
                    raise StreamToolJsonError(f"Tool JSON node budget exceeded ({max_nodes})")
                child = _copy_val(item, depth + 1)
                dst.append(child)
                if type(item) is dict or type(item) is list:
                    stack.append((item, child, depth + 1))
    return out_root


class TextDeltaUnmasker:
    """
    Bounded incremental text-delta unmasker supporting arbitrary mid-UTF-8 and mid-placeholder splits.
    Never emits raw partial placeholder prefixes until either resolved or proven non-placeholder.
    """

    def __init__(
        self,
        zeroleak_engine: ZeroLeak,
        trace_id: str,
        *,
        field_kind: str = "text",
        disclosure_authorizer: Optional[Callable[[str, str, str], bool]] = None,
        max_placeholder_len: int = DEFAULT_MAX_PLACEHOLDER_LEN,
    ):
        if type(max_placeholder_len) is not int or max_placeholder_len < MIN_PLACEHOLDER_LEN or max_placeholder_len > 256:
            raise ValueError(f"max_placeholder_len must be an exact int in [{MIN_PLACEHOLDER_LEN}, 256]")
        self.engine = zeroleak_engine
        self.trace_id = trace_id
        self.field_kind = field_kind
        self.disclosure_authorizer = disclosure_authorizer
        self.max_placeholder_len = max_placeholder_len
        self._utf8_decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
        self._holdback = ""

    def feed_bytes(self, chunk: bytes) -> str:
        if not isinstance(chunk, (bytes, bytearray)):
            raise TypeError("feed_bytes requires bytes or bytearray")
        text = self._utf8_decoder.decode(chunk, final=False)
        return self.feed_text(text)

    def feed_text(self, chunk: str) -> str:
        if type(chunk) is not str:
            raise TypeError("feed_text requires exact built-in str")
        if not chunk:
            return ""
        buf = self._holdback + chunk
        self._holdback = ""
        out_parts: List[str] = []
        i = 0
        n = len(buf)
        while i < n:
            bracket = buf.find("[", i)
            if bracket == -1:
                out_parts.append(buf[i:])
                break
            if bracket > i:
                out_parts.append(buf[i:bracket])
            close = buf.find("]", bracket + 1, bracket + self.max_placeholder_len)
            if close == -1:
                # Check length BEFORE slicing to avoid quadratic suffix copying on '['*N
                if (n - bracket) < self.max_placeholder_len:
                    rem = buf[bracket:]
                    if "\n" not in rem and " " not in rem:
                        self._holdback = rem
                        break
                out_parts.append("[")
                i = bracket + 1
                continue
            candidate = buf[bracket : close + 1]
            if _PLACEHOLDER_EXACT_RE.fullmatch(candidate):
                out_parts.append(
                    _restore_string_authorized(
                        candidate,
                        self.trace_id,
                        self.engine,
                        self.field_kind,
                        self.disclosure_authorizer,
                    )
                )
                i = close + 1
            else:
                # Emit literal '[' and continue scanning in case another '[' lies inside
                out_parts.append("[")
                i = bracket + 1
        return "".join(out_parts)

    def finish(self) -> str:
        tail = self._utf8_decoder.decode(b"", final=True)
        out = self.feed_text(tail) if tail else ""
        if self._holdback:
            out += _restore_string_authorized(
                self._holdback,
                self.trace_id,
                self.engine,
                self.field_kind,
                self.disclosure_authorizer,
            )
            self._holdback = ""
        return out


@dataclass
class _ToolCallBuffer:
    call_id: str
    name: str
    chunks: List[str] = field(default_factory=list)
    byte_len: int = 0
    finalized: bool = False
    has_explicit_empty_input: bool = False


class StructuredStreamUnmasker:
    """
    Protocol-aware structured SSE/response unmasker for OpenAI & Anthropic.
    Never performs raw SSE-wide string substitution.
    """

    def __init__(
        self,
        zeroleak_engine: ZeroLeak,
        trace_id: str,
        protocol: str,
        *,
        disclosure_authorizer: Optional[Callable[[str, str, str], bool]] = None,
        max_tool_arg_bytes: int = DEFAULT_MAX_TOOL_ARG_BYTES,
        max_aggregate_tool_arg_bytes: int = DEFAULT_MAX_AGG_TOOL_ARG_BYTES,
    ):
        if protocol not in ("openai", "anthropic"):
            raise ValueError("protocol must be 'openai' or 'anthropic'")
        if type(max_tool_arg_bytes) is not int or max_tool_arg_bytes < 1:
            raise ValueError("max_tool_arg_bytes must be a positive exact int")
        if type(max_aggregate_tool_arg_bytes) is not int or max_aggregate_tool_arg_bytes < max_tool_arg_bytes:
            raise ValueError("max_aggregate_tool_arg_bytes must be >= max_tool_arg_bytes")
        self.engine = zeroleak_engine
        self.trace_id = trace_id
        self.protocol = protocol
        self.disclosure_authorizer = disclosure_authorizer
        self.max_tool_arg_bytes = max_tool_arg_bytes
        self.max_aggregate_tool_arg_bytes = max_aggregate_tool_arg_bytes

        self._agg_tool_bytes = 0
        self._text_unmaskers: Dict[Tuple[Any, ...], TextDeltaUnmasker] = {}
        self._tool_buffers: Dict[Tuple[Any, ...], _ToolCallBuffer] = {}
        self._anthropic_block_types: Dict[Tuple[str, int], str] = {}
        self._anthropic_message_id: Optional[str] = None

    def _get_text_unmasker(self, key: Tuple[Any, ...]) -> TextDeltaUnmasker:
        um = self._text_unmaskers.get(key)
        if um is None:
            um = TextDeltaUnmasker(
                self.engine,
                self.trace_id,
                field_kind="text",
                disclosure_authorizer=self.disclosure_authorizer,
            )
            self._text_unmaskers[key] = um
        return um

    def _parse_and_restore_tool_json(
        self, raw_json: str, *, budget: Optional[List[int]] = None
    ) -> str:
        if not raw_json or not raw_json.strip(" \t\r\n"):
            raise StreamToolJsonError("Empty or missing tool-call JSON arguments")
        if parse_json_strict is None:
            raise StreamToolJsonError("Strict JSON parser (zeromcp_jcs) unavailable")
        try:
            parsed = parse_json_strict(raw_json)
        except (JCSValidationError, ValueError, TypeError) as exc:
            raise StreamToolJsonError(f"Malformed or non-strict tool-call JSON: {exc}") from exc
        if type(parsed) is not dict:
            raise StreamToolJsonError("Tool-call JSON arguments must decode to a JSON object")
        restored = _restore_json_values_iterative(
            parsed,
            self.trace_id,
            self.engine,
            "tool_arg",
            self.disclosure_authorizer,
            budget=budget,
        )
        return json.dumps(restored, ensure_ascii=False, separators=(",", ":"))

    def _check_and_reserve_tool_bytes(self, frag_bytes: int, current_buf_bytes: int = 0) -> None:
        if current_buf_bytes + frag_bytes > self.max_tool_arg_bytes:
            raise StreamToolJsonError(f"Tool-call argument buffer exceeded {self.max_tool_arg_bytes} bytes")
        if self._agg_tool_bytes + frag_bytes > self.max_aggregate_tool_arg_bytes:
            raise StreamToolJsonError(
                f"Aggregate tool-call argument buffer exceeded {self.max_aggregate_tool_arg_bytes} bytes"
            )

    def _append_tool_delta(self, key: Tuple[Any, ...], raw_fragment: str) -> None:
        if type(raw_fragment) is not str:
            raise StreamProtocolError("Tool argument delta fragment must be a built-in str")
        buf = self._tool_buffers[key]
        if buf.finalized:
            raise StreamProtocolError(f"Received tool argument delta after finalization for {key!r}")
        if not raw_fragment:
            # Ignore empty fragments so repeated "" deltas cannot grow buf.chunks unboundedly
            return
        frag_bytes = len(raw_fragment.encode("utf-8"))
        self._check_and_reserve_tool_bytes(frag_bytes, buf.byte_len)
        buf.chunks.append(raw_fragment)
        buf.byte_len += frag_bytes
        self._agg_tool_bytes += frag_bytes

    def _finalize_tool_buffer(self, key: Tuple[Any, ...]) -> Tuple[_ToolCallBuffer, str]:
        buf = self._tool_buffers[key]
        if buf.finalized:
            raise StreamProtocolError(f"Duplicate finalization for tool call {key!r}")
        raw = "".join(buf.chunks)
        if not raw and buf.has_explicit_empty_input:
            self._check_and_reserve_tool_bytes(2, buf.byte_len)
            raw = "{}"
        restored_json = self._parse_and_restore_tool_json(raw)
        buf.finalized = True
        self._agg_tool_bytes = max(0, self._agg_tool_bytes - buf.byte_len)
        buf.chunks.clear()
        return buf, restored_json

    def process_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Processes one decoded SSE JSON event and returns 0..N safe output events."""
        if type(event) is not dict:
            raise StreamProtocolError("Stream event must be a built-in dict")
        if self.protocol == "openai":
            return self._process_openai_event(event)
        return self._process_anthropic_event(event)

    def _process_openai_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        req_id = event.get("id", "default")
        if type(req_id) is not str:
            raise StreamProtocolError("OpenAI event 'id' must be a str")
        choices = event.get("choices")
        if choices is None:
            # Metadata-only chunk (e.g. usage chunk) — passthrough untouched
            return [dict(event)]
        if type(choices) is not list:
            raise StreamProtocolError("OpenAI 'choices' must be a list")

        out_events: List[Dict[str, Any]] = []
        out_choices: List[Dict[str, Any]] = []
        for choice in choices:
            if type(choice) is not dict:
                raise StreamProtocolError("OpenAI choice must be a dict")
            c_idx = choice.get("index", 0)
            if type(c_idx) is not int or c_idx < 0:
                raise StreamProtocolError("OpenAI choice 'index' must be a non-negative exact int")
            delta = choice.get("delta")
            new_choice = dict(choice)
            if type(delta) is dict:
                new_delta = dict(delta)
                # Stream ordinary text content through bounded placeholder-aware unmasker
                if "content" in delta and type(delta["content"]) is str:
                    um = self._get_text_unmasker((req_id, c_idx))
                    new_delta["content"] = um.feed_text(delta["content"])
                # Buffer tool_calls strictly by (req_id, choice_index, tool_call_index)
                if "tool_calls" in delta:
                    tcs = delta["tool_calls"]
                    if type(tcs) is not list:
                        raise StreamProtocolError("OpenAI delta.tool_calls must be a list")
                    for tc in tcs:
                        if type(tc) is not dict:
                            raise StreamProtocolError("OpenAI tool_call delta must be a dict")
                        tc_idx = tc.get("index")
                        if type(tc_idx) is not int or tc_idx < 0:
                            raise StreamProtocolError("OpenAI tool_call 'index' must be a non-negative exact int")
                        key = (req_id, c_idx, tc_idx)
                        fn = tc.get("function")
                        tc_id = tc.get("id")
                        fn_name = fn.get("name") if type(fn) is dict else None
                        if tc_id is not None and type(tc_id) is not str:
                            raise StreamProtocolError("OpenAI tool_call 'id' must be a str")
                        if fn_name is not None and type(fn_name) is not str:
                            raise StreamProtocolError("OpenAI function.name must be a str")
                        if key not in self._tool_buffers:
                            self._tool_buffers[key] = _ToolCallBuffer(
                                call_id=tc_id or "",
                                name=fn_name or "",
                            )
                        else:
                            buf = self._tool_buffers[key]
                            if tc_id is not None:
                                if buf.call_id and tc_id != buf.call_id:
                                    raise StreamProtocolError(
                                        f"Conflicting OpenAI tool_call id mid-stream: {buf.call_id!r} vs {tc_id!r}"
                                    )
                                buf.call_id = tc_id
                            if fn_name is not None:
                                if buf.name and fn_name != buf.name:
                                    raise StreamProtocolError(
                                        f"Conflicting OpenAI function.name mid-stream: {buf.name!r} vs {fn_name!r}"
                                    )
                                buf.name = fn_name
                        if type(fn) is dict and "arguments" in fn and fn["arguments"] is not None:
                            self._append_tool_delta(key, fn["arguments"])
                    # Never emit partial unmasked tool_call deltas upstream
                    del new_delta["tool_calls"]
                # NOTE: reasoning, reasoning_content, encrypted_content, and unknown fields stay verbatim untouched
                new_choice["delta"] = new_delta

            finish_reason = choice.get("finish_reason")
            if finish_reason is not None:
                # Flush text unmasker for this choice
                t_key = (req_id, c_idx)
                if t_key in self._text_unmaskers:
                    tail = self._text_unmaskers.pop(t_key).finish()
                    if tail:
                        cur_d = dict(new_choice.get("delta") or {})
                        cur_d["content"] = (cur_d.get("content") or "") + tail
                        new_choice["delta"] = cur_d
                # Finalize all buffered tool calls for this (req_id, c_idx)
                matching_keys = sorted(
                    [k for k in self._tool_buffers if k[0] == req_id and k[1] == c_idx and not self._tool_buffers[k].finalized],
                    key=lambda k: k[2],
                )
                if matching_keys:
                    finalized_calls: List[Dict[str, Any]] = []
                    for mk in matching_keys:
                        buf, restored_json = self._finalize_tool_buffer(mk)
                        if not buf.call_id or not buf.name:
                            raise StreamProtocolError(
                                f"OpenAI tool_call finalized without non-empty id/name for {mk!r}"
                            )
                        finalized_calls.append({
                            "index": mk[2],
                            "id": buf.call_id,
                            "type": "function",
                            "function": {"name": buf.name, "arguments": restored_json},
                        })
                    cur_d = dict(new_choice.get("delta") or {})
                    cur_d["tool_calls"] = finalized_calls
                    new_choice["delta"] = cur_d

            out_choices.append(new_choice)

        out_event = dict(event)
        out_event["choices"] = out_choices
        out_events.append(out_event)
        return out_events

    def _process_anthropic_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        etype = event.get("type")
        if type(etype) is not str:
            raise StreamProtocolError("Anthropic event missing string 'type'")

        if etype == "message_start":
            msg = event.get("message")
            if type(msg) is dict and type(msg.get("id")) is str:
                self._anthropic_message_id = msg["id"]
            return [dict(event)]

        msg_id = self._anthropic_message_id or "default"

        if etype == "content_block_start":
            idx = event.get("index")
            if type(idx) is not int or idx < 0:
                raise StreamProtocolError("Anthropic content_block_start 'index' must be a non-negative exact int")
            block = event.get("content_block")
            if type(block) is not dict:
                raise StreamProtocolError("Anthropic 'content_block' must be a dict")
            btype = block.get("type")
            if type(btype) is not str:
                raise StreamProtocolError("Anthropic content_block missing string 'type'")
            key = (msg_id, idx)
            if key in self._anthropic_block_types:
                raise StreamProtocolError(f"Duplicate Anthropic content_block_start for {key!r}")
            self._anthropic_block_types[key] = btype
            # Thinking & redacted_thinking and unknown blocks pass through BYTE-FOR-BYTE untouched!
            if btype in ("thinking", "redacted_thinking"):
                return [dict(event)]
            if btype == "tool_use":
                tid = block.get("id")
                tname = block.get("name")
                if type(tid) is not str or not tid or type(tname) is not str or not tname:
                    raise StreamProtocolError("Anthropic tool_use block requires non-empty id and name")
                initial_input = block.get("input")
                if initial_input is not None and type(initial_input) is not dict:
                    raise StreamProtocolError("Anthropic tool_use 'input' must be a dict or null")
                buf = _ToolCallBuffer(
                    call_id=tid,
                    name=tname,
                    has_explicit_empty_input=(type(initial_input) is dict and len(initial_input) == 0),
                )
                self._tool_buffers[key] = buf
                if type(initial_input) is dict and initial_input:
                    self._append_tool_delta(key, json.dumps(initial_input, separators=(",", ":")))
                # Never emit unvalidated/unrestored initial tool input before content_block_stop
                new_block = dict(block)
                new_block["input"] = {}
                new_event = dict(event)
                new_event["content_block"] = new_block
                return [new_event]
            if btype == "text":
                new_event = dict(event)
                if type(block.get("text")) is str and block["text"]:
                    new_block = dict(block)
                    um = self._get_text_unmasker(key)
                    new_block["text"] = um.feed_text(block["text"])
                    new_event["content_block"] = new_block
                return [new_event]
            # Unknown block type: opaque passthrough, zero substitution
            return [dict(event)]

        if etype == "content_block_delta":
            idx = event.get("index")
            if type(idx) is not int or idx < 0:
                raise StreamProtocolError("Anthropic content_block_delta 'index' must be a non-negative exact int")
            delta = event.get("delta")
            if type(delta) is not dict:
                raise StreamProtocolError("Anthropic 'delta' must be a dict")
            key = (msg_id, idx)
            btype = self._anthropic_block_types.get(key)
            dtype = delta.get("type")
            # Validate input_json_delta correlation BEFORE thinking/opaque passthrough
            if dtype == "input_json_delta":
                if btype != "tool_use" or key not in self._tool_buffers:
                    raise StreamProtocolError(f"Orphaned or invalid input_json_delta for block {key!r}")
                partial = delta.get("partial_json", "")
                self._append_tool_delta(key, partial)
                # Suppress partial tool JSON emission until content_block_stop validates & restores
                return []
            # Signed thinking & redacted thinking deltas NEVER touched or reordered!
            if btype in ("thinking", "redacted_thinking") or dtype in ("thinking_delta", "signature_delta"):
                return [dict(event)]
            if btype == "text" and dtype == "text_delta":
                txt = delta.get("text", "")
                if type(txt) is not str:
                    raise StreamProtocolError("Anthropic text_delta.text must be a str")
                new_delta = dict(delta)
                new_delta["text"] = self._get_text_unmasker(key).feed_text(txt)
                new_event = dict(event)
                new_event["delta"] = new_delta
                return [new_event]
            # Unknown delta/block type: opaque passthrough, zero substitution
            return [dict(event)]

        if etype == "content_block_stop":
            idx = event.get("index")
            if type(idx) is not int or idx < 0:
                raise StreamProtocolError("Anthropic content_block_stop 'index' must be a non-negative exact int")
            key = (msg_id, idx)
            btype = self._anthropic_block_types.get(key)
            out_events: List[Dict[str, Any]] = []
            if btype == "text" and key in self._text_unmaskers:
                tail = self._text_unmaskers.pop(key).finish()
                if tail:
                    out_events.append({
                        "type": "content_block_delta",
                        "index": idx,
                        "delta": {"type": "text_delta", "text": tail},
                    })
            elif btype == "tool_use" and key in self._tool_buffers and not self._tool_buffers[key].finalized:
                _buf, restored_json = self._finalize_tool_buffer(key)
                out_events.append({
                    "type": "content_block_delta",
                    "index": idx,
                    "delta": {"type": "input_json_delta", "partial_json": restored_json},
                })
            out_events.append(dict(event))
            return out_events

        return [dict(event)]

    def finalize(self) -> None:
        """Verifies no unclosed tool-call JSON buffers or unflushed text holdback remain at stream EOF."""
        for key, buf in self._tool_buffers.items():
            if not buf.finalized:
                raise StreamToolJsonError(f"Incomplete tool-call JSON buffer at stream EOF for {key!r}")
        for key, um in self._text_unmaskers.items():
            if um._holdback:
                raise StreamProtocolError(f"Unflushed text holdback at stream EOF for {key!r}")

    def unmask_non_streaming_response(self, response: Dict[str, Any]) -> Dict[str, Any]:
        """Restores authorized placeholders inside a complete OpenAI or Anthropic JSON response."""
        if type(response) is not dict:
            raise StreamProtocolError("Response must be a built-in dict")
        local_agg_bytes = 0
        out_budget = [_MAX_UNMASK_CHARS]

        def _charge_arg_bytes(raw_str: str) -> None:
            nonlocal local_agg_bytes
            b = len(raw_str.encode("utf-8"))
            if b > self.max_tool_arg_bytes:
                raise StreamToolJsonError(f"Tool-call argument exceeded {self.max_tool_arg_bytes} bytes")
            if local_agg_bytes + b > self.max_aggregate_tool_arg_bytes:
                raise StreamToolJsonError(
                    f"Aggregate tool-call arguments exceeded {self.max_aggregate_tool_arg_bytes} bytes"
                )
            local_agg_bytes += b

        if self.protocol == "openai":
            out = dict(response)
            choices = response.get("choices")
            if type(choices) is list:
                new_choices = []
                for c in choices:
                    if type(c) is not dict:
                        new_choices.append(c)
                        continue
                    nc = dict(c)
                    msg = c.get("message")
                    if type(msg) is dict:
                        nm = dict(msg)
                        if type(msg.get("content")) is str:
                            nm["content"] = _restore_string_authorized(
                                msg["content"], self.trace_id, self.engine, "text", self.disclosure_authorizer, budget=out_budget
                            )
                        if type(msg.get("tool_calls")) is list:
                            new_tcs = []
                            for tc in msg["tool_calls"]:
                                if type(tc) is not dict:
                                    raise StreamProtocolError("OpenAI tool_call entry must be a dict")
                                ntc = dict(tc)
                                fn = tc.get("function")
                                if type(fn) is not dict:
                                    raise StreamProtocolError("OpenAI tool_call missing function object")
                                args = fn.get("arguments")
                                if type(args) is not str:
                                    raise StreamProtocolError("OpenAI function.arguments must be a JSON string")
                                _charge_arg_bytes(args)
                                nfn = dict(fn)
                                nfn["arguments"] = self._parse_and_restore_tool_json(args, budget=out_budget)
                                ntc["function"] = nfn
                                new_tcs.append(ntc)
                            nm["tool_calls"] = new_tcs
                        nc["message"] = nm
                    new_choices.append(nc)
                out["choices"] = new_choices
            return out

        # Anthropic non-streaming response: preserve thinking/redacted_thinking/unknown blocks untouched
        out = dict(response)
        content = response.get("content")
        if type(content) is list:
            new_blocks = []
            for blk in content:
                if type(blk) is not dict:
                    new_blocks.append(blk)
                    continue
                btype = blk.get("type")
                if btype in ("thinking", "redacted_thinking"):
                    new_blocks.append(dict(blk))
                elif btype == "text" and type(blk.get("text")) is str:
                    nb = dict(blk)
                    nb["text"] = _restore_string_authorized(
                        blk["text"], self.trace_id, self.engine, "text", self.disclosure_authorizer, budget=out_budget
                    )
                    new_blocks.append(nb)
                elif btype == "tool_use":
                    inp = blk.get("input")
                    if type(inp) is not dict:
                        raise StreamProtocolError("Anthropic tool_use 'input' must be a dict")
                    _charge_arg_bytes(json.dumps(inp, separators=(",", ":")))
                    nb = dict(blk)
                    nb["input"] = _restore_json_values_iterative(
                        inp, self.trace_id, self.engine, "tool_arg", self.disclosure_authorizer, budget=out_budget
                    )
                    new_blocks.append(nb)
                else:
                    # Unknown block type: verbatim passthrough
                    new_blocks.append(dict(blk))
            out["content"] = new_blocks
        return out


__all__ = [
    "ShadowSegmentMap",
    "MappedSpan",
    "ThreeRepMaskResult",
    "UnmappableProvenanceError",
    "StreamToolJsonError",
    "StreamProtocolError",
    "build_shadow_segments",
    "ThreeRepMasker",
    "TextDeltaUnmasker",
    "StructuredStreamUnmasker",
]

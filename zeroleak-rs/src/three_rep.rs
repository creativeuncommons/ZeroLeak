//! ZeroLeak v2.0 Gate G2 — Pure-Rust Unicode 15.0.0 3-Representation NFKC + `Cf` Provenance
//!
//! Zero new Cargo dependencies: built exclusively on Rust `std` + generated static
//! `unicode_tables.rs` extracted from Unicode 15.0.0. Matches `zeroleak_v2.py` exactly:
//!   1. NFKC normalization (recursive NFKD + Hangul decomposition + CCC sort + NFC compose)
//!   2. Unicode `Cf` format-character removal
//!   3. Monotonic normalization-segment provenance map (char & UTF-8 byte spans)

use crate::unicode_tables::{CCC_RANGES, COMP_PAIRS, NFKD_DATA, NFKD_INDEX, CF_RANGES, UNICODE_VERSION};

const HANGUL_S_BASE: u32 = 0xAC00;
const HANGUL_L_BASE: u32 = 0x1100;
const HANGUL_V_BASE: u32 = 0x1161;
const HANGUL_T_BASE: u32 = 0x11A7;
const HANGUL_L_COUNT: u32 = 19;
const HANGUL_V_COUNT: u32 = 21;
const HANGUL_T_COUNT: u32 = 28;
const HANGUL_N_COUNT: u32 = HANGUL_V_COUNT * HANGUL_T_COUNT; // 588
const HANGUL_S_COUNT: u32 = HANGUL_L_COUNT * HANGUL_N_COUNT; // 11172

pub fn unicode_version() -> &'static str {
    UNICODE_VERSION
}

pub fn is_cf(cp: u32) -> bool {
    CF_RANGES
        .binary_search_by(|&(s, e)| {
            if cp < s {
                std::cmp::Ordering::Greater
            } else if cp > e {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

pub fn combining_class(cp: u32) -> u8 {
    match CCC_RANGES.binary_search_by(|&(s, e, _)| {
        if cp < s {
            std::cmp::Ordering::Greater
        } else if cp > e {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    }) {
        Ok(idx) => CCC_RANGES[idx].2,
        Err(_) => 0,
    }
}

fn decompose_nfkd_cp(cp: u32, out: &mut Vec<u32>) {
    if cp >= HANGUL_S_BASE && cp < HANGUL_S_BASE + HANGUL_S_COUNT {
        let s_idx = cp - HANGUL_S_BASE;
        let l = HANGUL_L_BASE + s_idx / HANGUL_N_COUNT;
        let v = HANGUL_V_BASE + (s_idx % HANGUL_N_COUNT) / HANGUL_T_COUNT;
        let t = HANGUL_T_BASE + (s_idx % HANGUL_T_COUNT);
        out.push(l);
        out.push(v);
        if t != HANGUL_T_BASE {
            out.push(t);
        }
        return;
    }
    if let Ok(idx) = NFKD_INDEX.binary_search_by_key(&cp, |&(c, _, _)| c) {
        let (_, off, len) = NFKD_INDEX[idx];
        let slice = &NFKD_DATA[off as usize..(off as usize + len as usize)];
        for &sub in slice {
            decompose_nfkd_cp(sub, out);
        }
    } else {
        out.push(cp);
    }
}

fn compose_pair(a: u32, b: u32) -> Option<u32> {
    // Algorithmic Hangul L + V -> LV
    if (HANGUL_L_BASE..HANGUL_L_BASE + HANGUL_L_COUNT).contains(&a)
        && (HANGUL_V_BASE..HANGUL_V_BASE + HANGUL_V_COUNT).contains(&b)
    {
        let l_idx = a - HANGUL_L_BASE;
        let v_idx = b - HANGUL_V_BASE;
        return Some(HANGUL_S_BASE + (l_idx * HANGUL_V_COUNT + v_idx) * HANGUL_T_COUNT);
    }
    // Algorithmic Hangul LV + T -> LVT
    if (HANGUL_S_BASE..HANGUL_S_BASE + HANGUL_S_COUNT).contains(&a)
        && ((a - HANGUL_S_BASE) % HANGUL_T_COUNT == 0)
        && (HANGUL_T_BASE + 1..HANGUL_T_BASE + HANGUL_T_COUNT).contains(&b)
    {
        return Some(a + (b - HANGUL_T_BASE));
    }
    match COMP_PAIRS.binary_search_by_key(&(a, b), |&(x, y, _)| (x, y)) {
        Ok(idx) => Some(COMP_PAIRS[idx].2),
        Err(_) => None,
    }
}

/// Exact UAX #15 NFKC normalization matching Python `unicodedata.normalize("NFKC", s)`.
pub fn nfkc_normalize(s: &str) -> String {
    let mut decomp: Vec<u32> = Vec::with_capacity(s.len());
    for ch in s.chars() {
        decompose_nfkd_cp(ch as u32, &mut decomp);
    }
    // Canonical ordering (stable insertion sort over non-zero CCC runs)
    let mut i = 0;
    while i < decomp.len() {
        if combining_class(decomp[i]) == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < decomp.len() && combining_class(decomp[i]) != 0 {
            i += 1;
        }
        let run = &mut decomp[start..i];
        run.sort_by_key(|&c| combining_class(c));
    }
    // Canonical composition per UAX #15 D117
    let mut out: Vec<u32> = Vec::with_capacity(decomp.len());
    if !decomp.is_empty() {
        let mut starter_pos: Option<usize> = None;
        let mut last_cc: u8 = 0;
        for cp in decomp {
            let cc = combining_class(cp);
            if let Some(sp) = starter_pos {
                let starter = out[sp];
                if last_cc < cc || last_cc == 0 {
                    if let Some(composed) = compose_pair(starter, cp) {
                        out[sp] = composed;
                        continue;
                    }
                }
            }
            if cc == 0 {
                starter_pos = Some(out.len());
            }
            last_cc = cc;
            out.push(cp);
        }
    }
    let mut res = String::with_capacity(s.len());
    for cp in out {
        if let Some(ch) = char::from_u32(cp) {
            res.push(ch);
        }
    }
    res
}

fn is_hangul_pair_composable(prev_cp: u32, cur_cp: u32) -> bool {
    if (HANGUL_L_BASE..HANGUL_L_BASE + HANGUL_L_COUNT).contains(&prev_cp)
        && (HANGUL_V_BASE..HANGUL_V_BASE + HANGUL_V_COUNT).contains(&cur_cp)
    {
        return true;
    }
    if (HANGUL_V_BASE..HANGUL_V_BASE + HANGUL_V_COUNT).contains(&prev_cp)
        && (HANGUL_T_BASE + 1..HANGUL_T_BASE + HANGUL_T_COUNT).contains(&cur_cp)
    {
        return true;
    }
    if (HANGUL_S_BASE..HANGUL_S_BASE + HANGUL_S_COUNT).contains(&prev_cp)
        && ((prev_cp - HANGUL_S_BASE) % HANGUL_T_COUNT == 0)
        && (HANGUL_T_BASE + 1..HANGUL_T_BASE + HANGUL_T_COUNT).contains(&cur_cp)
    {
        return true;
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowSegmentMap {
    pub original: String,
    pub detection_shadow: String,
    pub unicode_version: &'static str,
    pub shadow_to_orig_char: Vec<(usize, usize)>,
    pub shadow_to_orig_byte: Vec<(usize, usize)>,
}

impl ShadowSegmentMap {
    pub fn map_shadow_span(&self, shadow_start: usize, shadow_end: usize) -> Result<(usize, usize), &'static str> {
        let len = self.shadow_to_orig_char.len();
        if shadow_end <= shadow_start || shadow_end > len {
            return Err("UNMAPPABLE_PROVENANCE");
        }
        Ok((
            self.shadow_to_orig_char[shadow_start].0,
            self.shadow_to_orig_char[shadow_end - 1].1,
        ))
    }

    pub fn map_shadow_span_bytes(&self, shadow_start: usize, shadow_end: usize) -> Result<(usize, usize), &'static str> {
        let len = self.shadow_to_orig_byte.len();
        if shadow_end <= shadow_start || shadow_end > len {
            return Err("UNMAPPABLE_PROVENANCE");
        }
        Ok((
            self.shadow_to_orig_byte[shadow_start].0,
            self.shadow_to_orig_byte[shadow_end - 1].1,
        ))
    }
}

/// Returns true if the first codepoint of `cp`'s NFKD decomposition has non-zero combining class.
fn starts_with_non_starter_nfkd(cp: u32) -> bool {
    let mut tmp: Vec<u32> = Vec::with_capacity(4);
    decompose_nfkd_cp(cp, &mut tmp);
    tmp.first().map_or(false, |&first| combining_class(first) != 0)
}

/// Builds the 3-representation provenance map:
///   (1) NFKC normalization with exact segment independence
///   (2) Unicode `Cf` format-character removal
pub fn build_shadow_segments(original: &str) -> Result<ShadowSegmentMap, &'static str> {
    let chars: Vec<char> = original.chars().collect();
    let full_nfkc = nfkc_normalize(original);

    if chars.is_empty() {
        return Ok(ShadowSegmentMap {
            original: String::new(),
            detection_shadow: String::new(),
            unicode_version: UNICODE_VERSION,
            shadow_to_orig_char: Vec::new(),
            shadow_to_orig_byte: Vec::new(),
        });
    }

    // Cumulative UTF-8 byte offsets per char index
    let mut byte_offsets: Vec<usize> = Vec::with_capacity(chars.len() + 1);
    byte_offsets.push(0);
    let mut run_b = 0usize;
    for &ch in &chars {
        run_b += ch.len_utf8();
        byte_offsets.push(run_b);
    }

    // Initial candidate segments (treat chars whose NFKD starts with CCC != 0 as continuations,
    // preventing quadratic merging on chars like U+0F73 + U+FF9E*)
    let mut segments: Vec<(usize, usize)> = Vec::new();
    let mut seg_start = 0usize;
    let mut prev_cp = chars[0] as u32;
    for i in 1..chars.len() {
        let cp = chars[i] as u32;
        if combining_class(cp) != 0
            || starts_with_non_starter_nfkd(cp)
            || is_hangul_pair_composable(prev_cp, cp)
        {
            prev_cp = cp;
            continue;
        }
        segments.push((seg_start, i));
        seg_start = i;
        prev_cp = cp;
    }
    segments.push((seg_start, chars.len()));

    let mut seg_nfkc: Vec<String> = segments
        .iter()
        .map(|&(s, e)| nfkc_normalize(&original[byte_offsets[s]..byte_offsets[e]]))
        .collect();

    // Iteratively merge any interacting composition boundaries (bounded to 32 passes, then collapse)
    const MAX_MERGE_PASSES: usize = 32;
    let mut merges = 0usize;
    while seg_nfkc.concat() != full_nfkc {
        merges += 1;
        if merges > MAX_MERGE_PASSES || segments.len() <= 1 {
            segments = vec![(0, chars.len())];
            seg_nfkc = vec![full_nfkc.clone()];
            break;
        }
        let mut merged = false;
        let mut new_segs: Vec<(usize, usize)> = Vec::new();
        let mut new_nfkc: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < segments.len() {
            if i + 1 < segments.len() {
                let (s1, _e1) = segments[i];
                let (_s2, e2) = segments[i + 1];
                let comb = nfkc_normalize(&original[byte_offsets[s1]..byte_offsets[e2]]);
                if comb != format!("{}{}", seg_nfkc[i], seg_nfkc[i + 1]) {
                    new_segs.push((s1, e2));
                    new_nfkc.push(comb);
                    i += 2;
                    merged = true;
                    continue;
                }
            }
            new_segs.push(segments[i]);
            new_nfkc.push(seg_nfkc[i].clone());
            i += 1;
        }
        if !merged {
            segments = vec![(0, chars.len())];
            seg_nfkc = vec![full_nfkc.clone()];
            break;
        }
        segments = new_segs;
        seg_nfkc = new_nfkc;
    }

    let mut detection_shadow = String::with_capacity(full_nfkc.len());
    let mut shadow_to_orig_char: Vec<(usize, usize)> = Vec::new();
    let mut shadow_to_orig_byte: Vec<(usize, usize)> = Vec::new();
    for (&(s, e), norm) in segments.iter().zip(seg_nfkc.iter()) {
        let b_span = (byte_offsets[s], byte_offsets[e]);
        let c_span = (s, e);
        for ch in norm.chars() {
            if is_cf(ch as u32) {
                continue;
            }
            detection_shadow.push(ch);
            shadow_to_orig_char.push(c_span);
            shadow_to_orig_byte.push(b_span);
        }
    }

    let expected_shadow: String = full_nfkc.chars().filter(|&c| !is_cf(c as u32)).collect();
    if detection_shadow != expected_shadow {
        return Err("UNMAPPABLE_PROVENANCE");
    }

    Ok(ShadowSegmentMap {
        original: original.to_string(),
        detection_shadow,
        unicode_version: UNICODE_VERSION,
        shadow_to_orig_char,
        shadow_to_orig_byte,
    })
}

/// Replaces mapped original char spans in `original` (merging overlaps) with `placeholder`.
pub fn redact_original_span(original: &str, orig_char_start: usize, orig_char_end: usize, placeholder: &str) -> Result<String, &'static str> {
    let chars: Vec<char> = original.chars().collect();
    if orig_char_end <= orig_char_start || orig_char_end > chars.len() {
        return Err("UNMAPPABLE_PROVENANCE");
    }
    let mut out = String::with_capacity(original.len() + placeholder.len());
    for &c in &chars[..orig_char_start] {
        out.push(c);
    }
    out.push_str(placeholder);
    for &c in &chars[orig_char_end..] {
        out.push(c);
    }
    Ok(out)
}

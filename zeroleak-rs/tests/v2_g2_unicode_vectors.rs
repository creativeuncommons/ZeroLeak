use std::fs;
use std::path::PathBuf;

use serde_json::Value;
use zeroleak::three_rep::{
    build_shadow_segments, nfkc_normalize, redact_original_span, unicode_version,
};

fn load_vectors() -> Value {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        manifest_dir.join("../../../tests/conformance_vectors/v2_core_vectors.json"),
        manifest_dir.join("../../EcosystemConvergenceSuite/tests/conformance_vectors/v2_core_vectors.json"),
        manifest_dir.join("tests/v2_core_vectors.json"),
    ];
    let path = candidates
        .iter()
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("v2_core_vectors.json not found in {:?}", candidates));
    let raw = fs::read_to_string(path).expect("failed to read v2_core_vectors.json");
    serde_json::from_str(&raw).expect("failed to parse v2_core_vectors.json")
}

#[test]
fn test_unicode_15_shadow_segments_conformance_vectors() {
    assert_eq!(unicode_version(), "15.0.0");
    let v = load_vectors();
    let cases = v["unicode_normalization_segments"]
        .as_array()
        .expect("missing unicode_normalization_segments");
    assert!(!cases.is_empty());

    for case in cases {
        let id = case["id"].as_str().unwrap();
        let original = case["original"].as_str().unwrap();
        let expected_shadow = case["expected_shadow"].as_str().unwrap();
        let smap = build_shadow_segments(original)
            .unwrap_or_else(|e| panic!("build_shadow_segments failed on {}: {}", id, e));
        assert_eq!(
            smap.detection_shadow, expected_shadow,
            "detection_shadow mismatch on {}",
            id
        );
        assert_eq!(
            smap.shadow_to_orig_char.len(),
            smap.detection_shadow.chars().count(),
            "char span map length mismatch on {}",
            id
        );
        assert_eq!(
            smap.shadow_to_orig_byte.len(),
            smap.detection_shadow.chars().count(),
            "byte span map length mismatch on {}",
            id
        );

        if let Some(span) = case.get("shadow_match_span").and_then(|x| x.as_array()) {
            let ss = span[0].as_u64().unwrap() as usize;
            let se = span[1].as_u64().unwrap() as usize;
            let (os, oe) = smap
                .map_shadow_span(ss, se)
                .unwrap_or_else(|e| panic!("map_shadow_span failed on {}: {}", id, e));
            let exp_span = case["expected_original_span"].as_array().unwrap();
            assert_eq!(
                (os, oe),
                (
                    exp_span[0].as_u64().unwrap() as usize,
                    exp_span[1].as_u64().unwrap() as usize
                ),
                "original span mismatch on {}",
                id
            );

            let exp_redacted = case["expected_redacted_transport"].as_str().unwrap();
            // Extract placeholder from expected_redacted_transport between '[' and ']'
            let ps = exp_redacted.find('[').unwrap();
            let pe = exp_redacted.find(']').unwrap() + 1;
            let placeholder = &exp_redacted[ps..pe];
            let redacted = redact_original_span(original, os, oe, placeholder)
                .unwrap_or_else(|e| panic!("redact_original_span failed on {}: {}", id, e));
            assert_eq!(redacted, exp_redacted, "redacted transport mismatch on {}", id);

            // Also verify byte span maps to exact same UTF-8 slice
            let (bs, be) = smap
                .map_shadow_span_bytes(ss, se)
                .unwrap_or_else(|e| panic!("map_shadow_span_bytes failed on {}: {}", id, e));
            let orig_char_slice: String = original.chars().skip(os).take(oe - os).collect();
            assert_eq!(
                &original[bs..be],
                orig_char_slice,
                "byte span slice mismatch on {}",
                id
            );
        }
    }
}

#[test]
fn test_nfkc_normalize_tricky_samples() {
    assert_eq!(nfkc_normalize(""), "");
    assert_eq!(nfkc_normalize("con\u{fb01}dential"), "confidential");
    assert_eq!(nfkc_normalize("\u{ff11}\u{ff12}\u{ff13}"), "123");
    assert_eq!(nfkc_normalize("e\u{0301}\u{0323}"), "\u{1eb9}\u{0301}");
    assert_eq!(nfkc_normalize("\u{1112}\u{1161}\u{11ab}"), "\u{d55c}");
    assert_eq!(nfkc_normalize("a\u{200b}b"), "a\u{200b}b");
    assert_eq!(nfkc_normalize("e\u{200b}\u{0301}"), "e\u{200b}\u{0301}");
    assert_eq!(nfkc_normalize("\u{00c5}"), "\u{00c5}");
    assert_eq!(nfkc_normalize("\u{212b}"), "\u{00c5}"); // Angstrom sign -> A-ring
    assert_eq!(nfkc_normalize("\u{03d4}"), "\u{03ab}"); // Greek upsilon hook+diaeresis
    assert_eq!(nfkc_normalize("\u{fb03}"), "ffi");
    assert_eq!(nfkc_normalize("2\u{2075}"), "25");
    assert_eq!(
        nfkc_normalize("ok \u{1f468}\u{200d}\u{1f4bb} done"),
        "ok \u{1f468}\u{200d}\u{1f4bb} done"
    );
    // Multi-char NFKC ordering / blocking / Hangul boundaries / non-starter NFKD sequences
    assert_eq!(nfkc_normalize("a\u{0300}\u{0315}\u{0301}"), "\u{00e0}\u{0301}\u{0315}");
    assert_eq!(nfkc_normalize("a\u{0316}\u{0323}\u{0302}"), "\u{00e2}\u{0316}\u{0323}");
    assert_eq!(nfkc_normalize("\u{0f73}\u{ff9e}\u{ff9e}"), "\u{3099}\u{3099}\u{0f71}\u{0f72}");
    // Adversarial U+0F73 + U+FF9E*5000 must stay linear (zero quadratic merge blowup)
    let adv = format!("\u{0f73}{}", "\u{ff9e}".repeat(5000));
    let adv_map = build_shadow_segments(&adv).expect("adversarial sequence must succeed");
    assert_eq!(adv_map.shadow_to_orig_char.len(), adv_map.detection_shadow.chars().count());
    assert_eq!(nfkc_normalize("\u{1100}\u{1161}\u{11a8}\u{200b}\u{1161}"), "\u{ac01}\u{200b}\u{1161}");
}

#[test]
fn test_differential_python_rust_nfkc_sequences() {
    let v = load_vectors();
    let cases = v["gate_g2_conformance"]["unicode_sequence_parity"]
        .as_array()
        .expect("missing unicode_sequence_parity");
    assert!(cases.len() >= 20);
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let orig = case["original"].as_str().unwrap();
        let exp_shadow = case["expected_shadow"].as_str().unwrap();
        let exp_spans: Vec<(usize, usize)> = case["expected_char_spans"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                let arr = p.as_array().unwrap();
                (arr[0].as_u64().unwrap() as usize, arr[1].as_u64().unwrap() as usize)
            })
            .collect();
        let smap = build_shadow_segments(orig)
            .unwrap_or_else(|e| panic!("build_shadow_segments failed on {}: {}", id, e));
        assert_eq!(smap.detection_shadow, exp_shadow, "shadow mismatch on {}", id);
        assert_eq!(smap.shadow_to_orig_char, exp_spans, "char spans mismatch on {}", id);
    }
}

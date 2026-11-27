use std::env;
use std::process;
use zeroleak::ZeroLeak;

fn escape_terminal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if code < 0x20 || (0x7f..=0x9f).contains(&code) => {
                out.push_str(&format!("\\x{:02x}", code));
            }
            '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{200e}' | '\u{200f}' | '\u{feff}' => {
                out.push_str(&format!("\\u{:04x}", code));
            }
            _ => out.push(ch),
        }
    }
    out
}

fn print_usage() {
    println!("ZeroLeak: Ultra-fast, zero-overhead reversible PII & secrets sanitization engine (Rust)");
    println!("\nUsage:");
    println!("  zeroleak --test <text> [--mode enforce|observe] [--unsafe-show-plaintext]");
    println!("  zeroleak --list-entities        List all supported entity detectors");
    println!("  zeroleak --print-config         Print active runtime configuration");
    println!("  zeroleak --firewall-test <text> Test prompt injection firewall");
    println!("  zeroleak --help                 Print this help menu");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return;
    }

    let mut mode = "enforce".to_string();
    let mut unsafe_show_plaintext = false;
    let mut positional_cmd: Option<&str> = None;
    let mut operand: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_usage();
                return;
            }
            "--unsafe-show-plaintext" => {
                unsafe_show_plaintext = true;
            }
            "--mode" => {
                if i + 1 >= args.len() {
                    eprintln!("Error: --mode requires 'enforce' or 'observe'.");
                    process::exit(2);
                }
                i += 1;
                let m = args[i].as_str();
                if m != "enforce" && m != "observe" {
                    eprintln!("Error: invalid --mode '{}'; expected 'enforce' or 'observe'.", m);
                    process::exit(2);
                }
                mode = m.to_string();
            }
            "--list-entities" | "--print-config" => {
                if positional_cmd.is_some() {
                    eprintln!("Error: conflicting command flag '{}'.", args[i]);
                    process::exit(2);
                }
                positional_cmd = Some(args[i].as_str());
            }
            "--test" | "--firewall-test" => {
                if positional_cmd.is_some() {
                    eprintln!("Error: conflicting command flag '{}'.", args[i]);
                    process::exit(2);
                }
                if i + 1 >= args.len() {
                    eprintln!("Error: {} requires an input string.", args[i]);
                    process::exit(2);
                }
                positional_cmd = Some(args[i].as_str());
                i += 1;
                operand = Some(args[i].clone());
            }
            other => {
                eprintln!("Unknown argument: {}", other);
                print_usage();
                process::exit(2);
            }
        }
        i += 1;
    }

    let engine = ZeroLeak::new(&mode, None, None, 1800);

    match positional_cmd {
        Some("--list-entities") => {
            println!("\nSupported ZeroLeak Entity Detectors (Rust):");
            let mut list: Vec<&String> = engine.enabled_entities.iter().collect();
            list.sort();
            for item in list {
                println!("  • {}", item);
            }
            println!("\nDefault Allowlist (Rust):");
            let mut allows: Vec<&String> = engine.allowlist.iter().collect();
            allows.sort();
            for allow in allows {
                println!("  • {}", allow);
            }
        }
        Some("--print-config") => {
            println!("\nZeroLeak Runtime Configuration (Rust):");
            println!("  • Version:         0.1.0");
            println!("  • Mode:            {}", engine.mode);
            println!("  • Active Entities: {}", engine.enabled_entities.len());
            println!("  • Allowlist Count: {}", engine.allowlist.len());
            println!("  • Storage:         Ephemeral RAM_ONLY (Zero Disk Writes)");
        }
        Some("--firewall-test") => {
            let input = operand.unwrap_or_default();
            let sanitized = engine.sanitize_tool_output(&input);
            println!("\nTesting Inter-Agent Prompt Injection Firewall (Rust):");
            println!(
                "Input Preview (escaped, len={}):\n  {}",
                input.chars().count(),
                escape_terminal_text(&input)
            );
            println!("\nSanitized Output (escaped):\n  {}\n", escape_terminal_text(&sanitized));
        }
        Some("--test") => {
            let input = operand.unwrap_or_default();
            let trace_id = format!("test_rs_{:x}", rand::random::<u32>());
            println!(
                "\n--- [ZeroLeak Quick-Test (Rust)] (Trace: {}, Mode: {}) ---",
                trace_id,
                engine.mode.to_uppercase()
            );
            if unsafe_show_plaintext {
                println!(
                    "Original Plaintext (unsafe flag enabled):\n  {}\n",
                    escape_terminal_text(&input)
                );
            }

            if engine.mode == "observe" {
                let _ = engine.mask(&input, Some(&trace_id));
                println!("Observe-Mode Result:\n  Dry-run complete — original input returned unchanged; masking & restitution skipped.");
                if let Some(r) = engine.get_audit_receipt(&trace_id) {
                    println!(" Detections Found:     {}", r.types_detected.values().sum::<usize>());
                }
                return;
            }

            let masked = engine.mask(&input, Some(&trace_id));
            println!("Masked (Safe for LLM Boundary):\n  {}\n", escape_terminal_text(&masked));

            let entries = engine.vault.get_session_entries(&trace_id);
            if unsafe_show_plaintext {
                println!(
                    "Ephemeral Session Vault ({} tokens captured in RAM; raw values shown via --unsafe-show-plaintext):",
                    entries.len()
                );
                for e in &entries {
                    println!("  • {} -> {} ({})", e.token, escape_terminal_text(&e.raw_value), e.entity_type);
                }
            } else {
                println!(
                    "Ephemeral Session Vault ({} tokens captured in RAM; raw values redacted):",
                    entries.len()
                );
                for e in &entries {
                    println!("  • {} ({})", e.token, e.entity_type);
                }
            }

            let restituted = engine.unmask(&masked, &trace_id);
            if unsafe_show_plaintext {
                println!("\nRestituted Plaintext:\n  {}\n", escape_terminal_text(&restituted));
            }

            let fidelity = input == restituted;
            println!(
                "\n100% Roundtrip Fidelity: {} (restituted={} bytes)",
                if fidelity { "✅ PASS" } else { "❌ FAIL" },
                restituted.len()
            );

            if let Some(r) = engine.get_audit_receipt(&trace_id) {
                println!("\n=================================================================");
                println!("          ZEROLEAK SECURITY & COMPLIANCE AUDIT RECEIPT (RUST)");
                println!("=================================================================");
                println!(" Trace ID:             {}", r.trace_id);
                println!(" Execution Mode:       {}", r.mode.to_uppercase());
                println!(" Masked Entities:      {}", r.masked_count);
                println!(" Restituted Tokens:    {}", r.restituted_count);
                println!(" Processing Time:      {:.3} ms", r.duration_ms);
                println!(" Ephemeral Storage:    RAM ONLY (Zero Disk Writes)");
                println!("=================================================================\n");
            }

            if !fidelity {
                process::exit(1);
            }
        }
        _ => {
            print_usage();
        }
    }
}

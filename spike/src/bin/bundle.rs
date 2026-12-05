//! Synthetic 148-rule bundle generator/loader for Step 2d-2c (`modules-dex-elf`).

use separ_yara_spike::{
    generate_synthetic_rules_148, synthetic_clean_buffer, synthetic_matching_buffer,
};
use std::env;
use std::fs;
use std::process::ExitCode;
use std::time::Instant;

fn print_usage(prog: &str) {
    eprintln!("Usage: {prog} gen <out_path> | load <bundle_path>");
}

fn run_gen(out_path: &str) -> Result<(), String> {
    let rules_text = generate_synthetic_rules_148();
    let t_compile = Instant::now();
    let rules = yara_x::compile(rules_text.as_str())
        .map_err(|e| format!("compile failed: {e}"))?;
    let compile_ms = t_compile.elapsed().as_secs_f64() * 1000.0;

    let rule_count = rules.iter().count();
    let serialized = rules
        .serialize()
        .map_err(|e| format!("serialize failed: {e}"))?;
    fs::write(out_path, &serialized)
        .map_err(|e| format!("write {out_path} failed: {e}"))?;

    println!(
        "GEN_OK rules={rule_count} compile_ms={compile_ms:.3} bundle_bytes={} path={out_path}",
        serialized.len()
    );
    Ok(())
}

fn run_load(bundle_path: &str) -> Result<(), String> {
    let bytes = fs::read(bundle_path)
        .map_err(|e| format!("read {bundle_path} failed: {e}"))?;

    let t_deser = Instant::now();
    let rules = yara_x::Rules::deserialize(&bytes)
        .map_err(|e| format!("deserialize failed: {e}"))?;
    let deserialize_ms = t_deser.elapsed().as_secs_f64() * 1000.0;

    let mut scanner = yara_x::Scanner::new(&rules);
    let matching = synthetic_matching_buffer();
    let match_res = scanner
        .scan(&matching)
        .map_err(|e| format!("scan matching buffer failed: {e}"))?;
    let match_count = match_res.matching_rules().len();

    let clean = synthetic_clean_buffer();
    let clean_res = scanner
        .scan(&clean)
        .map_err(|e| format!("scan clean buffer failed: {e}"))?;
    let clean_count = clean_res.matching_rules().len();

    let mut ok = true;
    if match_count == 1 {
        println!("PASS: matching buffer count={match_count}");
    } else {
        println!("FAIL: matching buffer expected=1 actual={match_count}");
        ok = false;
    }

    if clean_count == 0 {
        println!("PASS: clean buffer count={clean_count}");
    } else {
        println!("FAIL: clean buffer expected=0 actual={clean_count}");
        ok = false;
    }

    println!("DESERIALIZE_MS={deserialize_ms:.3} bundle_bytes={}", bytes.len());

    if ok {
        Ok(())
    } else {
        Err("unexpected scan match counts".to_string())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("bundle");
    if args.len() != 3 {
        print_usage(prog);
        return ExitCode::from(2);
    }

    let result = match args[1].as_str() {
        "gen" => run_gen(&args[2]),
        "load" => run_load(&args[2]),
        _ => {
            print_usage(prog);
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            ExitCode::FAILURE
        }
    }
}

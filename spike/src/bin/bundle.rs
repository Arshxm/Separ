//! Synthetic 148-rule bundle generator/loader for Step 2d-2c (`modules-dex-elf`).

use separ_yara_spike::{
    generate_synthetic_rules_148, mem_snapshot, synthetic_bench_buffer, synthetic_clean_buffer,
    synthetic_matching_buffer,
};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

fn print_usage(prog: &str) {
    eprintln!(
        "Usage: {prog} gen <out_path> | load <bundle_path> | bench <bundle_path> <buffer_mb> <warmup> <runs> [hold_secs]"
    );
}

fn format_kb(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "na".to_string())
}

fn print_mem(stage: &str) {
    match mem_snapshot() {
        Some(m) => println!(
            "MEM {stage} vmrss_kb={} vmhwm_kb={} pss_kb={}",
            format_kb(m.vmrss_kb),
            format_kb(m.vmhwm_kb),
            format_kb(m.pss_kb)
        ),
        None => println!("MEM {stage} vmrss_kb=na vmhwm_kb=na pss_kb=na"),
    }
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

fn run_bench(
    bundle_path: &str,
    buffer_mb: usize,
    warmup: usize,
    runs: usize,
    hold_secs: Option<u64>,
) -> Result<(), String> {
    if runs == 0 {
        return Err("runs must be > 0".to_string());
    }

    print_mem("after_start");

    let bytes = fs::read(bundle_path)
        .map_err(|e| format!("read {bundle_path} failed: {e}"))?;

    let t_deser = Instant::now();
    let rules = yara_x::Rules::deserialize(&bytes)
        .map_err(|e| format!("deserialize failed: {e}"))?;
    let deserialize_ms = t_deser.elapsed().as_secs_f64() * 1000.0;
    println!("DESERIALIZE_MS={deserialize_ms:.3} bundle_bytes={}", bytes.len());
    print_mem("after_deserialize");

    let buf = synthetic_bench_buffer(buffer_mb);
    let mut scanner = yara_x::Scanner::new(&rules);

    let t_first = Instant::now();
    let first_res = scanner
        .scan(&buf)
        .map_err(|e| format!("first scan failed: {e}"))?;
    let first_scan_ms = t_first.elapsed().as_secs_f64() * 1000.0;
    let first_count = first_res.matching_rules().len();
    println!("FIRST_SCAN_MS={first_scan_ms:.3} buffer_bytes={} matches={first_count}", buf.len());
    print_mem("after_first_scan");

    for _ in 0..warmup {
        let _ = scanner
            .scan(&buf)
            .map_err(|e| format!("warmup scan failed: {e}"))?;
    }

    let mut scan_times_ms = Vec::with_capacity(runs);
    let mut all_expected_one = first_count == 1;
    let mut last_count = first_count;
    for _ in 0..runs {
        let t0 = Instant::now();
        let res = scanner
            .scan(&buf)
            .map_err(|e| format!("bench scan failed: {e}"))?;
        scan_times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        last_count = res.matching_rules().len();
        if last_count != 1 {
            all_expected_one = false;
        }
    }

    scan_times_ms.sort_by(|a, b| a.total_cmp(b));
    let min_ms = scan_times_ms[0];
    let max_ms = scan_times_ms[scan_times_ms.len() - 1];
    let median_ms = if scan_times_ms.len() % 2 == 1 {
        scan_times_ms[scan_times_ms.len() / 2]
    } else {
        let hi = scan_times_ms.len() / 2;
        (scan_times_ms[hi - 1] + scan_times_ms[hi]) / 2.0
    };
    println!(
        "SCAN_MS min={min_ms:.3} median={median_ms:.3} max={max_ms:.3} runs={runs} warmup={warmup} buffer_mb={buffer_mb}"
    );

    if all_expected_one {
        println!("PASS: bench buffer count={last_count}");
    } else {
        println!("FAIL: bench buffer expected=1 last_actual={last_count}");
    }

    print_mem("after_bench");
    println!("PID={}", std::process::id());
    let _ = io::stdout().flush();

    if let Some(secs) = hold_secs {
        if secs > 0 {
            thread::sleep(Duration::from_secs(secs));
        }
    }

    if all_expected_one {
        Ok(())
    } else {
        Err("unexpected bench match count".to_string())
    }
}

fn parse_usize(s: &str, name: &str) -> Result<usize, String> {
    s.parse::<usize>()
        .map_err(|e| format!("invalid {name} '{s}': {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("bundle");
    if args.len() < 3 {
        print_usage(prog);
        return ExitCode::from(2);
    }

    let result = match args[1].as_str() {
        "gen" if args.len() == 3 => run_gen(&args[2]),
        "load" if args.len() == 3 => run_load(&args[2]),
        "bench" if args.len() == 6 || args.len() == 7 => {
            let parsed = (|| -> Result<(usize, usize, usize, Option<u64>), String> {
                let mb = parse_usize(&args[3], "buffer_mb")?;
                let warmup = parse_usize(&args[4], "warmup")?;
                let runs = parse_usize(&args[5], "runs")?;
                let hold = if args.len() == 7 {
                    Some(args[6].parse::<u64>().map_err(|e| format!("invalid hold_secs: {e}"))?)
                } else {
                    None
                };
                Ok((mb, warmup, runs, hold))
            })();
            match parsed {
                Ok((mb, warmup, runs, hold)) => run_bench(&args[2], mb, warmup, runs, hold),
                Err(msg) => Err(msg),
            }
        }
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

//! Compiles a directory of `.yar` / `.yara` rule files into a single `.yarc` bundle.

use separ_yara_jni::compile_yara_dir_to_yarc;
use std::env;
use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("Usage: {} <rules_dir> <out_yarc_path>", args[0]);
        return ExitCode::from(2);
    }

    let rules_dir = std::path::Path::new(&args[1]);
    let out_path = std::path::Path::new(&args[2]);

    match compile_yara_dir_to_yarc(rules_dir) {
        Ok((bytes, rule_count, header_version)) => {
            if let Some(parent) = out_path.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(e) = fs::create_dir_all(parent) {
                        eprintln!("Failed to create {}: {e}", parent.display());
                        return ExitCode::FAILURE;
                    }
                }
            }
            if let Err(e) = fs::write(out_path, &bytes) {
                eprintln!("Failed to write {}: {e}", out_path.display());
                return ExitCode::FAILURE;
            }
            println!(
                "COMPILED_YARC rules={rule_count} header_version={header_version} bytes={}",
                bytes.len()
            );
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            ExitCode::FAILURE
        }
    }
}

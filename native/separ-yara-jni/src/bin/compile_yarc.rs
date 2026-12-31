//! Compiles `.yar` / `.yara` rules into a signed `.yarc` bundle directory
//! (`bundle-manifest.json`, `bundle-manifest.sig`, `bundled-rules.yarc`) and self-verifies it.

use ed25519_dalek::SigningKey;
use rand::RngCore;
use separ_yara_jni::{
    compile_yara_dir_to_yarc, sha256_hex, sign_bundle_manifest, verify_and_load_signed_bundle,
    BundleManifest, BUNDLE_SCHEMA_VERSION, EXPECTED_YARA_X_VERSION,
};
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn load_or_create_seed(key_path: &Path, create_if_missing: bool) -> Result<[u8; 32], String> {
    if key_path.exists() {
        let raw = fs::read_to_string(key_path)
            .map_err(|e| format!("failed to read key file {}: {e}", key_path.display()))?;
        let trimmed = raw.trim();
        let decoded = hex::decode(trimmed)
            .map_err(|e| format!("invalid hex in key file {}: {e}", key_path.display()))?;
        let seed: [u8; 32] = decoded.try_into().map_err(|_| {
            format!(
                "key file {} must contain exactly 64 hex characters (32 bytes)",
                key_path.display()
            )
        })?;
        return Ok(seed);
    }

    if !create_if_missing {
        return Err(format!(
            "signing key file {} does not exist (pass --create-key-if-missing to generate a dev key)",
            key_path.display()
        ));
    }

    if let Some(parent) = key_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create key dir {}: {e}", parent.display()))?;
        }
    }

    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let hex_seed = hex::encode(seed);
    fs::write(key_path, format!("{hex_seed}\n"))
        .map_err(|e| format!("failed to write key file {}: {e}", key_path.display()))?;
    Ok(seed)
}

fn run(
    rules_dir: &Path,
    out_dir: &Path,
    bundle_version: &str,
    key_file: &Path,
    create_key_if_missing: bool,
) -> Result<(), String> {
    let seed = load_or_create_seed(key_file, create_key_if_missing)?;
    let pubkey_bytes = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let pubkey_hex = hex::encode(pubkey_bytes);

    let (yarc_bytes, rule_count, header_version) = compile_yara_dir_to_yarc(rules_dir)?;
    let manifest = BundleManifest {
        schema_version: BUNDLE_SCHEMA_VERSION,
        bundle_version: bundle_version.to_string(),
        yara_x_version: EXPECTED_YARA_X_VERSION.to_string(),
        yarc_header_version: header_version,
        rule_count,
        yarc_sha256: sha256_hex(&yarc_bytes),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("failed to encode bundle manifest JSON: {e}"))?;
    let sig_bytes = sign_bundle_manifest(&manifest_bytes, &seed);

    verify_and_load_signed_bundle(&manifest_bytes, &sig_bytes, &yarc_bytes, &pubkey_bytes)
        .map_err(|e| format!("self-verification failed: {e:?}"))?;

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;
    fs::write(out_dir.join("bundle-manifest.json"), &manifest_bytes)
        .map_err(|e| format!("failed to write bundle-manifest.json: {e}"))?;
    fs::write(out_dir.join("bundle-manifest.sig"), sig_bytes)
        .map_err(|e| format!("failed to write bundle-manifest.sig: {e}"))?;
    fs::write(out_dir.join("bundled-rules.yarc"), &yarc_bytes)
        .map_err(|e| format!("failed to write bundled-rules.yarc: {e}"))?;

    println!("PUBKEY_HEX={pubkey_hex}");
    println!(
        "SIGNED_BUNDLE version={bundle_version} rules={rule_count} header_version={header_version} manifest_bytes={} sig_bytes={} yarc_bytes={}",
        manifest_bytes.len(),
        sig_bytes.len(),
        yarc_bytes.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 5 && !(args.len() == 6 && args[5] == "--create-key-if-missing") {
        eprintln!(
            "Usage: {} <rules_dir> <out_dir> <bundle_version> <key_file> [--create-key-if-missing]",
            args[0]
        );
        return ExitCode::from(2);
    }

    let rules_dir = Path::new(&args[1]);
    let out_dir = Path::new(&args[2]);
    let bundle_version = &args[3];
    let key_file = Path::new(&args[4]);
    let create_if_missing = args.len() == 6;

    match run(rules_dir, out_dir, bundle_version, key_file, create_if_missing) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            ExitCode::FAILURE
        }
    }
}

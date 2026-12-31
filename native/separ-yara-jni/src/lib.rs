//! Production Rust-JNI YARA-X bridge for Separ (M5 Step 3: signed rule bundles).
//! Every JNI entry point catches Rust unwinds with `std::panic::catch_unwind`
//! so panics never unwind across the JNI boundary.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use jni::objects::{JByteArray, JClass};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

const MAX_STRING_MATCH_BYTES: usize = 256;
const YARC_MAGIC: &[u8; 8] = b"YARA-X\0\0";
pub const BUNDLE_SIGNING_DOMAIN: &[u8] = b"separ-rule-bundle-v1\n";
pub const BUNDLE_SCHEMA_VERSION: u32 = 1;
pub const EXPECTED_YARA_X_VERSION: &str = "1.25.0";
pub const EXPECTED_YARC_HEADER_VERSION: u32 = 14;
pub const SEPAR_ERR_PANIC: i32 = -99;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleManifest {
    pub schema_version: u32,
    pub bundle_version: String,
    pub yara_x_version: String,
    pub yarc_header_version: u32,
    pub rule_count: usize,
    pub yarc_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    SignatureInvalid(String),
    InvalidManifest(String),
    DigestMismatch(String),
    IncompatibleVersion { expected: u32, actual: u32 },
    InvalidRules(String),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoadRulesResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ScanJsonPayload {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub matches: Vec<MatchPayload>,
}

#[derive(Debug, Serialize)]
pub struct MatchPayload {
    pub identifier: String,
    pub tags: Vec<String>,
    pub meta: Vec<(String, serde_json::Value)>,
    pub strings: Vec<StringMatchPayload>,
}

#[derive(Debug, Serialize)]
pub struct StringMatchPayload {
    pub identifier: String,
    pub offset: usize,
    #[serde(rename = "match")]
    pub matched: String,
}

/// Computes lowercase hex SHA-256 over `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Signs `BUNDLE_SIGNING_DOMAIN || manifest_bytes` with a 32-byte Ed25519 seed.
pub fn sign_bundle_manifest(manifest_bytes: &[u8], signing_key_bytes: &[u8; 32]) -> [u8; 64] {
    let signing_key = SigningKey::from_bytes(signing_key_bytes);
    let mut message = Vec::with_capacity(BUNDLE_SIGNING_DOMAIN.len() + manifest_bytes.len());
    message.extend_from_slice(BUNDLE_SIGNING_DOMAIN);
    message.extend_from_slice(manifest_bytes);
    signing_key.sign(&message).to_bytes()
}

/// Deserializes precompiled `.yarc` bytes into a heap-allocated `yara_x::Rules`.
pub fn load_rules_from_yarc(bytes: &[u8]) -> Result<Box<yara_x::Rules>, LoadError> {
    match yara_x::Rules::deserialize(bytes) {
        Ok(rules) => Ok(Box::new(rules)),
        Err(yara_x::errors::SerializationError::InvalidVersion { expected, actual }) => {
            Err(LoadError::IncompatibleVersion { expected, actual })
        }
        Err(err) => Err(LoadError::InvalidRules(err.to_string())),
    }
}

/// Verifies Ed25519 signature over `BUNDLE_SIGNING_DOMAIN || manifest_bytes`, validates manifest
/// metadata, checks `SHA-256(yarc_bytes)` against `manifest.yarcSha256`, and only then
/// deserializes `.yarc` rules.
pub fn verify_and_load_signed_bundle(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    yarc_bytes: &[u8],
    public_key_bytes: &[u8],
) -> Result<(Box<yara_x::Rules>, BundleManifest), LoadError> {
    let pk_arr: [u8; 32] = public_key_bytes.try_into().map_err(|_| {
        LoadError::SignatureInvalid("Ed25519 public key must be exactly 32 bytes".to_string())
    })?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| LoadError::SignatureInvalid(format!("invalid Ed25519 public key: {e}")))?;

    let signature = Signature::from_slice(sig_bytes)
        .map_err(|e| LoadError::SignatureInvalid(format!("invalid Ed25519 signature: {e}")))?;

    let mut message = Vec::with_capacity(BUNDLE_SIGNING_DOMAIN.len() + manifest_bytes.len());
    message.extend_from_slice(BUNDLE_SIGNING_DOMAIN);
    message.extend_from_slice(manifest_bytes);

    verifying_key
        .verify_strict(&message, &signature)
        .map_err(|e| LoadError::SignatureInvalid(format!("signature verification failed: {e}")))?;

    let manifest: BundleManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| LoadError::InvalidManifest(format!("invalid bundle manifest JSON: {e}")))?;

    if manifest.schema_version != BUNDLE_SCHEMA_VERSION {
        return Err(LoadError::InvalidManifest(format!(
            "unsupported bundle schemaVersion {}, expected {}",
            manifest.schema_version, BUNDLE_SCHEMA_VERSION
        )));
    }
    if manifest.bundle_version.trim().is_empty() {
        return Err(LoadError::InvalidManifest(
            "bundleVersion must not be blank".to_string(),
        ));
    }
    if manifest.yara_x_version != EXPECTED_YARA_X_VERSION {
        return Err(LoadError::InvalidManifest(format!(
            "unsupported yaraXVersion '{}', expected '{}'",
            manifest.yara_x_version, EXPECTED_YARA_X_VERSION
        )));
    }
    if manifest.yarc_header_version != EXPECTED_YARC_HEADER_VERSION {
        return Err(LoadError::InvalidManifest(format!(
            "unsupported yarcHeaderVersion {}, expected {}",
            manifest.yarc_header_version, EXPECTED_YARC_HEADER_VERSION
        )));
    }
    if manifest.rule_count == 0 {
        return Err(LoadError::InvalidManifest(
            "ruleCount must be greater than 0".to_string(),
        ));
    }
    let valid_sha_format = manifest.yarc_sha256.len() == 64
        && manifest
            .yarc_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !valid_sha_format {
        return Err(LoadError::InvalidManifest(
            "yarcSha256 must be 64 lowercase hex characters".to_string(),
        ));
    }

    let actual_sha256 = sha256_hex(yarc_bytes);
    if actual_sha256 != manifest.yarc_sha256 {
        return Err(LoadError::DigestMismatch(format!(
            "yarc SHA-256 mismatch: expected {}, got {}",
            manifest.yarc_sha256, actual_sha256
        )));
    }

    let rules = load_rules_from_yarc(yarc_bytes)?;
    Ok((rules, manifest))
}

fn meta_value_to_json(val: yara_x::MetaValue<'_>) -> serde_json::Value {
    match val {
        yara_x::MetaValue::Integer(v) => serde_json::Value::from(v),
        yara_x::MetaValue::Float(v) => serde_json::Number::from_f64(v)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        yara_x::MetaValue::Bool(v) => serde_json::Value::from(v),
        yara_x::MetaValue::String(s) => serde_json::Value::from(s),
        yara_x::MetaValue::Bytes(b) => {
            let bytes: &[u8] = b.as_ref();
            let ints: Vec<u8> = bytes.to_vec();
            serde_json::Value::from(ints)
        }
    }
}

/// Scans an in-memory buffer against compiled `yara_x::Rules`, returning structured match JSON.
pub fn scan_buffer(rules: &yara_x::Rules, data: &[u8], timeout_secs: u64) -> ScanJsonPayload {
    let mut scanner = yara_x::Scanner::new(rules);
    if timeout_secs > 0 {
        scanner.set_timeout(Duration::from_secs(timeout_secs));
    }

    match scanner.scan(data) {
        Ok(results) => {
            let matches = results
                .matching_rules()
                .map(|rule| {
                    let tags = rule.tags().map(|t| t.identifier().to_string()).collect();
                    let meta = rule
                        .metadata()
                        .map(|(k, v)| (k.to_string(), meta_value_to_json(v)))
                        .collect();
                    let mut strings = Vec::new();
                    for pattern in rule.patterns() {
                        let pat_id = pattern.identifier().to_string();
                        for m in pattern.matches() {
                            let raw = m.data();
                            let capped = &raw[..raw.len().min(MAX_STRING_MATCH_BYTES)];
                            strings.push(StringMatchPayload {
                                identifier: pat_id.clone(),
                                offset: m.range().start,
                                matched: String::from_utf8_lossy(capped).into_owned(),
                            });
                        }
                    }
                    MatchPayload {
                        identifier: rule.identifier().to_string(),
                        tags,
                        meta,
                        strings,
                    }
                })
                .collect();

            ScanJsonPayload {
                status: "ok".to_string(),
                error: None,
                matches,
            }
        }
        Err(yara_x::errors::ScanError::Timeout) => ScanJsonPayload {
            status: "timeout".to_string(),
            error: Some("timeout".to_string()),
            matches: Vec::new(),
        },
        Err(err) => ScanJsonPayload {
            status: "error".to_string(),
            error: Some(err.to_string()),
            matches: Vec::new(),
        },
    }
}

fn collect_yara_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))?
            .path();
        if path.is_dir() {
            collect_yara_files(&path, out)?;
        } else if matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("yar") | Some("yara")
        ) {
            out.push(path);
        }
    }
    Ok(())
}

/// Compiles all `.yar` / `.yara` files under `rules_dir` (sorted deterministically) into `.yarc` bytes,
/// returning `(yarc_bytes, rule_count, header_version)`.
pub fn compile_yara_dir_to_yarc(rules_dir: &Path) -> Result<(Vec<u8>, usize, u32), String> {
    let mut files = Vec::new();
    collect_yara_files(rules_dir, &mut files)?;
    files.sort();
    if files.is_empty() {
        return Err(format!("no .yar or .yara files found under {}", rules_dir.display()));
    }

    let mut compiler = yara_x::Compiler::new();
    for path in &files {
        let src = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        compiler
            .add_source(src.as_str())
            .map_err(|e| format!("failed to compile {}: {e}", path.display()))?;
    }

    let rules = compiler.build();
    let rule_count = rules.iter().count();
    let bytes = rules
        .serialize()
        .map_err(|e| format!("failed to serialize .yarc: {e}"))?;
    if bytes.len() < 12 || &bytes[0..8] != YARC_MAGIC {
        return Err("serialized .yarc output missing YARA-X magic header".to_string());
    }
    let header_version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    Ok((bytes, rule_count, header_version))
}

fn load_error_response(code: &str, message: String) -> LoadRulesResponse {
    LoadRulesResponse {
        ok: false,
        handle: None,
        bundle_version: None,
        rule_count: None,
        code: Some(code.to_string()),
        expected: None,
        actual: None,
        message: Some(message),
    }
}

fn load_signed_rules_json(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    yarc_bytes: &[u8],
    public_key_bytes: &[u8],
) -> String {
    let response =
        match verify_and_load_signed_bundle(manifest_bytes, sig_bytes, yarc_bytes, public_key_bytes)
        {
            Ok((boxed, manifest)) => {
                let handle = Box::into_raw(boxed) as i64;
                LoadRulesResponse {
                    ok: true,
                    handle: Some(handle),
                    bundle_version: Some(manifest.bundle_version),
                    rule_count: Some(manifest.rule_count),
                    code: None,
                    expected: None,
                    actual: None,
                    message: None,
                }
            }
            Err(LoadError::SignatureInvalid(msg)) => load_error_response("signature_invalid", msg),
            Err(LoadError::DigestMismatch(msg)) => load_error_response("digest_mismatch", msg),
            Err(LoadError::InvalidManifest(msg)) => load_error_response("invalid_manifest", msg),
            Err(LoadError::IncompatibleVersion { expected, actual }) => LoadRulesResponse {
                ok: false,
                handle: None,
                bundle_version: None,
                rule_count: None,
                code: Some("incompatible_version".to_string()),
                expected: Some(expected),
                actual: Some(actual),
                message: Some(format!(
                    "incompatible .yarc version: expected {expected}, got {actual}"
                )),
            },
            Err(LoadError::InvalidRules(msg)) => load_error_response("invalid_rules", msg),
        };
    serde_json::to_string(&response).unwrap_or_else(|_| {
        r#"{"ok":false,"code":"invalid_rules","message":"failed to encode load response"}"#
            .to_string()
    })
}

fn to_jstring<'local>(env: &JNIEnv<'local>, text: &str) -> jstring {
    match env.new_string(text) {
        Ok(js) => js.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_arshxm_separ_yara_NativeYaraBridge_nativeLoadSignedRules<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    manifest_bytes: JByteArray<'local>,
    signature_bytes: JByteArray<'local>,
    yarc_bytes: JByteArray<'local>,
    public_key_bytes: JByteArray<'local>,
) -> jstring {
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        let read_all = || -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>), String> {
            let m = env
                .convert_byte_array(&manifest_bytes)
                .map_err(|e| format!("failed to read manifestBytes: {e}"))?;
            let s = env
                .convert_byte_array(&signature_bytes)
                .map_err(|e| format!("failed to read signatureBytes: {e}"))?;
            let y = env
                .convert_byte_array(&yarc_bytes)
                .map_err(|e| format!("failed to read yarcBytes: {e}"))?;
            let p = env
                .convert_byte_array(&public_key_bytes)
                .map_err(|e| format!("failed to read publicKeyBytes: {e}"))?;
            Ok((m, s, y, p))
        };

        match read_all() {
            Ok((m, s, y, p)) => load_signed_rules_json(&m, &s, &y, &p),
            Err(msg) => serde_json::to_string(&load_error_response("invalid_manifest", msg))
                .unwrap_or_else(|_| {
                    r#"{"ok":false,"code":"invalid_manifest","message":"failed to read JNI arrays"}"#
                        .to_string()
                }),
        }
    }));

    let json = result.unwrap_or_else(|_| {
        r#"{"ok":false,"code":"panic","message":"Rust panic during nativeLoadSignedRules"}"#
            .to_string()
    });
    to_jstring(&env, &json)
}

#[no_mangle]
pub unsafe extern "system" fn Java_io_github_arshxm_separ_yara_NativeYaraBridge_nativeScanBytes<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
    data: JByteArray<'local>,
    timeout_secs: jint,
) -> jstring {
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        if handle == 0 {
            return serde_json::to_string(&ScanJsonPayload {
                status: "error".to_string(),
                error: Some("null rules handle".to_string()),
                matches: Vec::new(),
            })
            .unwrap();
        }
        let bytes = match env.convert_byte_array(&data) {
            Ok(b) => b,
            Err(err) => {
                return serde_json::to_string(&ScanJsonPayload {
                    status: "error".to_string(),
                    error: Some(format!("failed to read scan buffer: {err}")),
                    matches: Vec::new(),
                })
                .unwrap();
            }
        };
        let rules = &*(handle as *const yara_x::Rules);
        let timeout = if timeout_secs > 0 {
            timeout_secs as u64
        } else {
            0
        };
        let payload = scan_buffer(rules, &bytes, timeout);
        serde_json::to_string(&payload).unwrap_or_else(|e| {
            format!(
                r#"{{"status":"error","error":"json encode failed: {}","matches":[]}}"#,
                e.to_string().replace('"', "'")
            )
        })
    }));

    let json = result.unwrap_or_else(|_| {
        r#"{"status":"error","error":"Rust panic during nativeScanBytes","matches":[]}"#.to_string()
    });
    to_jstring(&env, &json)
}

#[no_mangle]
pub unsafe extern "system" fn Java_io_github_arshxm_separ_yara_NativeYaraBridge_nativeFreeRules<
    'local,
>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle: jlong,
) {
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        if handle != 0 {
            drop(Box::from_raw(handle as *mut yara_x::Rules));
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_io_github_arshxm_separ_yara_NativeYaraBridge_nativeDeliberatePanic<
    'local,
>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jint {
    panic::catch_unwind(AssertUnwindSafe(|| -> jint {
        panic!("deliberate panic inside JNI boundary");
    }))
    .unwrap_or(SEPAR_ERR_PANIC as jint)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_signed_bundle() -> (Vec<u8>, [u8; 64], Vec<u8>, [u8; 32], [u8; 32]) {
        let rules_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rules")
            .join("yara");
        let (yarc_bytes, rule_count, header_version) =
            compile_yara_dir_to_yarc(&rules_dir).expect("compile repo rules");
        let seed: [u8; 32] = [0x42; 32];
        let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();

        let manifest = BundleManifest {
            schema_version: BUNDLE_SCHEMA_VERSION,
            bundle_version: "2026.12.31-test".to_string(),
            yara_x_version: EXPECTED_YARA_X_VERSION.to_string(),
            yarc_header_version: header_version,
            rule_count,
            yarc_sha256: sha256_hex(&yarc_bytes),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).expect("serialize manifest");
        let sig_bytes = sign_bundle_manifest(&manifest_bytes, &seed);
        (manifest_bytes, sig_bytes, yarc_bytes, pubkey, seed)
    }

    #[test]
    fn valid_signed_bundle_verifies_loads_and_scans_with_author() {
        let (manifest_bytes, sig_bytes, yarc_bytes, pubkey, _) = build_test_signed_bundle();
        let (rules, manifest) = verify_and_load_signed_bundle(
            &manifest_bytes,
            &sig_bytes,
            &yarc_bytes,
            &pubkey,
        )
        .expect("signed bundle must verify and load");
        assert_eq!(manifest.bundle_version, "2026.12.31-test");
        assert_eq!(manifest.rule_count, 3);

        let dex_buf = b"dex\n035\0\0\0\0Ljava/lang/Runtime;\0exec\0";
        let payload = scan_buffer(&rules, dex_buf, 10);
        assert_eq!(payload.status, "ok");
        assert_eq!(payload.matches.len(), 1);
        let m = &payload.matches[0];
        assert_eq!(m.identifier, "Android_Runs_Shell_Commands");
        let meta_map: std::collections::BTreeMap<&str, &serde_json::Value> =
            m.meta.iter().map(|(k, v)| (k.as_str(), v)).collect();
        assert_eq!(
            meta_map.get("author").and_then(|v| v.as_str()),
            Some("Arshxm")
        );
        assert_eq!(m.strings.len(), 2);
        assert_eq!(m.strings[0].offset, 11);
    }

    #[test]
    fn tampered_manifest_signature_or_wrong_key_returns_signature_invalid() {
        let (manifest_bytes, sig_bytes, yarc_bytes, pubkey, _) = build_test_signed_bundle();

        let mut bad_manifest = manifest_bytes.clone();
        bad_manifest[0] ^= 0x01;
        assert!(matches!(
            verify_and_load_signed_bundle(&bad_manifest, &sig_bytes, &yarc_bytes, &pubkey),
            Err(LoadError::SignatureInvalid(_))
        ));

        let mut bad_sig = sig_bytes;
        bad_sig[10] ^= 0xFF;
        assert!(matches!(
            verify_and_load_signed_bundle(&manifest_bytes, &bad_sig, &yarc_bytes, &pubkey),
            Err(LoadError::SignatureInvalid(_))
        ));

        let wrong_pubkey = SigningKey::from_bytes(&[0x99; 32])
            .verifying_key()
            .to_bytes();
        assert!(matches!(
            verify_and_load_signed_bundle(&manifest_bytes, &sig_bytes, &yarc_bytes, &wrong_pubkey),
            Err(LoadError::SignatureInvalid(_))
        ));
    }

    #[test]
    fn tampered_yarc_returns_digest_mismatch() {
        let (manifest_bytes, sig_bytes, mut yarc_bytes, pubkey, _) = build_test_signed_bundle();
        yarc_bytes[16] ^= 0x55;
        assert!(matches!(
            verify_and_load_signed_bundle(&manifest_bytes, &sig_bytes, &yarc_bytes, &pubkey),
            Err(LoadError::DigestMismatch(_))
        ));

        let json_str = load_signed_rules_json(&manifest_bytes, &sig_bytes, &yarc_bytes, &pubkey);
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
        assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
        assert_eq!(
            parsed["code"],
            serde_json::Value::String("digest_mismatch".to_string())
        );
    }

    #[test]
    fn bad_schema_or_yara_x_version_returns_invalid_manifest() {
        let (_, _, yarc_bytes, pubkey, seed) = build_test_signed_bundle();

        let bad_schema = BundleManifest {
            schema_version: 2,
            bundle_version: "2026.12.31-test".to_string(),
            yara_x_version: EXPECTED_YARA_X_VERSION.to_string(),
            yarc_header_version: EXPECTED_YARC_HEADER_VERSION,
            rule_count: 3,
            yarc_sha256: sha256_hex(&yarc_bytes),
        };
        let m1 = serde_json::to_vec(&bad_schema).unwrap();
        let s1 = sign_bundle_manifest(&m1, &seed);
        assert!(matches!(
            verify_and_load_signed_bundle(&m1, &s1, &yarc_bytes, &pubkey),
            Err(LoadError::InvalidManifest(_))
        ));

        let bad_yara_ver = BundleManifest {
            schema_version: BUNDLE_SCHEMA_VERSION,
            bundle_version: "2026.12.31-test".to_string(),
            yara_x_version: "1.23.0".to_string(),
            yarc_header_version: EXPECTED_YARC_HEADER_VERSION,
            rule_count: 3,
            yarc_sha256: sha256_hex(&yarc_bytes),
        };
        let m2 = serde_json::to_vec(&bad_yara_ver).unwrap();
        let s2 = sign_bundle_manifest(&m2, &seed);
        assert!(matches!(
            verify_and_load_signed_bundle(&m2, &s2, &yarc_bytes, &pubkey),
            Err(LoadError::InvalidManifest(_))
        ));
    }

    #[test]
    fn wrong_yarc_header_with_valid_signature_and_digest_returns_incompatible_version() {
        let (rules_dir_bytes, rule_count, actual_ver) = compile_yara_dir_to_yarc(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("rules")
                .join("yara"),
        )
        .expect("compile repo rules");
        let mut yarc_bytes = rules_dir_bytes;
        assert_ne!(actual_ver, 12);
        yarc_bytes[8..12].copy_from_slice(&12u32.to_le_bytes());

        let seed: [u8; 32] = [0x42; 32];
        let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let manifest = BundleManifest {
            schema_version: BUNDLE_SCHEMA_VERSION,
            bundle_version: "2026.12.31-test".to_string(),
            yara_x_version: EXPECTED_YARA_X_VERSION.to_string(),
            yarc_header_version: EXPECTED_YARC_HEADER_VERSION,
            rule_count,
            yarc_sha256: sha256_hex(&yarc_bytes),
        };
        let m = serde_json::to_vec(&manifest).unwrap();
        let s = sign_bundle_manifest(&m, &seed);

        match verify_and_load_signed_bundle(&m, &s, &yarc_bytes, &pubkey) {
            Err(LoadError::IncompatibleVersion { expected, actual }) => {
                assert_eq!(expected, actual_ver);
                assert_eq!(actual, 12);
            }
            other => panic!("expected IncompatibleVersion, got {other:?}"),
        }
    }

    #[test]
    fn panic_containment_returns_minus_99() {
        let rc = panic::catch_unwind(AssertUnwindSafe(|| -> i32 {
            panic!("deliberate test panic");
        }))
        .unwrap_or(SEPAR_ERR_PANIC);
        assert_eq!(rc, SEPAR_ERR_PANIC);
    }
}

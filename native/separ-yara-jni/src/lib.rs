//! Production Rust-JNI YARA-X bridge for Separ (M5 Step 2).
//! Every JNI entry point catches Rust unwinds with `std::panic::catch_unwind`
//! so panics never unwind across the JNI boundary.

use jni::objects::{JByteArray, JClass};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use serde::Serialize;
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

const MAX_STRING_MATCH_BYTES: usize = 256;
const YARC_MAGIC: &[u8; 8] = b"YARA-X\0\0";
pub const SEPAR_ERR_PANIC: i32 = -99;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    IncompatibleVersion { expected: u32, actual: u32 },
    InvalidRules(String),
}

#[derive(Debug, Serialize)]
pub struct LoadRulesResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<i64>,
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

fn load_rules_json(bytes: &[u8]) -> String {
    let response = match load_rules_from_yarc(bytes) {
        Ok(boxed) => {
            let handle = Box::into_raw(boxed) as i64;
            LoadRulesResponse {
                ok: true,
                handle: Some(handle),
                code: None,
                expected: None,
                actual: None,
                message: None,
            }
        }
        Err(LoadError::IncompatibleVersion { expected, actual }) => LoadRulesResponse {
            ok: false,
            handle: None,
            code: Some("incompatible_version".to_string()),
            expected: Some(expected),
            actual: Some(actual),
            message: Some(format!(
                "incompatible .yarc version: expected {expected}, got {actual}"
            )),
        },
        Err(LoadError::InvalidRules(msg)) => LoadRulesResponse {
            ok: false,
            handle: None,
            code: Some("invalid_rules".to_string()),
            expected: None,
            actual: None,
            message: Some(msg),
        },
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
pub extern "system" fn Java_io_github_arshxm_separ_yara_NativeYaraBridge_nativeLoadRules<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    yarc_bytes: JByteArray<'local>,
) -> jstring {
    let result = panic::catch_unwind(AssertUnwindSafe(|| match env.convert_byte_array(&yarc_bytes) {
        Ok(bytes) => load_rules_json(&bytes),
        Err(err) => serde_json::to_string(&LoadRulesResponse {
            ok: false,
            handle: None,
            code: Some("invalid_rules".to_string()),
            expected: None,
            actual: None,
            message: Some(format!("failed to read yarcBytes: {err}")),
        })
        .unwrap_or_else(|_| {
            r#"{"ok":false,"code":"invalid_rules","message":"failed to read yarcBytes"}"#
                .to_string()
        }),
    }));

    let json = result.unwrap_or_else(|_| {
        r#"{"ok":false,"code":"panic","message":"Rust panic during nativeLoadRules"}"#.to_string()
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

    #[test]
    fn repo_yarc_loads_and_scans_synthetic_dex_with_author_and_offsets() {
        let rules_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rules")
            .join("yara");
        let (yarc_bytes, rule_count, version) =
            compile_yara_dir_to_yarc(&rules_dir).expect("compile repo rules");
        assert_eq!(rule_count, 3);
        assert_eq!(version, 14);

        let rules = load_rules_from_yarc(&yarc_bytes).expect("load compiled .yarc");
        let dex_buf = b"dex\n035\0\0\0\0Ljava/lang/Runtime;\0exec\0";
        let payload = scan_buffer(&rules, dex_buf, 10);

        assert_eq!(payload.status, "ok");
        assert!(payload.error.is_none());
        assert_eq!(payload.matches.len(), 1);

        let m = &payload.matches[0];
        assert_eq!(m.identifier, "Android_Runs_Shell_Commands");

        let meta_map: std::collections::BTreeMap<&str, &serde_json::Value> =
            m.meta.iter().map(|(k, v)| (k.as_str(), v)).collect();
        assert_eq!(
            meta_map.get("author").and_then(|v| v.as_str()),
            Some("Arshxm")
        );
        for key in [
            "author",
            "title",
            "explanation",
            "severity",
            "confidence",
            "date",
            "description",
            "reference",
        ] {
            assert!(
                meta_map.get(key).and_then(|v| v.as_str()).is_some(),
                "missing string meta key '{key}'"
            );
        }

        assert_eq!(m.strings.len(), 2);
        assert_eq!(m.strings[0].identifier, "$rt");
        assert_eq!(m.strings[0].offset, 11);
        assert_eq!(m.strings[0].matched, "Ljava/lang/Runtime;");
        assert_eq!(m.strings[1].identifier, "$exec");
        assert_eq!(m.strings[1].offset, 31);
        assert_eq!(m.strings[1].matched, "exec");
    }

    #[test]
    fn corrupt_and_wrong_version_yarc_return_structured_errors() {
        let corrupt = b"not-a-valid-yarc-file";
        match load_rules_from_yarc(corrupt) {
            Err(LoadError::InvalidRules(msg)) => assert!(!msg.is_empty()),
            other => panic!("expected InvalidRules for corrupt data, got {other:?}"),
        }

        let rules_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rules")
            .join("yara");
        let (mut yarc_bytes, _, actual_ver) =
            compile_yara_dir_to_yarc(&rules_dir).expect("compile repo rules");
        assert_ne!(actual_ver, 12);
        yarc_bytes[8..12].copy_from_slice(&12u32.to_le_bytes());

        match load_rules_from_yarc(&yarc_bytes) {
            Err(LoadError::IncompatibleVersion { expected, actual }) => {
                assert_eq!(expected, actual_ver);
                assert_eq!(actual, 12);
            }
            other => panic!("expected IncompatibleVersion for version 12, got {other:?}"),
        }

        let json_str = load_rules_json(&yarc_bytes);
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
        assert_eq!(parsed["ok"], serde_json::Value::Bool(false));
        assert_eq!(
            parsed["code"],
            serde_json::Value::String("incompatible_version".to_string())
        );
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

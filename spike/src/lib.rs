//! Minimal Rust `cdylib` / `rlib` YARA-X bridge for Step 2d-2a (no JNI yet).
//! Every `extern "C"` entry point catches Rust unwinds with `std::panic::catch_unwind`
//! and translates failures into integer error codes instead of unwinding across FFI.

use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::str;

pub const SEPAR_OK: i32 = 0;
pub const SEPAR_ERR_NULL_PTR: i32 = -1;
pub const SEPAR_ERR_INVALID_UTF8: i32 = -2;
pub const SEPAR_ERR_COMPILE: i32 = -3;
pub const SEPAR_ERR_SCAN: i32 = -4;
pub const SEPAR_ERR_PANIC: i32 = -99;

pub const SYNTHETIC_RULE: &str =
    "rule Synthetic_Dex_Probe { strings: $a = \"Ldalvik/system/DexClassLoader;\" ascii condition: $a }";

pub fn synthetic_matching_buffer() -> Vec<u8> {
    let mut buf = b"synthetic\0header\0".to_vec();
    buf.extend_from_slice(b"Ldalvik/system/DexClassLoader;");
    buf.extend_from_slice(b"\0tail");
    buf
}

pub fn synthetic_clean_buffer() -> Vec<u8> {
    b"synthetic\0clean\0buffer\0without\0target\0marker".to_vec()
}

/// Generates a deterministic `mb` MiB (`mb * 1024 * 1024` bytes) synthetic buffer
/// using a fixed-seed LCG, prefixed with `b"dex\n035\0"` and embedding
/// `b"Ldalvik/system/DexClassLoader;"` once in the middle.
///
/// This is NOT a valid DEX file, and pseudo-random data is a best case for literal scanning.
pub fn synthetic_bench_buffer(mb: usize) -> Vec<u8> {
    const HEADER: &[u8; 8] = b"dex\n035\0";
    const MARKER: &[u8] = b"Ldalvik/system/DexClassLoader;";

    let total_bytes = mb.saturating_mul(1024 * 1024);
    let mut buf = vec![0u8; total_bytes];
    let mut state: u64 = 0x5E9A_2D2B_0000_0001;
    for byte in &mut buf {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *byte = (state >> 56) as u8;
    }
    if total_bytes >= HEADER.len() {
        buf[..HEADER.len()].copy_from_slice(HEADER);
    }
    if total_bytes >= HEADER.len() + MARKER.len() {
        let mid = (total_bytes / 2).max(HEADER.len()).min(total_bytes - MARKER.len());
        buf[mid..mid + MARKER.len()].copy_from_slice(MARKER);
    }
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemSnapshot {
    pub vmrss_kb: Option<u64>,
    pub vmhwm_kb: Option<u64>,
    pub pss_kb: Option<u64>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_proc_kb_field(contents: &str, key: &str) -> Option<u64> {
    contents.lines().find_map(|line| {
        let rest = line.strip_prefix(key)?.trim();
        let num = rest.split_whitespace().next()?;
        num.parse::<u64>().ok()
    })
}

/// Reads process memory counters (kB) from `/proc/self/status` (`VmRSS`, `VmHWM`) and
/// `/proc/self/smaps_rollup` (`Pss`) on Linux/Android. Returns `None` on other targets or read failure.
pub fn mem_snapshot() -> Option<MemSnapshot> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok();
        let vmrss_kb = status.as_deref().and_then(|s| parse_proc_kb_field(s, "VmRSS:"));
        let vmhwm_kb = status.as_deref().and_then(|s| parse_proc_kb_field(s, "VmHWM:"));
        let smaps = std::fs::read_to_string("/proc/self/smaps_rollup").ok();
        let pss_kb = smaps.as_deref().and_then(|s| parse_proc_kb_field(s, "Pss:"));
        if vmrss_kb.is_none() && vmhwm_kb.is_none() && pss_kb.is_none() {
            None
        } else {
            Some(MemSnapshot {
                vmrss_kb,
                vmhwm_kb,
                pss_kb,
            })
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

/// Generates 148 deterministic synthetic YARA rules (`synth_000`..`synth_147`)
/// exercising the `dex` module import, varying literal lengths (8..64), `any of them`,
/// `filesize < 50MB`, and `uint32(0) == 0x0A786564` conditions.
pub fn generate_synthetic_rules_148() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
    const PREFIX: &str = "SYNTH_";

    let mut state: u64 = 0x5E9A_2D2C_0000_0001;
    let mut next_u32 = || -> u32 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (state >> 32) as u32
    };

    let mut next_literal = || -> String {
        let target_len = 8 + (next_u32() as usize % 57); // 8..=64
        let mut s = String::with_capacity(target_len);
        s.push_str(PREFIX);
        while s.len() < target_len {
            let idx = (next_u32() as usize) % ALPHABET.len();
            s.push(ALPHABET[idx] as char);
        }
        s
    };

    let mut out = String::with_capacity(16 * 1024);
    out.push_str("import \"dex\"\n\n");

    for i in 0..148usize {
        let ordinal = i + 1;
        out.push_str(&format!("rule synth_{i:03} {{\n  strings:\n"));

        if i == 0 {
            out.push_str("    $a = \"Ldalvik/system/DexClassLoader;\" ascii\n");
            out.push_str("  condition:\n    $a\n}\n\n");
            continue;
        }

        if i == 1 {
            let a = next_literal();
            out.push_str(&format!("    $a = \"{a}\" ascii\n"));
            out.push_str("  condition:\n    dex.is_dex or $a\n}\n\n");
            continue;
        }

        let has_two = ordinal % 3 == 0;
        let has_filesize = ordinal % 5 == 0;
        let has_dex_magic = ordinal % 10 == 0;

        let a = next_literal();
        out.push_str(&format!("    $a = \"{a}\" ascii\n"));
        if has_two {
            let b = next_literal();
            out.push_str(&format!("    $b = \"{b}\" ascii\n"));
        }

        let base_match = match (has_dex_magic, has_two) {
            (true, true) => "uint32(0) == 0x0A786564 and any of them",
            (true, false) => "uint32(0) == 0x0A786564 and $a",
            (false, true) => "any of them",
            (false, false) => "$a",
        };

        out.push_str("  condition:\n    ");
        if has_filesize {
            out.push_str("filesize < 50MB and ");
        }
        out.push_str(base_match);
        out.push_str("\n}\n\n");
    }

    out
}

pub struct SeparRulesHandle {
    rules: yara_x::Rules,
}

fn catch_ffi<F>(f: F) -> i32
where
    F: FnOnce() -> i32,
{
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(_) => SEPAR_ERR_PANIC,
    }
}

/// Compiles UTF-8 YARA rule text into an opaque heap handle.
///
/// # Safety
/// - `rules_ptr` must be valid for `rules_len` bytes when `rules_len > 0`.
/// - `out_handle` must be non-null and writable.
#[no_mangle]
pub unsafe extern "C" fn separ_yara_compile(
    rules_ptr: *const u8,
    rules_len: usize,
    out_handle: *mut *mut SeparRulesHandle,
) -> i32 {
    catch_ffi(|| {
        if out_handle.is_null() {
            return SEPAR_ERR_NULL_PTR;
        }
        *out_handle = ptr::null_mut();

        if rules_len > 0 && rules_ptr.is_null() {
            return SEPAR_ERR_NULL_PTR;
        }

        let rule_bytes = if rules_len == 0 {
            &[]
        } else {
            slice::from_raw_parts(rules_ptr, rules_len)
        };
        let rule_str = match str::from_utf8(rule_bytes) {
            Ok(s) => s,
            Err(_) => return SEPAR_ERR_INVALID_UTF8,
        };

        let rules = match yara_x::compile(rule_str) {
            Ok(r) => r,
            Err(_) => return SEPAR_ERR_COMPILE,
        };

        *out_handle = Box::into_raw(Box::new(SeparRulesHandle { rules }));
        SEPAR_OK
    })
}

/// Scans an in-memory byte buffer using a compiled handle and writes the matching rule count.
///
/// # Safety
/// - `handle` must be a valid pointer returned by `separ_yara_compile` and not yet freed.
/// - `buf_ptr` must be valid for `buf_len` bytes when `buf_len > 0`.
/// - `out_match_count` must be non-null and writable.
#[no_mangle]
pub unsafe extern "C" fn separ_yara_scan(
    handle: *const SeparRulesHandle,
    buf_ptr: *const u8,
    buf_len: usize,
    out_match_count: *mut usize,
) -> i32 {
    catch_ffi(|| {
        if handle.is_null() || out_match_count.is_null() {
            return SEPAR_ERR_NULL_PTR;
        }
        *out_match_count = 0;

        if buf_len > 0 && buf_ptr.is_null() {
            return SEPAR_ERR_NULL_PTR;
        }

        let data = if buf_len == 0 {
            &[]
        } else {
            slice::from_raw_parts(buf_ptr, buf_len)
        };

        let rules = &(*handle).rules;
        let mut scanner = yara_x::Scanner::new(rules);
        match scanner.scan(data) {
            Ok(results) => {
                *out_match_count = results.matching_rules().len();
                SEPAR_OK
            }
            Err(_) => SEPAR_ERR_SCAN,
        }
    })
}

/// Frees a compiled rule handle. Passing null is a safe no-op.
///
/// # Safety
/// - `handle` must be null or a pointer returned by `separ_yara_compile` that has not been freed.
#[no_mangle]
pub unsafe extern "C" fn separ_yara_free(handle: *mut SeparRulesHandle) -> i32 {
    catch_ffi(|| {
        if !handle.is_null() {
            drop(Box::from_raw(handle));
        }
        SEPAR_OK
    })
}

/// Deliberately panics inside `catch_unwind` to prove panics do not unwind across the C ABI boundary.
#[no_mangle]
pub extern "C" fn separ_yara_deliberate_panic() -> i32 {
    catch_ffi(|| -> i32 {
        panic!("deliberate spike panic for FFI boundary check");
    })
}

#[cfg(feature = "jni-probe")]
mod jni_probe {
    use super::*;
    use jni::objects::{JByteArray, JClass, JString};
    use jni::sys::{jint, jlong, jstring};
    use jni::{EnvUnowned, Outcome};

    fn fmt_kb(v: Option<u64>) -> String {
        v.map(|n| n.to_string()).unwrap_or_else(|| "na".to_string())
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_arshxm_separ_probe_Native_nativeInit(
        mut unowned_env: EnvUnowned<'_>,
        _class: JClass<'_>,
        rules_bytes: JByteArray<'_>,
    ) -> jlong {
        panic::catch_unwind(AssertUnwindSafe(|| {
            match unowned_env
                .with_env(|env| -> jni::errors::Result<jlong> {
                    let bytes = env.convert_byte_array(&rules_bytes)?;
                    match yara_x::Rules::deserialize(&bytes) {
                        Ok(rules) => Ok(Box::into_raw(Box::new(SeparRulesHandle { rules })) as jlong),
                        Err(_) => Ok(0),
                    }
                })
                .into_outcome()
            {
                Outcome::Ok(handle) => handle,
                Outcome::Err(_) | Outcome::Panic(_) => 0,
            }
        }))
        .unwrap_or(0)
    }

    #[no_mangle]
    pub unsafe extern "system" fn Java_io_github_arshxm_separ_probe_Native_nativeScan(
        mut unowned_env: EnvUnowned<'_>,
        _class: JClass<'_>,
        handle: jlong,
        buffer: JByteArray<'_>,
    ) -> jint {
        panic::catch_unwind(AssertUnwindSafe(|| {
            if handle == 0 {
                return SEPAR_ERR_NULL_PTR as jint;
            }
            match unowned_env
                .with_env(|env| -> jni::errors::Result<jint> {
                    let data = env.convert_byte_array(&buffer)?;
                    let rules = &(*(handle as *const SeparRulesHandle)).rules;
                    let mut scanner = yara_x::Scanner::new(rules);
                    match scanner.scan(&data) {
                        Ok(results) => Ok(results.matching_rules().len() as jint),
                        Err(_) => Ok(SEPAR_ERR_SCAN as jint),
                    }
                })
                .into_outcome()
            {
                Outcome::Ok(code) => code,
                Outcome::Err(_) => SEPAR_ERR_SCAN as jint,
                Outcome::Panic(_) => SEPAR_ERR_PANIC as jint,
            }
        }))
        .unwrap_or(SEPAR_ERR_PANIC as jint)
    }

    #[no_mangle]
    pub unsafe extern "system" fn Java_io_github_arshxm_separ_probe_Native_nativeFree(
        _unowned_env: EnvUnowned<'_>,
        _class: JClass<'_>,
        handle: jlong,
    ) {
        let _ = panic::catch_unwind(AssertUnwindSafe(|| {
            if handle != 0 {
                drop(Box::from_raw(handle as *mut SeparRulesHandle));
            }
        }));
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_arshxm_separ_probe_Native_nativeMem(
        mut unowned_env: EnvUnowned<'_>,
        _class: JClass<'_>,
    ) -> jstring {
        panic::catch_unwind(AssertUnwindSafe(|| {
            let formatted = match mem_snapshot() {
                Some(m) => format!(
                    "vmrss={} vmhwm={} pss={}",
                    fmt_kb(m.vmrss_kb),
                    fmt_kb(m.vmhwm_kb),
                    fmt_kb(m.pss_kb)
                ),
                None => "vmrss=na vmhwm=na pss=na".to_string(),
            };
            match unowned_env
                .with_env(|env| -> jni::errors::Result<jstring> {
                    let js = JString::from_str(env, &formatted)?;
                    Ok(js.into_raw())
                })
                .into_outcome()
            {
                Outcome::Ok(raw) => raw,
                Outcome::Err(_) | Outcome::Panic(_) => ptr::null_mut(),
            }
        }))
        .unwrap_or(ptr::null_mut())
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_arshxm_separ_probe_Native_nativePanic(
        _unowned_env: EnvUnowned<'_>,
        _class: JClass<'_>,
    ) -> jint {
        separ_yara_deliberate_panic() as jint
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_arshxm_separ_probe_Native_nativePanicInEnv(
        mut unowned_env: EnvUnowned<'_>,
        _class: JClass<'_>,
    ) -> jint {
        panic::catch_unwind(AssertUnwindSafe(|| {
            match unowned_env
                .with_env(|_env| -> jni::errors::Result<jint> {
                    panic!("deliberate JNI panic inside with_env");
                })
                .into_outcome()
            {
                Outcome::Ok(rc) => rc,
                Outcome::Err(_) => SEPAR_ERR_SCAN as jint,
                Outcome::Panic(_) => -98 as jint,
            }
        }))
        .unwrap_or(SEPAR_ERR_PANIC as jint)
    }

    #[no_mangle]
    pub extern "system" fn Java_io_github_arshxm_separ_probe_Native_nativePanicInWrapper(
        _unowned_env: EnvUnowned<'_>,
        _class: JClass<'_>,
    ) -> jint {
        panic::catch_unwind(AssertUnwindSafe(|| -> jint {
            panic!("deliberate JNI panic inside wrapper catch_unwind");
        }))
        .unwrap_or(SEPAR_ERR_PANIC as jint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_compiles() {
        let mut handle: *mut SeparRulesHandle = ptr::null_mut();
        let rc = unsafe {
            separ_yara_compile(SYNTHETIC_RULE.as_ptr(), SYNTHETIC_RULE.len(), &mut handle)
        };
        assert_eq!(rc, SEPAR_OK);
        assert!(!handle.is_null());
        let free_rc = unsafe { separ_yara_free(handle) };
        assert_eq!(free_rc, SEPAR_OK);
    }

    #[test]
    fn matching_buffer_matches() {
        let mut handle: *mut SeparRulesHandle = ptr::null_mut();
        assert_eq!(
            unsafe { separ_yara_compile(SYNTHETIC_RULE.as_ptr(), SYNTHETIC_RULE.len(), &mut handle) },
            SEPAR_OK
        );

        let matching = synthetic_matching_buffer();
        let mut count: usize = 0;
        let scan_rc = unsafe { separ_yara_scan(handle, matching.as_ptr(), matching.len(), &mut count) };
        assert_eq!(scan_rc, SEPAR_OK);
        assert_eq!(count, 1);

        assert_eq!(unsafe { separ_yara_free(handle) }, SEPAR_OK);
    }

    #[test]
    fn clean_buffer_does_not_match() {
        let mut handle: *mut SeparRulesHandle = ptr::null_mut();
        assert_eq!(
            unsafe { separ_yara_compile(SYNTHETIC_RULE.as_ptr(), SYNTHETIC_RULE.len(), &mut handle) },
            SEPAR_OK
        );

        let clean = synthetic_clean_buffer();
        let mut count: usize = usize::MAX;
        let scan_rc = unsafe { separ_yara_scan(handle, clean.as_ptr(), clean.len(), &mut count) };
        assert_eq!(scan_rc, SEPAR_OK);
        assert_eq!(count, 0);

        assert_eq!(unsafe { separ_yara_free(handle) }, SEPAR_OK);
    }

    #[test]
    fn deliberate_panic_is_caught_and_returns_error_code() {
        let rc = separ_yara_deliberate_panic();
        assert_eq!(rc, SEPAR_ERR_PANIC);
    }

    fn collect_yara_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let entries = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()));
        for entry in entries {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                collect_yara_files(&path, out);
            } else if matches!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("yar") | Some("yara")
            ) {
                out.push(path);
            }
        }
    }

    fn compile_repo_yara_rules() -> yara_x::Rules {
        let rules_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("rules")
            .join("yara");
        let mut files = Vec::new();
        collect_yara_files(&rules_dir, &mut files);
        files.sort();
        assert!(
            !files.is_empty(),
            "expected .yar/.yara files under {}",
            rules_dir.display()
        );

        let mut compiler = yara_x::Compiler::new();
        for path in &files {
            let src = std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            compiler
                .add_source(src.as_str())
                .unwrap_or_else(|e| panic!("failed to compile {}: {e}", path.display()));
        }
        compiler.build()
    }

    fn collect_string_meta<'r>(
        rule: &yara_x::Rule<'_, 'r>,
    ) -> std::collections::BTreeMap<&'r str, &'r str> {
        let mut map = std::collections::BTreeMap::new();
        for (key, val) in rule.metadata() {
            match val {
                yara_x::MetaValue::String(s) => {
                    map.insert(key, s);
                }
                other => panic!(
                    "expected string metadata for key '{key}' on rule '{}', got {other:?}",
                    rule.identifier()
                ),
            }
        }
        map
    }

    #[test]
    fn repo_yara_rules_compile_serialize_header_version_and_deserialize() {
        let compiled = compile_repo_yara_rules();
        let serialized = compiled.serialize().expect("serialize compiled rules");

        assert!(
            serialized.len() >= 12,
            "serialized .yarc must be at least 12 bytes, got {}",
            serialized.len()
        );
        assert_eq!(
            &serialized[0..8],
            b"YARA-X\0\0",
            "unexpected .yarc magic header"
        );

        let version = u32::from_le_bytes(serialized[8..12].try_into().unwrap());
        println!(
            "YARC_HEADER_SERIALIZATION_VERSION={version} bytes_8_11={:?}",
            &serialized[8..12]
        );
        assert_ne!(version, 0, ".yarc serialization version must be non-zero");

        let deserialized =
            yara_x::Rules::deserialize(&serialized).expect("deserialize .yarc bytes");
        assert_eq!(deserialized.iter().count(), compiled.iter().count());
    }

    #[test]
    fn yarc_round_trip_preserves_synthetic_separ_metadata_on_scan() {
        let rule_src = r#"
rule Separ_Metadata_Probe {
    meta:
        author = "Separ Reviewer"
        severity = "suspicious"
        confidence = "high"
        title = "Synthetic metadata probe"
        explanation = "Synthetic test rule verifying .yarc metadata preservation. This is a reason to look, not a conclusion."
        reference = "https://example.org/separ-probe"
        references = "https://example.org/separ-probe"
        date = "2026-12-31"
        description = "Verifies all Separ metadata keys survive .yarc round-trip"
    strings:
        $s = "SEPAR_META_PROBE" ascii
    condition:
        $s
}
"#;
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(rule_src)
            .expect("compile synthetic metadata rule");
        let compiled = compiler.build();
        let serialized = compiled.serialize().expect("serialize synthetic rule");
        let deserialized =
            yara_x::Rules::deserialize(&serialized).expect("deserialize synthetic rule");

        let mut scanner = yara_x::Scanner::new(&deserialized);
        let results = scanner
            .scan(b"header\0SEPAR_META_PROBE\0footer")
            .expect("scan synthetic probe buffer");
        let matched: Vec<_> = results.matching_rules().collect();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].identifier(), "Separ_Metadata_Probe");

        let meta = collect_string_meta(&matched[0]);
        let expected = [
            ("author", "Separ Reviewer"),
            ("severity", "suspicious"),
            ("confidence", "high"),
            ("title", "Synthetic metadata probe"),
            (
                "explanation",
                "Synthetic test rule verifying .yarc metadata preservation. This is a reason to look, not a conclusion.",
            ),
            ("reference", "https://example.org/separ-probe"),
            ("references", "https://example.org/separ-probe"),
            ("date", "2026-12-31"),
            (
                "description",
                "Verifies all Separ metadata keys survive .yarc round-trip",
            ),
        ];
        assert_eq!(meta.len(), expected.len());
        for (key, expected_val) in expected {
            assert_eq!(
                meta.get(key).copied(),
                Some(expected_val),
                "metadata key '{key}' mismatch after .yarc round-trip"
            );
        }
    }

    #[test]
    fn yarc_round_trip_preserves_real_rules_author_and_required_metadata() {
        const REQUIRED_KEYS: &[&str] = &[
            "author",
            "title",
            "explanation",
            "severity",
            "confidence",
            "date",
            "description",
            "reference",
        ];

        let compiled = compile_repo_yara_rules();
        let serialized = compiled.serialize().expect("serialize repo rules");
        let deserialized =
            yara_x::Rules::deserialize(&serialized).expect("deserialize repo rules");

        let mut seen_ids = Vec::new();
        for rule in deserialized.iter() {
            seen_ids.push(rule.identifier().to_string());
            let meta = collect_string_meta(&rule);
            for &key in REQUIRED_KEYS {
                let val = meta
                    .get(key)
                    .unwrap_or_else(|| panic!("missing '{key}' on {}", rule.identifier()));
                assert!(
                    !val.trim().is_empty(),
                    "blank '{key}' on {}",
                    rule.identifier()
                );
            }
            assert_eq!(meta.get("author").copied(), Some("Arshxm"));
        }
        assert_eq!(
            seen_ids,
            vec![
                "Android_Loads_Code_At_Runtime",
                "Android_Loads_Dex_From_Memory",
                "Android_Runs_Shell_Commands",
            ]
        );

        let mut scanner = yara_x::Scanner::new(&deserialized);
        let dex_like_buf = b"dex\n035\0\0\0\0Ljava/lang/Runtime;\0exec\0";
        let results = scanner.scan(dex_like_buf).expect("scan synthetic dex buffer");
        let matched: Vec<_> = results.matching_rules().collect();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].identifier(), "Android_Runs_Shell_Commands");

        let matched_meta = collect_string_meta(&matched[0]);
        for &key in REQUIRED_KEYS {
            assert!(
                matched_meta.contains_key(key),
                "matched rule missing '{key}' after .yarc round-trip"
            );
        }
        assert_eq!(matched_meta.get("author").copied(), Some("Arshxm"));
        assert_eq!(matched_meta.get("severity").copied(), Some("info"));
        assert_eq!(matched_meta.get("confidence").copied(), Some("low"));
    }
}

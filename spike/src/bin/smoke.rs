//! Smoke binary exercising the `separ_yara_spike` C ABI boundary directly.

use separ_yara_spike::{
    separ_yara_compile, separ_yara_deliberate_panic, separ_yara_free, separ_yara_scan,
    synthetic_clean_buffer, synthetic_matching_buffer, SeparRulesHandle, SEPAR_ERR_PANIC, SEPAR_OK,
    SYNTHETIC_RULE,
};
use std::process::ExitCode;
use std::ptr;

fn main() -> ExitCode {
    let mut all_ok = true;
    let mut handle: *mut SeparRulesHandle = ptr::null_mut();

    let compile_rc = unsafe {
        separ_yara_compile(SYNTHETIC_RULE.as_ptr(), SYNTHETIC_RULE.len(), &mut handle)
    };
    if compile_rc == SEPAR_OK && !handle.is_null() {
        println!("PASS: rule compiles (rc={compile_rc})");
    } else {
        println!("FAIL: rule compiles (rc={compile_rc})");
        all_ok = false;
    }

    if !handle.is_null() {
        let matching = synthetic_matching_buffer();
        let mut match_count: usize = 0;
        let match_rc =
            unsafe { separ_yara_scan(handle, matching.as_ptr(), matching.len(), &mut match_count) };
        if match_rc == SEPAR_OK && match_count == 1 {
            println!("PASS: matching buffer matches (rc={match_rc}, matches={match_count})");
        } else {
            println!("FAIL: matching buffer matches (rc={match_rc}, matches={match_count})");
            all_ok = false;
        }

        let clean = synthetic_clean_buffer();
        let mut clean_count: usize = usize::MAX;
        let clean_rc =
            unsafe { separ_yara_scan(handle, clean.as_ptr(), clean.len(), &mut clean_count) };
        if clean_rc == SEPAR_OK && clean_count == 0 {
            println!("PASS: clean buffer does not match (rc={clean_rc}, matches={clean_count})");
        } else {
            println!("FAIL: clean buffer does not match (rc={clean_rc}, matches={clean_count})");
            all_ok = false;
        }

        let free_rc = unsafe { separ_yara_free(handle) };
        if free_rc != SEPAR_OK {
            println!("FAIL: free handle (rc={free_rc})");
            all_ok = false;
        }
    } else {
        println!("FAIL: matching buffer matches (skipped: no handle)");
        println!("FAIL: clean buffer does not match (skipped: no handle)");
    }

    let panic_rc = separ_yara_deliberate_panic();
    if panic_rc == SEPAR_ERR_PANIC {
        println!("PASS: panic is caught and reported as error code (rc={panic_rc})");
    } else {
        println!("FAIL: panic is caught and reported as error code (rc={panic_rc})");
        all_ok = false;
    }

    if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

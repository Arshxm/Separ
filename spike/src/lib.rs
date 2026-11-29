//! Minimal `cdylib` isolation scaffold for Separ Step 2d-1.
//! Native YARA-X bindings and JNI entry points are deferred to Step 2d-2
//! after toolchain installation and crates.io version verification.

pub extern "C" fn separ_yara_spike_stub() -> u32 {
    1
}

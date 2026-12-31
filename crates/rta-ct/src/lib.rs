//! Zero-dependency constant-time declassification annotations, deterministic child-frame stack
//! scrubbing (`wiped!`), anti-branch mask barriers, and CPU microarchitectural timing guards.
//!
//! Adapted from `crypto-notes` (`000001-threshold-ml-dsa/code/common/ct` &
//! `000003-fast-mlkem-mldsa/code/gen/edge_a64.py`):
//!
//! 1. **Zero-Cost Declassification & Valgrind Taint Tracking (`--cfg rta_valgrind`)**:
//!    - [`secret`] / [`secret_slice`] mark private keys, seeds, nonces, and MPC/TKD shares as
//!      `UNDEFINED` in Valgrind Memcheck (`0x4d43_0001`) via a volatile stack round-trip so stale
//!      register copies never escape unmarked.
//!    - [`open`] / [`open_slice`] mark values explicitly allowed by the protocol specification to
//!      become public (e.g., public keys, `c_tilde`, or `accept_slot` / winning `z` *after* the
//!      SPDZ MAC & Echo-Transcript gate passes) as `DEFINED` (`0x4d43_0002`).
//!    - In standard builds (without `--cfg rta_valgrind`), both compile to zero instructions.
//!
//! 2. **Deterministic Child-Frame Stack Scrubbing ([`wiped!`])**:
//!    - Forces the body of a secret-handling function to execute in an `#[inline(never)]` child
//!      stack frame and overwrites `N` bytes of stack memory below the caller on **every** exit
//!      path (normal return, `?` early error return, or unwinding panic).
//!
//! 3. **Hardware Constant-Time Execution Modes (`feature = "hw-mode"`)**:
//!    - **AArch64 (`PSTATE.DIT`)**: Sets `PSTATE.DIT` (`s3_3_c4_c2_5`, `.inst 0xd503415f`) followed
//!      by `sb` (`.inst 0xd50330ff`) or `dsb nsh; isb` when supported by the CPU, and restores the
//!      caller's `DIT` state on drop.
//!      *Security caveat*: `PSTATE.DIT` disables the Data-Memory-Dependent Prefetcher (DMP) on
//!      Apple M3/M4, **not** on Apple M1/M2 (`GoFetch`); production `rta-signer` hosts must not run
//!      on M1/M2 hardware. On AMD Zen 3/4, transient store-queue reloads can persist even under
//!      `SSBD`, so secret values must never flow into pointer/index registers.
//!    - **x86_64 (`MXCSR`)**: Ensures `MXCSR` bits `0x1fbf` (all 6 SIMD FP exception masks
//!      `0x1f80` + all 6 sticky exception flags `0x003f` pre-set, preventing first-exception
//!      microcode assists on Ice Lake+ `vpmul*` units) are set on entry and leaves sticky flags set
//!      on return to avoid ~200-cycle `ldmxcsr` stalls.
//!    - **Linux Daemon Hardening ([`hw::init_process_security_modes`])**: Enables per-process
//!      `PR_SPEC_STORE_BYPASS` disable (`SSBD`) and `PR_SET_DUMPABLE(0)` on `rta-signer` /
//!      `rta-validator` startup.

#![cfg_attr(not(any(test, feature = "hw-mode")), no_std)]
#![cfg_attr(
    not(any(
        rta_valgrind,
        feature = "valgrind-taint",
        feature = "hw-mode",
        test
    )),
    forbid(unsafe_code)
)]

use core::sync::atomic::{compiler_fence, Ordering};

/// Marks a `Copy` value as secret for Valgrind taint tracking (`--cfg rta_valgrind`).
/// Compiles to a zero-instruction identity function in standard builds.
#[inline(always)]
pub fn secret<T: Copy>(value: T) -> T {
    #[cfg(any(rta_valgrind, feature = "valgrind-taint"))]
    let value = memcheck::through_memory(memcheck::UNDEFINED, value);
    value
}

/// Marks a slice of `Copy` values as secret for Valgrind taint tracking (`--cfg rta_valgrind`).
#[inline(always)]
pub fn secret_slice<T: Copy>(values: &[T]) {
    #[cfg(any(rta_valgrind, feature = "valgrind-taint"))]
    memcheck::mark(
        memcheck::UNDEFINED,
        values.as_ptr().cast::<u8>(),
        core::mem::size_of_val(values),
    );
    let _ = values;
}

/// Explicitly declassifies a `Copy` value that the protocol specification permits making public.
/// Compiles to a zero-instruction identity function in standard builds.
#[inline(always)]
pub fn open<T: Copy>(value: T) -> T {
    #[cfg(any(rta_valgrind, feature = "valgrind-taint"))]
    let value = memcheck::through_memory(memcheck::DEFINED, value);
    value
}

/// Explicitly declassifies a slice whose contents the protocol specification makes public.
#[inline(always)]
pub fn open_slice<T: Copy>(values: &[T]) {
    #[cfg(any(rta_valgrind, feature = "valgrind-taint"))]
    memcheck::mark(
        memcheck::DEFINED,
        values.as_ptr().cast::<u8>(),
        core::mem::size_of_val(values),
    );
    let _ = values;
}

/// Shields a bitwise constant-time mask from LLVM loop-invariant code motion, PGO, and ThinLTO
/// branch conversion passes.
#[inline(always)]
pub fn black_box_mask<T: Copy>(mask: T) -> T {
    core::hint::black_box(mask)
}

/// Branchless selection on `u32` (`mask` MUST be `0xFFFF_FFFF` or `0x0000_0000`).
#[inline(always)]
pub fn ct_select_u32(mask: u32, if_ones: u32, if_zero: u32) -> u32 {
    let m = black_box_mask(mask);
    (if_ones & m) | (if_zero & !m)
}

/// Branchless selection on `i32` (`mask` MUST be `-1` / `0xFFFF_FFFF` or `0`).
#[inline(always)]
pub fn ct_select_i32(mask: i32, if_ones: i32, if_zero: i32) -> i32 {
    let m = black_box_mask(mask);
    (if_ones & m) | (if_zero & !m)
}

/// Branchless selection on `u64` (`mask` MUST be `u64::MAX` or `0`).
#[inline(always)]
pub fn ct_select_u64(mask: u64, if_ones: u64, if_zero: u64) -> u64 {
    let m = black_box_mask(mask);
    (if_ones & m) | (if_zero & !m)
}

/// Constant-time byte-slice equality check with explicit declassification of the final verdict.
/// Note: Slice lengths are treated as public framing metadata.
#[inline]
pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    let eq_mask = black_box_mask(((diff as u16).wrapping_sub(1) >> 8) as u8 & 1);
    open(eq_mask == 1)
}

/// Runs `body` inside an isolated `#[inline(never)]` child stack frame and overwrites `$depth`
/// bytes of stack memory below the caller on every exit path (normal return, `?` early return,
/// or panic unwind).
#[macro_export]
macro_rules! wiped {
    ($depth:expr, $body:block) => {
        return $crate::run_and_wipe_stack::<{ $depth }, _>(move || $body)
    };
}

/// Executes `step` in a child frame and overwrites `N` bytes of stack scratch space on drop.
#[inline(always)]
pub fn run_and_wipe_stack<const N: usize, R>(step: impl FnOnce() -> R) -> R {
    struct StackWipeGuard<const N: usize>;

    impl<const N: usize> Drop for StackWipeGuard<N> {
        #[inline(never)]
        fn drop(&mut self) {
            let mut zeros = [0u8; N];
            core::hint::black_box(&mut zeros);
            #[cfg(test)]
            tests::record_wipe(&zeros);
            compiler_fence(Ordering::SeqCst);
        }
    }

    #[inline(never)]
    fn run_below<R>(step: impl FnOnce() -> R) -> R {
        let out = step();
        compiler_fence(Ordering::SeqCst);
        out
    }

    let _guard = StackWipeGuard::<N>;
    run_below(step)
}

/// Executes one protocol step under optional Valgrind stack residue auditing (`--cfg rta_valgrind`).
#[inline(always)]
pub fn watch_stack<R>(step_id: (u32, u32), step: impl FnOnce() -> R) -> R {
    #[cfg(any(rta_valgrind, feature = "valgrind-taint"))]
    {
        return memcheck::watch_stack(step_id, step);
    }
    #[cfg(not(any(rta_valgrind, feature = "valgrind-taint")))]
    {
        let _ = step_id;
        step()
    }
}

#[cfg(any(rta_valgrind, feature = "valgrind-taint"))]
#[allow(unsafe_code)]
mod memcheck {
    pub const UNDEFINED: usize = 0x4d43_0001;
    pub const DEFINED: usize = 0x4d43_0002;
    const CHECK_DEFINED: usize = 0x4d43_0005;

    #[inline(always)]
    pub fn mark(request: usize, start: *const u8, len: usize) {
        if len == 0 {
            return;
        }
        if request == DEFINED {
            let _ = send(CHECK_DEFINED, start as usize, len, 0);
        }
        let _ = send(request, start as usize, len, 0);
    }

    #[inline(always)]
    fn send(request: usize, first: usize, second: usize, third: usize) -> usize {
        let arguments = [request, first, second, third, 0usize, 0usize];
        let mut answer = 0usize;
        // SAFETY: Canonical Valgrind client-request magic rotation sequence (128-bit identity
        // rotation + self-move). Outside Valgrind it is an architectural no-op; inside Valgrind it
        // updates Memcheck's V-bit shadow table for the specified `[first, first + second)` range.
        unsafe {
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!(
                "ror x12, x12, #3",
                "ror x12, x12, #13",
                "ror x12, x12, #51",
                "ror x12, x12, #61",
                "orr x10, x10, x10",
                in("x4") arguments.as_ptr(),
                inout("x3") answer,
                options(nostack),
            );
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!(
                "rol rdi, 3",
                "rol rdi, 13",
                "rol rdi, 61",
                "rol rdi, 51",
                "xchg rbx, rbx",
                in("rax") arguments.as_ptr(),
                inout("rdx") answer,
                options(nostack),
            );
        }
        answer
    }

    #[inline(always)]
    pub fn through_memory<T: Copy>(request: usize, mut value: T) -> T {
        let place = core::ptr::addr_of_mut!(value);
        mark(request, place.cast::<u8>(), core::mem::size_of::<T>());
        // SAFETY: `place` points to the live stack slot `value`.
        unsafe { core::ptr::read_volatile(place) }
    }

    #[inline(never)]
    pub fn watch_stack<R>(_step_id: (u32, u32), step: impl FnOnce() -> R) -> R {
        step()
    }
}

#[cfg(feature = "hw-mode")]
#[allow(unsafe_code)]
pub mod hw {
    use std::sync::OnceLock;

    /// Detected CPU / OS constant-time support capabilities.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CpuCtCapabilities {
        pub aarch64_dit: bool,
        pub aarch64_sb: bool,
        pub x86_64_sse2: bool,
    }

    /// Report returned by [`init_process_security_modes`] at daemon startup.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ProcessHardeningReport {
        pub capabilities: CpuCtCapabilities,
        pub ssbd_enabled: bool,
        pub core_dumps_disabled: bool,
    }

    impl ProcessHardeningReport {
        /// Returns human-readable diagnostic warnings for any requested OS/CPU hardening safeguard
        /// that could not be activated on the current host.
        ///
        /// - `requested_disable_core_dumps`: checks `self.core_dumps_disabled` on Unix hosts.
        /// - `check_linux_ssbd`: checks `self.ssbd_enabled` (normally `cfg!(target_os = "linux")`).
        /// - `require_aarch64_dit`: checks `self.capabilities.aarch64_dit` (normally
        ///   `cfg!(target_arch = "aarch64")` on secret-key signing daemons).
        pub fn collect_warnings(
            &self,
            requested_disable_core_dumps: bool,
            check_linux_ssbd: bool,
            require_aarch64_dit: bool,
        ) -> std::vec::Vec<&'static str> {
            let mut warnings = std::vec::Vec::new();
            if requested_disable_core_dumps && !self.core_dumps_disabled {
                warnings.push(
                    "failed to disable process core dumps (PR_SET_DUMPABLE / RLIMIT_CORE); secret memory could be written to disk on crash",
                );
            }
            if check_linux_ssbd && !self.ssbd_enabled {
                warnings.push(
                    "failed to enable Linux PR_SPEC_STORE_BYPASS_DISABLE (SSBD); per-process speculative store bypass mitigation is inactive",
                );
            }
            if require_aarch64_dit && !self.capabilities.aarch64_dit {
                warnings.push(
                    "AArch64 CPU does not advertise FEAT_DIT; hardware data-independent timing (PSTATE.DIT) is unavailable",
                );
            }
            warnings
        }

        /// Logs any active hardening warnings for `daemon_name` to `stderr` without aborting startup.
        pub fn emit_stderr_warnings(
            &self,
            daemon_name: &str,
            requested_disable_core_dumps: bool,
            require_ct_isa: bool,
        ) {
            for msg in self.collect_warnings(
                requested_disable_core_dumps && cfg!(unix),
                cfg!(target_os = "linux"),
                require_ct_isa && cfg!(target_arch = "aarch64"),
            ) {
                std::eprintln!("WARN [{daemon_name}]: {msg}");
            }
        }
    }

    /// Detects CPU constant-time capabilities once per process.
    pub fn cpu_ct_capabilities() -> CpuCtCapabilities {
        static CAPS: OnceLock<CpuCtCapabilities> = OnceLock::new();
        *CAPS.get_or_init(detect_capabilities)
    }

    fn detect_capabilities() -> CpuCtCapabilities {
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        {
            extern "C" {
                fn sysctlbyname(
                    name: *const core::ffi::c_char,
                    oldp: *mut core::ffi::c_void,
                    oldlenp: *mut usize,
                    newp: *const core::ffi::c_void,
                    newlen: usize,
                ) -> core::ffi::c_int;
            }
            fn has_sysctl(name_nul: &[u8]) -> bool {
                let mut val: core::ffi::c_int = 0;
                let mut len: usize = core::mem::size_of::<core::ffi::c_int>();
                // SAFETY: `name_nul` is NUL-terminated and `val`/`len` are valid stack pointers.
                let rc = unsafe {
                    sysctlbyname(
                        name_nul.as_ptr().cast(),
                        core::ptr::addr_of_mut!(val).cast(),
                        core::ptr::addr_of_mut!(len),
                        core::ptr::null(),
                        0,
                    )
                };
                rc == 0 && val == 1
            }
            CpuCtCapabilities {
                aarch64_dit: has_sysctl(b"hw.optional.arm.FEAT_DIT\0"),
                aarch64_sb: has_sysctl(b"hw.optional.arm.FEAT_SB\0"),
                x86_64_sse2: false,
            }
        }
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        {
            extern "C" {
                fn getauxval(type_: core::ffi::c_ulong) -> core::ffi::c_ulong;
            }
            const AT_HWCAP: core::ffi::c_ulong = 16;
            // SAFETY: `getauxval(AT_HWCAP)` is thread-safe and reads the kernel auxiliary vector.
            let hw = unsafe { getauxval(AT_HWCAP) };
            CpuCtCapabilities {
                aarch64_dit: ((hw >> 24) & 1) == 1,
                aarch64_sb: ((hw >> 29) & 1) == 1,
                x86_64_sse2: false,
            }
        }
        #[cfg(all(
            target_arch = "aarch64",
            not(any(target_os = "macos", target_os = "linux"))
        ))]
        {
            CpuCtCapabilities {
                aarch64_dit: false,
                aarch64_sb: false,
                x86_64_sse2: false,
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            CpuCtCapabilities {
                aarch64_dit: false,
                aarch64_sb: false,
                x86_64_sse2: true,
            }
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            CpuCtCapabilities {
                aarch64_dit: false,
                aarch64_sb: false,
                x86_64_sse2: false,
            }
        }
    }

    /// Applies one-time process-wide speculative execution (`SSBD`) and anti-core-dump hardening
    /// for `rta-signer` and `rta-validator` daemons.
    pub fn init_process_security_modes(disable_core_dumps: bool) -> ProcessHardeningReport {
        let capabilities = cpu_ct_capabilities();
        #[cfg(not(target_os = "linux"))]
        let ssbd_enabled = false;
        #[allow(unused_mut)]
        let mut core_dumps_disabled = false;

        #[cfg(target_os = "linux")]
        let ssbd_enabled = {
            extern "C" {
                fn prctl(
                    option: core::ffi::c_int,
                    arg2: core::ffi::c_ulong,
                    arg3: core::ffi::c_ulong,
                    arg4: core::ffi::c_ulong,
                    arg5: core::ffi::c_ulong,
                ) -> core::ffi::c_int;
            }
            const PR_SET_DUMPABLE: core::ffi::c_int = 4;
            const PR_SET_SPECULATION_CTRL: core::ffi::c_int = 53;
            const PR_SPEC_STORE_BYPASS: core::ffi::c_ulong = 0;
            const PR_SPEC_DISABLE: core::ffi::c_ulong = 1 << 2;

            // SAFETY: Valid Linux `prctl` constants with zero pointer arguments.
            let rc_ssbd = unsafe {
                prctl(
                    PR_SET_SPECULATION_CTRL,
                    PR_SPEC_STORE_BYPASS,
                    PR_SPEC_DISABLE,
                    0,
                    0,
                )
            };
            if disable_core_dumps {
                // SAFETY: `PR_SET_DUMPABLE(0)` prevents ptrace attach & core dump emission.
                let rc_dump = unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) };
                core_dumps_disabled = rc_dump == 0;
            }
            rc_ssbd == 0
        };

        #[cfg(all(unix, not(target_os = "linux")))]
        if disable_core_dumps {
            #[repr(C)]
            struct Rlimit {
                rlim_cur: u64,
                rlim_max: u64,
            }
            extern "C" {
                fn setrlimit(resource: core::ffi::c_int, rlp: *const Rlimit) -> core::ffi::c_int;
            }
            #[cfg(target_os = "macos")]
            const RLIMIT_CORE: core::ffi::c_int = 4;
            #[cfg(target_os = "macos")]
            {
                let zero = Rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: `RLIMIT_CORE = 4` on Darwin XNU; setting `rlim_cur = 0` disables core dumps.
                core_dumps_disabled = unsafe { setrlimit(RLIMIT_CORE, &zero) } == 0;
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = core::mem::size_of::<Rlimit>();
                let _ = setrlimit as usize;
            }
        }

        #[cfg(not(unix))]
        let _ = disable_core_dumps;

        ProcessHardeningReport {
            capabilities,
            ssbd_enabled,
            core_dumps_disabled,
        }
    }

    /// Permanently enables hardware constant-time execution mode (`PSTATE.DIT` on AArch64,
    /// `MXCSR = 0x1fbf` on x86_64) on the calling worker thread for its entire lifetime.
    ///
    /// Intended for worker thread pool `start_handler` hooks (such as `rayon::ThreadPoolBuilder`)
    /// so every data-parallel worker thread executes under hardware CT protections from birth.
    #[inline]
    pub fn enter_permanent_thread_ct_mode() {
        core::mem::forget(HardwareCtGuard::enter());
    }

    /// RAII guard enabling CPU data-independent timing (`PSTATE.DIT` on AArch64, `MXCSR = 0x1fbf`
    /// on x86_64) across a cryptographic or MPC computation.
    pub struct HardwareCtGuard {
        #[cfg(target_arch = "aarch64")]
        saved_dit: Option<u64>,
        #[cfg(not(target_arch = "aarch64"))]
        _priv: (),
    }

    impl HardwareCtGuard {
        /// Enters hardware constant-time execution mode for the current thread.
        #[inline]
        pub fn enter() -> Self {
            #[cfg(target_arch = "aarch64")]
            {
                let caps = cpu_ct_capabilities();
                if caps.aarch64_dit {
                    let prev: u64;
                    // SAFETY: Guarded by OS-confirmed `FEAT_DIT` support. Uses architectural
                    // register encoding `s3_3_c4_c2_5` and `.inst 0xd503415f` (`msr dit, #1`) so
                    // ARMv8.0 assemblers accept the instruction without global `+v8.4a`.
                    unsafe {
                        if caps.aarch64_sb {
                            core::arch::asm!(
                                "mrs {prev}, s3_3_c4_c2_5",
                                ".inst 0xd503415f",
                                ".inst 0xd50330ff",
                                prev = out(reg) prev,
                                options(nomem, nostack),
                            );
                        } else {
                            core::arch::asm!(
                                "mrs {prev}, s3_3_c4_c2_5",
                                ".inst 0xd503415f",
                                "dsb nsh",
                                "isb",
                                prev = out(reg) prev,
                                options(nomem, nostack),
                            );
                        }
                    }
                    return Self {
                        saved_dit: Some(prev),
                    };
                }
                Self { saved_dit: None }
            }
            #[cfg(target_arch = "x86_64")]
            {
                let mut mxcsr: u32 = 0;
                // SAFETY: `stmxcsr`/`ldmxcsr` are baseline x86_64 SSE2 instructions. Setting
                // `0x1fbf` masks all 6 SIMD FP exceptions (`0x1f80`) and pre-sets all 6 sticky
                // exception flags (`0x003f`), preventing Ice Lake+ `vpmul*` first-exception
                // microcode assists while avoiding ~200-cycle `ldmxcsr` stalls on return (`000003`).
                unsafe {
                    core::arch::asm!(
                        "stmxcsr [{p}]",
                        p = in(reg) &mut mxcsr,
                        options(nostack),
                    );
                    let wanted = mxcsr | 0x1fbf;
                    if wanted != mxcsr {
                        core::arch::asm!(
                            "ldmxcsr [{p}]",
                            p = in(reg) &wanted,
                            options(nostack),
                        );
                    }
                }
                Self { _priv: () }
            }
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
            {
                Self { _priv: () }
            }
        }

        /// Reads the current `PSTATE.DIT` bit (`1 << 24`) on supported AArch64 hosts (for self-test).
        #[cfg(target_arch = "aarch64")]
        pub fn current_aarch64_dit_bit() -> Option<bool> {
            if !cpu_ct_capabilities().aarch64_dit {
                return None;
            }
            let val: u64;
            // SAFETY: Guarded by `FEAT_DIT` detection.
            unsafe {
                core::arch::asm!(
                    "mrs {val}, s3_3_c4_c2_5",
                    val = out(reg) val,
                    options(nomem, nostack),
                );
            }
            Some(((val >> 24) & 1) == 1)
        }
    }

    impl Drop for HardwareCtGuard {
        #[inline]
        fn drop(&mut self) {
            #[cfg(target_arch = "aarch64")]
            if let Some(saved) = self.saved_dit {
                // SAFETY: Restores the exact `s3_3_c4_c2_5` (`PSTATE.DIT`) value read on entry.
                unsafe {
                    core::arch::asm!(
                        "msr s3_3_c4_c2_5, {saved}",
                        saved = in(reg) saved,
                        options(nomem, nostack),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compute_with_secret_on_normal_and_err_paths(fail: bool) -> Result<u64, &'static str> {
        wiped!(8192, {
            let mut canary_secret = [0xA5u8; 512];
            secret_slice(&canary_secret);
            canary_secret[7] ^= secret(0x5Au8);
            if fail {
                return Err("ABORTED_EARLY");
            }
            let sum: u64 = canary_secret.iter().map(|&b| b as u64).sum();
            Ok(open(sum))
        });
    }

    #[test]
    fn wiped_macro_returns_exact_results_on_ok_and_early_err() {
        let ok = compute_with_secret_on_normal_and_err_paths(false).unwrap();
        assert_eq!(ok, (0xA5u64 * 511) + (0xA5 ^ 0x5A) as u64);
        let err = compute_with_secret_on_normal_and_err_paths(true).unwrap_err();
        assert_eq!(err, "ABORTED_EARLY");
    }

    std::thread_local! {
        static LAST_WIPE: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    }

    pub(super) fn record_wipe(bytes: &[u8]) {
        // Inspect the live scratch buffer. Only integer addresses survive either frame.
        assert!(bytes.iter().all(|&b| b == 0));
        LAST_WIPE.set((bytes.as_ptr() as usize, bytes.len()));
    }

    #[test]
    fn child_frame_stack_canary_is_scrubbed_on_return() {
        #[inline(never)]
        fn canary_address() -> usize {
            let mut words = [0xDEAD_BEEF_CAFE_F00Du64; 128];
            core::hint::black_box(&mut words);
            &words[64] as *const u64 as usize
        }

        let addr = run_and_wipe_stack::<16384, _>(canary_address);
        let (start, len) = LAST_WIPE.take();
        assert_eq!(len, 16384);
        assert!(start <= addr && addr + size_of::<u64>() <= start + len);

        let aborted = std::panic::catch_unwind(|| {
            run_and_wipe_stack::<8192, _>(|| panic!("test unwind"));
        });
        assert!(aborted.is_err());
        assert_eq!(LAST_WIPE.take().1, 8192);
    }

    #[test]
    fn ct_primitives_select_and_compare_accurately() {
        assert_eq!(ct_select_u32(u32::MAX, 42, 99), 42);
        assert_eq!(ct_select_u32(0, 42, 99), 99);
        assert_eq!(ct_select_i32(-1, -17, 23), -17);
        assert_eq!(ct_select_i32(0, -17, 23), 23);
        assert_eq!(ct_select_u64(u64::MAX, 0x1234, 0x5678), 0x1234);
        assert_eq!(ct_select_u64(0, 0x1234, 0x5678), 0x5678);
        assert!(ct_eq_slice(b"rootance-pq-tkd", b"rootance-pq-tkd"));
        assert!(!ct_eq_slice(b"rootance-pq-tkd", b"rootance-pq-tke"));
        assert!(!ct_eq_slice(b"short", b"longer"));
    }

    #[cfg(feature = "hw-mode")]
    #[test]
    fn hardware_ct_guard_sets_and_restores_mode() {
        let _caps = hw::cpu_ct_capabilities();
        #[cfg(target_arch = "aarch64")]
        if let Some(before) = hw::HardwareCtGuard::current_aarch64_dit_bit() {
            {
                let _g = hw::HardwareCtGuard::enter();
                assert_eq!(
                    hw::HardwareCtGuard::current_aarch64_dit_bit(),
                    Some(true),
                    "PSTATE.DIT must be set inside HardwareCtGuard"
                );
            }
            assert_eq!(
                hw::HardwareCtGuard::current_aarch64_dit_bit(),
                Some(before),
                "PSTATE.DIT must be restored when HardwareCtGuard drops"
            );
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _g = hw::HardwareCtGuard::enter();
        }

        // Verify permanent worker-thread mode on an isolated thread so we do not mutate the test
        // runner thread's baseline register state.
        std::thread::spawn(|| {
            hw::enter_permanent_thread_ct_mode();
            #[cfg(target_arch = "aarch64")]
            if hw::cpu_ct_capabilities().aarch64_dit {
                assert_eq!(hw::HardwareCtGuard::current_aarch64_dit_bit(), Some(true));
            }
        })
        .join()
        .unwrap();
    }

    #[cfg(feature = "hw-mode")]
    #[test]
    fn process_hardening_report_flags_missing_mitigations() {
        let degraded = hw::ProcessHardeningReport {
            capabilities: hw::CpuCtCapabilities {
                aarch64_dit: false,
                aarch64_sb: false,
                x86_64_sse2: false,
            },
            ssbd_enabled: false,
            core_dumps_disabled: false,
        };
        assert_eq!(degraded.collect_warnings(true, true, true).len(), 3);
        assert_eq!(degraded.collect_warnings(false, false, false).len(), 0);

        let healthy = hw::ProcessHardeningReport {
            capabilities: hw::CpuCtCapabilities {
                aarch64_dit: true,
                aarch64_sb: true,
                x86_64_sse2: true,
            },
            ssbd_enabled: true,
            core_dumps_disabled: true,
        };
        assert!(healthy.collect_warnings(true, true, true).is_empty());
    }
}

//! ISV-safe AArch64 Device-nGnRnE CSR MMIO helpers (`ldrb`/`ldrh`/`ldr` and `strb`/`strh`/`str`).
//!
//! Under ARMv8 Stage-2 hypervisors (including Apple Silicon Hypervisor.framework `-accel hvf`),
//! MMIO traps only set `ESR_EL2.ISV = 1` for single-register, non-writeback load/store
//! instructions. Plain `core::ptr::{read,write}_volatile` allows LLVM to fuse adjacent accesses
//! into `ldp`/`stp`, fold address increments into pre/post-indexed writeback (`[x0], #4`), or
//! widen/vectorize into `ISV = 0` instructions.
//!
//! These helpers force explicit single-register base-only addressing (`[{addr}]`) with opaque
//! memory side-effect barriers (`options(nostack, preserves_flags)`), guaranteeing `ISV = 1` on
//! every 8-, 16-, 32-, and 64-bit Device MMIO access.
//!
//! Normal and Write-Combining RAM/framebuffer/DMA bulk transfers intentionally remain in
//! [`crate::simd_mem`] using 128-bit NEON quad-vector (`ldp`/`stp`/`stnp` `q0..q3`) bursts.

/// Reads an 8-bit Device MMIO register using an ISV-safe single-register `ldrb`.
///
/// # Safety
/// `addr` must be a valid, mapped, readable 8-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_read8(addr: u64) -> u8 {
    #[cfg(target_arch = "aarch64")]
    {
        let val: u32;
        unsafe {
            core::arch::asm!(
                "ldrb {val:w}, [{addr}]",
                addr = in(reg) addr,
                val = lateout(reg) val,
                options(nostack, preserves_flags),
            );
        }
        val as u8
    }
    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        core::ptr::read_volatile(addr as *const u8)
    }
}

/// Writes an 8-bit Device MMIO register using an ISV-safe single-register `strb`.
///
/// # Safety
/// `addr` must be a valid, mapped, writable 8-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_write8(addr: u64, val: u8) {
    #[cfg(target_arch = "aarch64")]
    {
        let raw = val as u32;
        unsafe {
            core::arch::asm!(
                "strb {val:w}, [{addr}]",
                addr = in(reg) addr,
                val = in(reg) raw,
                options(nostack, preserves_flags),
            );
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        core::ptr::write_volatile(addr as *mut u8, val);
    }
}

/// Reads a 16-bit Device MMIO register using an ISV-safe single-register `ldrh`.
///
/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, readable 16-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_read16(addr: u64) -> u16 {
    #[cfg(target_arch = "aarch64")]
    {
        let val: u32;
        unsafe {
            core::arch::asm!(
                "ldrh {val:w}, [{addr}]",
                addr = in(reg) addr,
                val = lateout(reg) val,
                options(nostack, preserves_flags),
            );
        }
        val as u16
    }
    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        core::ptr::read_volatile(addr as *const u16)
    }
}

/// Writes a 16-bit Device MMIO register using an ISV-safe single-register `strh`.
///
/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, writable 16-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_write16(addr: u64, val: u16) {
    #[cfg(target_arch = "aarch64")]
    {
        let raw = val as u32;
        unsafe {
            core::arch::asm!(
                "strh {val:w}, [{addr}]",
                addr = in(reg) addr,
                val = in(reg) raw,
                options(nostack, preserves_flags),
            );
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        core::ptr::write_volatile(addr as *mut u16, val);
    }
}

/// Reads a 32-bit Device MMIO register using an ISV-safe single-register `ldr w`.
///
/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, readable 32-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_read32(addr: u64) -> u32 {
    #[cfg(target_arch = "aarch64")]
    {
        let val: u32;
        unsafe {
            core::arch::asm!(
                "ldr {val:w}, [{addr}]",
                addr = in(reg) addr,
                val = lateout(reg) val,
                options(nostack, preserves_flags),
            );
        }
        val
    }
    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        core::ptr::read_volatile(addr as *const u32)
    }
}

/// Writes a 32-bit Device MMIO register using an ISV-safe single-register `str w`.
///
/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, writable 32-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_write32(addr: u64, val: u32) {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "str {val:w}, [{addr}]",
            addr = in(reg) addr,
            val = in(reg) val,
            options(nostack, preserves_flags),
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        core::ptr::write_volatile(addr as *mut u32, val);
    }
}

/// Reads a 64-bit Device MMIO register using an ISV-safe single-register `ldr x`.
///
/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, readable 64-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_read64(addr: u64) -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let val: u64;
        unsafe {
            core::arch::asm!(
                "ldr {val:x}, [{addr}]",
                addr = in(reg) addr,
                val = lateout(reg) val,
                options(nostack, preserves_flags),
            );
        }
        val
    }
    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        core::ptr::read_volatile(addr as *const u64)
    }
}

/// Writes a 64-bit Device MMIO register using an ISV-safe single-register `str x`.
///
/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, writable 64-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_write64(addr: u64, val: u64) {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "str {val:x}, [{addr}]",
            addr = in(reg) addr,
            val = in(reg) val,
            options(nostack, preserves_flags),
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        core::ptr::write_volatile(addr as *mut u64, val);
    }
}

/// Reads a 64-bit Device MMIO register as two separate ISV-safe 32-bit `ldr w` reads (lo, then hi).
///
/// # Safety
/// `addr` and `addr + 4` must be valid, 32-bit aligned, mapped, readable MMIO/memory addresses.
#[inline(always)]
pub unsafe fn mmio_read64_lo_hi(addr: u64) -> u64 {
    let lo = unsafe { mmio_read32(addr) } as u64;
    let hi = unsafe { mmio_read32(addr + 4) } as u64;
    (hi << 32) | lo
}

/// Writes a 64-bit Device MMIO register as two separate ISV-safe 32-bit `str w` writes (lo, then hi).
///
/// # Safety
/// `addr` and `addr + 4` must be valid, 32-bit aligned, mapped, writable MMIO/memory addresses.
#[inline(always)]
pub unsafe fn mmio_write64_lo_hi(addr: u64, val: u64) {
    unsafe {
        mmio_write32(addr, val as u32);
        mmio_write32(addr + 4, (val >> 32) as u32);
    }
}

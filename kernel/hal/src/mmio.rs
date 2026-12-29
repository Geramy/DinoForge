//! Architecture-neutral MMIO hook registry for ISV-safe Device-nGnRnE CSR accesses.
//!
//! By default (`x86_64`, `riscv64`, or host unit tests), reads and writes fall back to
//! `core::ptr::{read,write}_volatile`. Architectures with strict hypervisor decode constraints
//! (such as AArch64 Stage-2 / Hypervisor.framework `ESR_EL2.ISV = 1`) register single-register
//! `ldrb`/`strb`/`ldrh`/`strh`/`ldr`/`str` handlers via [`register_mmio_ops`] during `Arch::early_init`.

use core::sync::atomic::{AtomicUsize, Ordering};

pub type MmioRead8Fn = unsafe fn(u64) -> u8;
pub type MmioWrite8Fn = unsafe fn(u64, u8);
pub type MmioRead16Fn = unsafe fn(u64) -> u16;
pub type MmioWrite16Fn = unsafe fn(u64, u16);
pub type MmioRead32Fn = unsafe fn(u64) -> u32;
pub type MmioWrite32Fn = unsafe fn(u64, u32);
pub type MmioRead64Fn = unsafe fn(u64) -> u64;
pub type MmioWrite64Fn = unsafe fn(u64, u64);

#[derive(Clone, Copy)]
pub struct MmioOps {
    pub read8: MmioRead8Fn,
    pub write8: MmioWrite8Fn,
    pub read16: MmioRead16Fn,
    pub write16: MmioWrite16Fn,
    pub read32: MmioRead32Fn,
    pub write32: MmioWrite32Fn,
    pub read64: MmioRead64Fn,
    pub write64: MmioWrite64Fn,
}

static MMIO_READ8_FN: AtomicUsize = AtomicUsize::new(0);
static MMIO_WRITE8_FN: AtomicUsize = AtomicUsize::new(0);
static MMIO_READ16_FN: AtomicUsize = AtomicUsize::new(0);
static MMIO_WRITE16_FN: AtomicUsize = AtomicUsize::new(0);
static MMIO_READ32_FN: AtomicUsize = AtomicUsize::new(0);
static MMIO_WRITE32_FN: AtomicUsize = AtomicUsize::new(0);
static MMIO_READ64_FN: AtomicUsize = AtomicUsize::new(0);
static MMIO_WRITE64_FN: AtomicUsize = AtomicUsize::new(0);

/// Registers architecture-provided ISV-safe MMIO read/write callbacks (typically in `Arch::early_init`).
pub fn register_mmio_ops(ops: MmioOps) {
    MMIO_READ8_FN.store(ops.read8 as *const () as usize, Ordering::Release);
    MMIO_WRITE8_FN.store(ops.write8 as *const () as usize, Ordering::Release);
    MMIO_READ16_FN.store(ops.read16 as *const () as usize, Ordering::Release);
    MMIO_WRITE16_FN.store(ops.write16 as *const () as usize, Ordering::Release);
    MMIO_READ32_FN.store(ops.read32 as *const () as usize, Ordering::Release);
    MMIO_WRITE32_FN.store(ops.write32 as *const () as usize, Ordering::Release);
    MMIO_READ64_FN.store(ops.read64 as *const () as usize, Ordering::Release);
    MMIO_WRITE64_FN.store(ops.write64 as *const () as usize, Ordering::Release);
}

/// Clears any registered architecture MMIO hooks back to the default volatile fallback.
pub fn clear_mmio_ops() {
    MMIO_READ8_FN.store(0, Ordering::Release);
    MMIO_WRITE8_FN.store(0, Ordering::Release);
    MMIO_READ16_FN.store(0, Ordering::Release);
    MMIO_WRITE16_FN.store(0, Ordering::Release);
    MMIO_READ32_FN.store(0, Ordering::Release);
    MMIO_WRITE32_FN.store(0, Ordering::Release);
    MMIO_READ64_FN.store(0, Ordering::Release);
    MMIO_WRITE64_FN.store(0, Ordering::Release);
}

/// # Safety
/// `addr` must be a valid, mapped, readable 8-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_read8(addr: u64) -> u8 {
    let f = MMIO_READ8_FN.load(Ordering::Acquire);
    if f != 0 {
        let func: MmioRead8Fn = unsafe { core::mem::transmute(f) };
        unsafe { func(addr) }
    } else {
        unsafe { core::ptr::read_volatile(addr as *const u8) }
    }
}

/// # Safety
/// `addr` must be a valid, mapped, writable 8-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_write8(addr: u64, val: u8) {
    let f = MMIO_WRITE8_FN.load(Ordering::Acquire);
    if f != 0 {
        let func: MmioWrite8Fn = unsafe { core::mem::transmute(f) };
        unsafe { func(addr, val) };
    } else {
        unsafe { core::ptr::write_volatile(addr as *mut u8, val) };
    }
}

/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, readable 16-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_read16(addr: u64) -> u16 {
    let f = MMIO_READ16_FN.load(Ordering::Acquire);
    if f != 0 {
        let func: MmioRead16Fn = unsafe { core::mem::transmute(f) };
        unsafe { func(addr) }
    } else {
        unsafe { core::ptr::read_volatile(addr as *const u16) }
    }
}

/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, writable 16-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_write16(addr: u64, val: u16) {
    let f = MMIO_WRITE16_FN.load(Ordering::Acquire);
    if f != 0 {
        let func: MmioWrite16Fn = unsafe { core::mem::transmute(f) };
        unsafe { func(addr, val) };
    } else {
        unsafe { core::ptr::write_volatile(addr as *mut u16, val) };
    }
}

/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, readable 32-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_read32(addr: u64) -> u32 {
    let f = MMIO_READ32_FN.load(Ordering::Acquire);
    if f != 0 {
        let func: MmioRead32Fn = unsafe { core::mem::transmute(f) };
        unsafe { func(addr) }
    } else {
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }
}

/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, writable 32-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_write32(addr: u64, val: u32) {
    let f = MMIO_WRITE32_FN.load(Ordering::Acquire);
    if f != 0 {
        let func: MmioWrite32Fn = unsafe { core::mem::transmute(f) };
        unsafe { func(addr, val) };
    } else {
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) };
    }
}

/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, readable 64-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_read64(addr: u64) -> u64 {
    let f = MMIO_READ64_FN.load(Ordering::Acquire);
    if f != 0 {
        let func: MmioRead64Fn = unsafe { core::mem::transmute(f) };
        unsafe { func(addr) }
    } else {
        unsafe { core::ptr::read_volatile(addr as *const u64) }
    }
}

/// # Safety
/// `addr` must be a valid, naturally aligned, mapped, writable 64-bit MMIO or memory address.
#[inline(always)]
pub unsafe fn mmio_write64(addr: u64, val: u64) {
    let f = MMIO_WRITE64_FN.load(Ordering::Acquire);
    if f != 0 {
        let func: MmioWrite64Fn = unsafe { core::mem::transmute(f) };
        unsafe { func(addr, val) };
    } else {
        unsafe { core::ptr::write_volatile(addr as *mut u64, val) };
    }
}

//! Shared `#![no_std]` early boot-log handoff ring between BPMP Stage-0, Stage-1 / UEFI
//! bootloaders, and the higher-half DinoForgeOS kernel.
//!
//! Layout at `BOOT_LOG_HANDOFF_VADDR` (16 pages / 64 KiB, mapped `R--` NX):
//! - Bytes `0..32`: [`BootLogPageHeader`] (`magic == *b"DFBLOG01"`)
//! - Bytes `32..65536`: UTF-8/ASCII log bytes (monotonically appended up to `capacity`)

use core::ptr::{read_volatile, write_volatile};

/// Magic identifying an initialized DinoForgeOS boot-log handoff ring.
pub const BOOT_LOG_MAGIC: [u8; 8] = *b"DFBLOG01";

/// Current `BootLogPageHeader` ABI version.
pub const BOOT_LOG_VERSION: u32 = 1;

/// Fixed virtual address where the early boot-log handoff pages are mapped `R--` for the kernel.
pub const BOOT_LOG_HANDOFF_VADDR: u64 = 0xFFFF_D000_0002_0000;

/// Number of 4 KiB pages reserved for the early boot-log handoff ring (`64 KiB`).
pub const BOOT_LOG_HANDOFF_PAGES: usize = 16;

/// Total byte size of the boot-log handoff buffer (`64 KiB`).
pub const BOOT_LOG_HANDOFF_BYTES: usize = BOOT_LOG_HANDOFF_PAGES * 4096;

/// Header size in bytes (32 bytes, 8-byte aligned).
pub const BOOT_LOG_HEADER_BYTES: usize = core::mem::size_of::<BootLogPageHeader>();

/// Maximum payload capacity in bytes inside a 64 KiB handoff ring (`65,504 B`).
pub const BOOT_LOG_DATA_CAPACITY: usize = BOOT_LOG_HANDOFF_BYTES - BOOT_LOG_HEADER_BYTES;

/// Flag stored in `BootInfo::_pad3` indicating `BOOT_LOG_HANDOFF_VADDR` is mapped and valid.
pub const BOOT_INFO_FLAG_BOOT_LOG: u32 = 1 << 0;

/// Switch 1 (`T210` / `T210B01`) fixed physical address for the shared BPMP Stage-0 + Stage-1
/// boot-log ring (`0x8007_0000..0x8008_0000`, inside the already-reserved `0x8000_0000..0x8008_0000`
/// low-DRAM region alongside the EL3 PSCI monitor at `0x8000_0000`).
pub const SWITCH1_BOOT_LOG_PHYS_BASE: u64 = 0x8007_0000;

/// `#[repr(C)]` header placed at offset 0 of the 64 KiB boot-log handoff buffer.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootLogPageHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub capacity: u32,
    pub write_len: u32,
    pub dropped_bytes: u32,
    pub _reserved: [u32; 2],
}

impl BootLogPageHeader {
    pub const fn new(capacity: u32) -> Self {
        Self {
            magic: BOOT_LOG_MAGIC,
            version: BOOT_LOG_VERSION,
            capacity,
            write_len: 0,
            dropped_bytes: 0,
            _reserved: [0; 2],
        }
    }

    pub fn is_valid(&self) -> bool {
        self.magic == BOOT_LOG_MAGIC
            && self.version == BOOT_LOG_VERSION
            && self.capacity > 0
            && (self.capacity as usize) <= BOOT_LOG_DATA_CAPACITY
            && self.write_len <= self.capacity
    }
}

/// Initializes a 64 KiB raw memory region at `base_ptr` as an empty `DFBLOG01` boot-log ring.
///
/// # Safety
/// `base_ptr` must point to at least `BOOT_LOG_HANDOFF_BYTES` writable bytes.
pub unsafe fn init_raw_boot_log_ring(base_ptr: *mut u8) {
    if base_ptr.is_null() {
        return;
    }
    let hdr = BootLogPageHeader::new(BOOT_LOG_DATA_CAPACITY as u32);
    unsafe {
        write_volatile(base_ptr as *mut BootLogPageHeader, hdr);
    }
}

/// Appends `bytes` into an existing `DFBLOG01` boot-log ring at `base_ptr`.
/// If `base_ptr` does not yet hold a valid header and `init_if_missing` is `true`, initializes it.
///
/// # Safety
/// `base_ptr` must point to at least `BOOT_LOG_HANDOFF_BYTES` writable bytes.
pub unsafe fn append_raw_boot_log_ring(base_ptr: *mut u8, bytes: &[u8], init_if_missing: bool) {
    if base_ptr.is_null() || bytes.is_empty() {
        return;
    }
    let hdr_ptr = base_ptr as *mut BootLogPageHeader;
    let mut hdr = unsafe { read_volatile(hdr_ptr) };
    if !hdr.is_valid() {
        if !init_if_missing {
            return;
        }
        hdr = BootLogPageHeader::new(BOOT_LOG_DATA_CAPACITY as u32);
        unsafe { write_volatile(hdr_ptr, hdr) };
    }

    let cap = hdr.capacity as usize;
    let cur = hdr.write_len as usize;
    let avail = cap.saturating_sub(cur);
    let take = bytes.len().min(avail);
    if take > 0 {
        let data_ptr = unsafe { base_ptr.add(BOOT_LOG_HEADER_BYTES + cur) };
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), data_ptr, take);
        }
        hdr.write_len = (cur + take) as u32;
    }
    let dropped = bytes.len().saturating_sub(take);
    if dropped > 0 {
        hdr.dropped_bytes = hdr.dropped_bytes.saturating_add(dropped as u32);
    }
    unsafe { write_volatile(hdr_ptr, hdr) };
}

/// Reads the valid byte slice from a `DFBLOG01` boot-log ring at `base_ptr`.
///
/// # Safety
/// `base_ptr` must be readable for `BOOT_LOG_HANDOFF_BYTES` bytes.
pub unsafe fn read_raw_boot_log_ring<'a>(base_ptr: *const u8) -> Option<(&'a [u8], u32)> {
    if base_ptr.is_null() {
        return None;
    }
    let hdr = unsafe { read_volatile(base_ptr as *const BootLogPageHeader) };
    if !hdr.is_valid() {
        return None;
    }
    let len = (hdr.write_len as usize).min(hdr.capacity as usize);
    let slice = unsafe { core::slice::from_raw_parts(base_ptr.add(BOOT_LOG_HEADER_BYTES), len) };
    Some((slice, hdr.dropped_bytes))
}

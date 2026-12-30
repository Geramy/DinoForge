//! BPMP Stage-0 pre-DRAM IRAM buffer and post-DRAM `DFBLOG01` 64 KiB shared boot-log ring
//! at `0x8007_0000` (`SWITCH1_BOOT_LOG_PHYS_BASE`).

use core::ptr::{read_volatile, write_volatile};

const BOOT_LOG_PHYS_BASE: u32 = 0x8007_0000;
const BOOT_LOG_HEADER_LEN: u32 = 32;
const BOOT_LOG_CAPACITY: u32 = 65_536 - BOOT_LOG_HEADER_LEN;
const PRE_DRAM_LOG_CAP: usize = 512;

static mut PRE_DRAM_LOG: [u8; PRE_DRAM_LOG_CAP] = [0u8; PRE_DRAM_LOG_CAP];
static mut PRE_DRAM_LOG_LEN: usize = 0;
static mut DRAM_BOOT_LOG_READY: bool = false;

pub fn record_byte(b: u8) {
    unsafe {
        if !DRAM_BOOT_LOG_READY {
            if PRE_DRAM_LOG_LEN < PRE_DRAM_LOG_CAP {
                PRE_DRAM_LOG[PRE_DRAM_LOG_LEN] = b;
                PRE_DRAM_LOG_LEN += 1;
            }
            return;
        }
        let len_ptr = (BOOT_LOG_PHYS_BASE + 16) as *mut u32;
        let cur = read_volatile(len_ptr);
        if cur < BOOT_LOG_CAPACITY {
            write_volatile((BOOT_LOG_PHYS_BASE + BOOT_LOG_HEADER_LEN + cur) as *mut u8, b);
            write_volatile(len_ptr, cur + 1);
        } else {
            let drop_ptr = (BOOT_LOG_PHYS_BASE + 20) as *mut u32;
            write_volatile(drop_ptr, read_volatile(drop_ptr).wrapping_add(1));
        }
    }
}

/// Initializes the shared `DFBLOG01` 64 KiB boot-log ring at `0x8007_0000` once DRAM is trained
/// and flushes all pre-DRAM IRAM `[DINOBOOT-BPMP]` lines into it.
pub fn enable_dram_boot_log() {
    unsafe {
        // Magic "DFBLOG01" LE words: "DFBL" = 0x4C42_4644, "OG01" = 0x3130_474F
        write_volatile(BOOT_LOG_PHYS_BASE as *mut u32, 0x4C42_4644);
        write_volatile((BOOT_LOG_PHYS_BASE + 4) as *mut u32, 0x3130_474F);
        write_volatile((BOOT_LOG_PHYS_BASE + 8) as *mut u32, 1); // version
        write_volatile((BOOT_LOG_PHYS_BASE + 12) as *mut u32, BOOT_LOG_CAPACITY);
        write_volatile((BOOT_LOG_PHYS_BASE + 16) as *mut u32, 0); // write_len
        write_volatile((BOOT_LOG_PHYS_BASE + 20) as *mut u32, 0); // dropped_bytes
        write_volatile((BOOT_LOG_PHYS_BASE + 24) as *mut u32, 0);
        write_volatile((BOOT_LOG_PHYS_BASE + 28) as *mut u32, 0);
        DRAM_BOOT_LOG_READY = true;
        let n = PRE_DRAM_LOG_LEN;
        for i in 0..n {
            record_byte(PRE_DRAM_LOG[i]);
        }
    }
}

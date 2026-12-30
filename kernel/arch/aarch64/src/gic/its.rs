//! ARM64 GICv3 Interrupt Translation Service (ITS) command queue, tables, and LPI MSI routing.

use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "none")]
use core::{arch::asm, sync::atomic::AtomicU64};

/// Physical address of GICv3 ITS `GITS_TRANSLATER` (GITS translation frame `+0x10040`).
pub const GITS_TRANSLATER_PHYS: u64 = 0x0809_0040;

#[cfg(target_os = "none")]
const GITS_BASE: u64 = super::HHDM_OFFSET + 0x0808_0000;

static GITS_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "none")]
static GITS_CWRITER_OFF: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "none")]
static GITS_RDBASE: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "none")]
static GITS_PROP_PHYS: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "none")]
static GITS_PEND_PHYS: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "none")]
static ITS_MAPPED_VECS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

#[cfg(target_os = "none")]
#[repr(C, align(4096))]
struct Page4K([u8; 4096]);

#[cfg(target_os = "none")]
#[repr(C, align(4096))]
struct Page64K([u8; 65536]);

#[cfg(target_os = "none")]
#[repr(C, align(4096))]
struct Page128K([u8; 131072]);

#[cfg(target_os = "none")]
static mut ITS_CMD_QUEUE: Page4K = Page4K([0; 4096]);
#[cfg(target_os = "none")]
static mut ITS_DEV_TABLE: Page64K = Page64K([0; 65536]);
#[cfg(target_os = "none")]
static mut ITS_COLL_TABLE: Page4K = Page4K([0; 4096]);
#[cfg(target_os = "none")]
static mut ITS_ITT_SHARED: Page4K = Page4K([0; 4096]);
#[cfg(target_os = "none")]
static mut ITS_LPI_PROP_TABLE: Page4K = Page4K([0x81; 4096]);
#[cfg(target_os = "none")]
static mut ITS_LPI_PEND_TABLE: Page128K = Page128K([0; 131072]);

#[cfg(target_os = "none")]
use crate::mmio::{mmio_read32, mmio_read64, mmio_write32, mmio_write64};

#[cfg(target_os = "none")]
fn gic_virt_to_phys(va: u64) -> u64 {
    use kernel_hal::{PageTable as _, VirtAddr};
    let pt = crate::paging::Aarch64PageTable::<4096>::from_active();
    if let Some(pa) = pt.translate(VirtAddr::new(va)) {
        return pa.as_u64();
    }
    if va >= super::HHDM_OFFSET && va < 0xffff_ffff_0000_0000 {
        va - super::HHDM_OFFSET
    } else {
        va
    }
}

#[cfg(target_os = "none")]
unsafe fn its_submit_cmd(dw0: u64, dw1: u64, dw2: u64, dw3: u64) {
    let off = GITS_CWRITER_OFF.load(Ordering::Acquire) as usize;
    let slot = (off % 4096) / 8;
    unsafe {
        let queue_ptr = (&raw mut ITS_CMD_QUEUE.0) as *mut u8 as *mut u64;
        core::ptr::write_volatile(queue_ptr.add(slot), dw0);
        core::ptr::write_volatile(queue_ptr.add(slot + 1), dw1);
        core::ptr::write_volatile(queue_ptr.add(slot + 2), dw2);
        core::ptr::write_volatile(queue_ptr.add(slot + 3), dw3);
        asm!("dsb sy", options(nostack, preserves_flags));
        let next_off = ((off + 32) % 4096) as u64;
        GITS_CWRITER_OFF.store(next_off, Ordering::Release);
        mmio_write64(GITS_BASE + 0x0088, next_off);
        for _ in 0..100_000u32 {
            let creadr = mmio_read64(GITS_BASE + 0x0090) & 0xFFFFF;
            if creadr == next_off {
                break;
            }
            core::hint::spin_loop();
        }
    }
}

#[cfg(target_os = "none")]
pub(super) fn init_gicv3_its() {
    if GITS_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let iidr = unsafe { mmio_read32(GITS_BASE + 0x0004) };
    if iidr == 0 || iidr == 0xFFFF_FFFF {
        return;
    }
    let typer = unsafe { mmio_read64(GITS_BASE + 0x0008) };
    let pta = ((typer >> 19) & 1) != 0;
    let rdbase = if pta { 0x080A_0000u64 >> 16 } else { 0u64 };
    GITS_RDBASE.store(rdbase, Ordering::Release);

    let prop_phys = gic_virt_to_phys(unsafe { (&raw const ITS_LPI_PROP_TABLE.0) as usize as u64 });
    let pend_raw = gic_virt_to_phys(unsafe { (&raw const ITS_LPI_PEND_TABLE.0) as usize as u64 });
    let pend_phys = (pend_raw + 0xFFFF) & !0xFFFF;
    GITS_PROP_PHYS.store(prop_phys, Ordering::Release);
    GITS_PEND_PHYS.store(pend_phys, Ordering::Release);

    unsafe {
        // Configure CPU0 Redistributor LPI tables + enable LPIs
        let ctlr = mmio_read32(super::GICR_BASE + 0x000);
        if (ctlr & 1) == 0 {
            // IDbits=11 => 2^(11+1) = 4096 LPIs matching 4 KiB `ITS_LPI_PROP_TABLE`
            mmio_write64(
                super::GICR_BASE + 0x0070,
                (prop_phys & 0x000F_FFFF_FFFF_F000) | (0b01 << 10) | (0b111 << 7) | 11,
            );
            mmio_write64(
                super::GICR_BASE + 0x0078,
                (1u64 << 62) | (pend_phys & 0x000F_FFFF_0000) | (0b01 << 10) | (0b111 << 7),
            );
            mmio_write32(super::GICR_BASE + 0x000, ctlr | 1);
        }

        // Disable ITS before programming BASER / CBASER
        let its_ctlr = mmio_read32(GITS_BASE + 0x0000);
        mmio_write32(GITS_BASE + 0x0000, its_ctlr & !1);

        let cmd_phys = gic_virt_to_phys((&raw const ITS_CMD_QUEUE.0) as usize as u64);
        mmio_write64(
            GITS_BASE + 0x0080,
            (1u64 << 63) | (0b111 << 59) | (0b01 << 53) | (cmd_phys & 0x000F_FFFF_FFFF_F000),
        );
        mmio_write64(GITS_BASE + 0x0088, 0);
        GITS_CWRITER_OFF.store(0, Ordering::Release);

        let dev_phys = gic_virt_to_phys((&raw const ITS_DEV_TABLE.0) as usize as u64);
        let coll_phys = gic_virt_to_phys((&raw const ITS_COLL_TABLE.0) as usize as u64);
        for i in 0..8u64 {
            let reg_addr = GITS_BASE + 0x0100 + i * 8;
            let val = mmio_read64(reg_addr);
            let ty = (val >> 56) & 0x7;
            if ty == 1 {
                // Devices table: 16 x 4 KiB pages = 64 KiB
                mmio_write64(
                    reg_addr,
                    (1u64 << 63)
                        | (0b111 << 59)
                        | (0b01 << 53)
                        | (dev_phys & 0x0000_FFFF_FFFF_F000)
                        | 15,
                );
            } else if ty == 4 {
                // Interrupt collections table: 1 x 4 KiB page
                mmio_write64(
                    reg_addr,
                    (1u64 << 63)
                        | (0b111 << 59)
                        | (0b01 << 53)
                        | (coll_phys & 0x0000_FFFF_FFFF_F000),
                );
            }
        }

        mmio_write32(GITS_BASE + 0x0000, its_ctlr | 1);
        asm!("dsb sy; isb", options(nostack, preserves_flags));

        // MAPC ICID=0 -> RDbase, Valid=1
        its_submit_cmd(0x09, 0, (1u64 << 63) | (rdbase << 16), 0);
        its_submit_cmd(0x05, 0, rdbase << 16, 0);
        its_submit_cmd(0x0D, 0, 0, 0);
        its_submit_cmd(0x05, 0, rdbase << 16, 0);

        // MAPD for PCIe bus 0 device slots 0..32 (DeviceID = slot << 3)
        let itt_phys = gic_virt_to_phys((&raw const ITS_ITT_SHARED.0) as usize as u64);
        for slot in 0..32u64 {
            let dev_id = slot << 3;
            its_submit_cmd(
                (dev_id << 32) | 0x08,
                7, // 256 events (0..=255)
                (1u64 << 63) | (itt_phys & 0x000F_FFFF_FFFF_FF00),
                0,
            );
        }
        its_submit_cmd(0x05, 0, rdbase << 16, 0);
    }
    GITS_ACTIVE.store(true, Ordering::Release);
}

#[cfg(target_os = "none")]
pub(super) unsafe fn configure_secondary_redistributor_lpis(gicr: u64) {
    if !GITS_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let prop_phys = GITS_PROP_PHYS.load(Ordering::Acquire);
    let pend_phys = GITS_PEND_PHYS.load(Ordering::Acquire);
    unsafe {
        let ctlr = mmio_read32(gicr + 0x000);
        if (ctlr & 1) == 0 && prop_phys != 0 && pend_phys != 0 {
            mmio_write64(
                gicr + 0x0070,
                (prop_phys & 0x000F_FFFF_FFFF_F000) | (0b01 << 10) | (0b111 << 7) | 11,
            );
            mmio_write64(
                gicr + 0x0078,
                (1u64 << 62) | (pend_phys & 0x000F_FFFF_0000) | (0b01 << 10) | (0b111 << 7),
            );
            mmio_write32(gicr + 0x000, ctlr | 1);
        }
    }
}

/// Maps MSI `vector` (`EventID = vector`) on GICv3 ITS to LPI `8192 + vector` targeting `target_cpu`.
pub fn configure_its_msi(target_cpu: u32, vector: u8) -> bool {
    #[cfg(target_os = "none")]
    {
        if !super::is_active() || crate::apple::is_aic_active() || super::is_gicv2() {
            return false;
        }
        if !GITS_ACTIVE.load(Ordering::Acquire) {
            init_gicv3_its();
        }
        if !GITS_ACTIVE.load(Ordering::Acquire) {
            return false;
        }
        let word = (vector as usize) / 64;
        let bit = 1u64 << ((vector as usize) % 64);
        if (ITS_MAPPED_VECS[word].load(Ordering::Acquire) & bit) != 0 {
            return true;
        }
        let rdbase = GITS_RDBASE.load(Ordering::Acquire);
        let pintid = 8192u64 + (vector as u64);
        let ev = vector as u64;
        let icid = (target_cpu as u64) & 0xFFFF;
        unsafe {
            for slot in 0..32u64 {
                let dev_id = slot << 3;
                its_submit_cmd((dev_id << 32) | 0x0A, (pintid << 32) | ev, icid, 0);
            }
            its_submit_cmd(0x0D, 0, icid, 0);
            its_submit_cmd(0x05, 0, rdbase << 16, 0);
        }
        ITS_MAPPED_VECS[word].fetch_or(bit, Ordering::Release);
        true
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (target_cpu, vector);
        GITS_ACTIVE.load(Ordering::Acquire)
    }
}

/// Returns `true` when GICv3 ITS has been discovered and initialized.
pub fn is_its_active() -> bool {
    GITS_ACTIVE.load(Ordering::Acquire)
}

use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{FrameAllocator, HalError};

pub const XHCI_PAGE_SIZE: usize = 4096;
pub const CMD_RING_TRBS: usize = 256; // 255 command slots + 1 Link TRB
pub const EVENT_RING_TRBS: usize = 256;
pub const EP0_RING_TRBS: usize = 256;

// xHCI TRB Types (bits 15:10 of control word)
pub const TRB_NORMAL: u8 = 1;
pub const TRB_SETUP_STAGE: u8 = 2;
pub const TRB_DATA_STAGE: u8 = 3;
pub const TRB_STATUS_STAGE: u8 = 4;
pub const TRB_LINK: u8 = 6;
pub const TRB_ENABLE_SLOT: u8 = 9;
pub const TRB_DISABLE_SLOT: u8 = 10;
pub const TRB_ADDRESS_DEVICE: u8 = 11;
pub const TRB_CONFIGURE_ENDPOINT: u8 = 12;
pub const TRB_NOOP_CMD: u8 = 23;
pub const TRB_TRANSFER_EVENT: u8 = 32;
pub const TRB_CMD_COMPLETION_EVENT: u8 = 33;
pub const TRB_PORT_STATUS_CHANGE_EVENT: u8 = 34;

// xHCI Completion Codes (bits 31:24 of event TRB status word)
pub const CC_SUCCESS: u8 = 1;
pub const CC_SHORT_PACKET: u8 = 13;

// xHCI Extended Capability IDs
pub const XHCI_EXT_CAP_LEGACY: u8 = 1;
pub const USBLEGSUP_BIOS_OWNED: u32 = 1 << 16;
pub const USBLEGSUP_OS_OWNED: u32 = 1 << 24;

// PORTSC bits
pub const PORTSC_CCS: u32 = 1 << 0;
pub const PORTSC_PED: u32 = 1 << 1;
pub const PORTSC_PR: u32 = 1 << 4;
pub const PORTSC_PP: u32 = 1 << 9;
pub const PORTSC_CHANGE_BITS: u32 =
    (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 22) | (1 << 23);

// Interrupter 0 offsets relative to Runtime Registers base (`cap + rtsoff`)
pub const INTR0_IMAN: u64 = 0x20;
pub const INTR0_IMOD: u64 = 0x24;
pub const INTR0_ERSTSZ: u64 = 0x28;
pub const INTR0_ERSTBA: u64 = 0x30;
pub const INTR0_ERDP: u64 = 0x38;

/// Extracts `Max Scratchpad Buffers` from `HCSPARAMS2` (bits 25:21 = Hi, bits 31:27 = Lo).
#[inline]
pub const fn decode_max_scratchpads(hcsparams2: u32) -> usize {
    let hi = ((hcsparams2 >> 21) & 0x1F) as usize;
    let lo = ((hcsparams2 >> 27) & 0x1F) as usize;
    (hi << 5) | lo
}

#[derive(Debug, Clone, Copy)]
pub struct XhciInfo {
    pub hci_version: u16,
    pub max_slots: u8,
    pub max_ports: u8,
    pub connected_ports: u8,
    pub scratchpad_count: usize,
}

/// Performs `USBLEGSUP` BIOS-to-OS ownership handoff by walking xHCI Extended Capabilities
/// starting at `HCCPARAMS1.xECP`. Returns `true` if a legacy cap was found and handed off.
pub fn perform_bios_handoff(cap: &MmioRegion, hccparams1: u32) -> bool {
    let mut xecp_dw = (hccparams1 >> 16) & 0xFFFF;
    if xecp_dw == 0 {
        return false;
    }
    let mut off = (xecp_dw as u64) * 4;
    for _ in 0..32 {
        let hdr = cap.read32(off);
        let cap_id = (hdr & 0xFF) as u8;
        let next_dw = (hdr >> 8) & 0xFF;
        if cap_id == XHCI_EXT_CAP_LEGACY {
            if (hdr & USBLEGSUP_BIOS_OWNED) != 0 {
                cap.write32(off, hdr | USBLEGSUP_OS_OWNED);
                let mut spins = 0u32;
                while (cap.read32(off) & USBLEGSUP_BIOS_OWNED) != 0 && spins < 5_000_000 {
                    core::hint::spin_loop();
                    spins += 1;
                }
            } else {
                cap.write32(off, hdr | USBLEGSUP_OS_OWNED);
            }
            // Disable legacy SMI generation in USBLEGCTLSTS (cap + 0x04)
            let ctl = cap.read32(off + 4);
            cap.write32(off + 4, (ctl & !0x0000_E01F) | 0xE000_0000);
            return true;
        }
        if next_dw == 0 {
            break;
        }
        xecp_dw += next_dw;
        off = (xecp_dw as u64) * 4;
    }
    false
}

pub(crate) fn alloc_zero_frame<FA: FrameAllocator>(
    hhdm_offset: u64,
    alloc: &mut FA,
) -> Result<u64, HalError> {
    let phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
    unsafe { core::ptr::write_bytes((hhdm_offset + phys) as *mut u8, 0, XHCI_PAGE_SIZE) };
    Ok(phys)
}

//! xHCI 16-byte TRB, ERST entry, and EP0 software ring.

use crate::regs::{EP0_RING_TRBS, TRB_ADDRESS_DEVICE, TRB_ENABLE_SLOT, TRB_LINK};

/// 16-byte xHCI Transfer / Command / Event Ring Block (TRB).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XhciTrb {
    pub param: u64,
    pub status: u32,
    pub control: u32,
}

const _: () = assert!(core::mem::size_of::<XhciTrb>() == 16);

impl XhciTrb {
    pub const fn new(param: u64, status: u32, trb_type: u8, flags: u32) -> Self {
        Self {
            param,
            status,
            control: flags | (((trb_type as u32) & 0x3F) << 10),
        }
    }

    pub const fn link(ring_base_phys: u64, toggle_cycle: bool) -> Self {
        let tc = if toggle_cycle { 1u32 << 1 } else { 0 };
        Self::new(ring_base_phys & !0xF, 0, TRB_LINK, tc)
    }

    pub const fn enable_slot() -> Self {
        Self::new(0, 0, TRB_ENABLE_SLOT, 0)
    }

    pub const fn address_device(input_ctx_phys: u64, slot_id: u8) -> Self {
        Self::new(
            input_ctx_phys & !0xF,
            0,
            TRB_ADDRESS_DEVICE,
            (slot_id as u32) << 24,
        )
    }

    #[inline]
    pub const fn trb_type(&self) -> u8 {
        ((self.control >> 10) & 0x3F) as u8
    }

    #[inline]
    pub const fn cycle(&self) -> bool {
        (self.control & 1) != 0
    }

    #[inline]
    pub const fn completion_code(&self) -> u8 {
        ((self.status >> 24) & 0xFF) as u8
    }

    #[inline]
    pub const fn slot_id(&self) -> u8 {
        ((self.control >> 24) & 0xFF) as u8
    }
}

/// 16-byte Event Ring Segment Table (ERST) entry.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ErstEntry {
    pub ring_seg_base: u64,
    pub ring_seg_size: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<ErstEntry>() == 16);

/// Active EP0 Control Transfer Ring for an addressed xHCI device slot.
#[derive(Debug, Clone, Copy)]
pub struct XhciEp0Ring {
    pub slot_id: u8,
    pub ring_phys: u64,
    pub ring_virt: u64,
    pub enqueue: usize,
    pub pcs: bool,
}

impl XhciEp0Ring {
    pub(crate) fn push_trb(&mut self, mut trb: XhciTrb) {
        if self.pcs {
            trb.control |= 1;
        } else {
            trb.control &= !1;
        }
        let ring = unsafe {
            core::slice::from_raw_parts_mut(self.ring_virt as *mut XhciTrb, EP0_RING_TRBS)
        };
        unsafe { core::ptr::write_volatile(&mut ring[self.enqueue], trb) };
        self.enqueue += 1;
        if self.enqueue >= EP0_RING_TRBS - 1 {
            let mut link = XhciTrb::link(self.ring_phys, true);
            if self.pcs {
                link.control |= 1;
            }
            unsafe { core::ptr::write_volatile(&mut ring[EP0_RING_TRBS - 1], link) };
            self.enqueue = 0;
            self.pcs = !self.pcs;
        }
    }
}


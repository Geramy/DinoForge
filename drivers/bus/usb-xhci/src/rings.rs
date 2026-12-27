use crate::regs::{
    CC_SUCCESS, CMD_RING_TRBS, EP0_RING_TRBS, EVENT_RING_TRBS, INTR0_ERDP, INTR0_ERSTBA,
    INTR0_ERSTSZ, INTR0_IMAN, INTR0_IMOD, PORTSC_CCS, TRB_ADDRESS_DEVICE, TRB_CMD_COMPLETION_EVENT,
    TRB_ENABLE_SLOT, TRB_LINK, XhciInfo, alloc_zero_frame, decode_max_scratchpads,
    perform_bios_handoff as regs_bios_handoff,
};
use core::sync::atomic::{Ordering, fence};
use drv_pci::PciDevice;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::PciBindCtx;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, PageTable};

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

pub struct XhciController {
    pub(crate) cap: MmioRegion,
    pub(crate) op: MmioRegion,
    pub(crate) rt: MmioRegion,
    pub(crate) db: MmioRegion,
    pub(crate) hhdm_offset: u64,
    pub rtsoff: u64,
    pub dboff: u64,
    pub dcbaa_phys: u64,
    pub cmd_ring_phys: u64,
    pub event_ring_phys: u64,
    pub erst_phys: u64,
    pub(crate) cmd_enqueue: usize,
    pub(crate) cmd_pcs: bool,
    pub(crate) event_dequeue: usize,
    pub(crate) event_ccs: bool,
    pub(crate) context_size: usize,
    pub(crate) info: XhciInfo,
}

impl DriverMeta for XhciController {
    const NAME: &'static str = "usb-xhci";
    const KIND: DriverKind = DriverKind::Bus;
}

impl XhciController {
    pub fn matches_pci(dev: &PciDevice) -> bool {
        dev.class_code == 0x0C && dev.subclass == 0x03 && dev.prog_if == 0x30
    }

    pub fn info(&self) -> XhciInfo {
        self.info
    }

    pub fn is_running(&self) -> bool {
        (self.op.read32(0x04) & 1) == 0
    }

    /// Performs `USBLEGSUP` BIOS-to-OS ownership handoff by walking xHCI Extended Capabilities
    /// starting at `HCCPARAMS1.xECP`. Returns `true` if a legacy cap was found and handed off.
    pub fn perform_bios_handoff(cap: &MmioRegion, hccparams1: u32) -> bool {
        regs_bios_handoff(cap, hccparams1)
    }

    /// Constructs an `XhciController` directly from pre-mapped MMIO regions and pre-allocated
    /// DMA ring physical addresses.
    #[allow(clippy::too_many_arguments)]
    pub const fn from_raw_parts(
        cap: MmioRegion,
        op: MmioRegion,
        rt: MmioRegion,
        db: MmioRegion,
        hhdm_offset: u64,
        rtsoff: u64,
        dboff: u64,
        dcbaa_phys: u64,
        cmd_ring_phys: u64,
        event_ring_phys: u64,
        erst_phys: u64,
        context_size: usize,
        info: XhciInfo,
    ) -> Self {
        Self {
            cap,
            op,
            rt,
            db,
            hhdm_offset,
            rtsoff,
            dboff,
            dcbaa_phys,
            cmd_ring_phys,
            event_ring_phys,
            erst_phys,
            cmd_enqueue: 0,
            cmd_pcs: true,
            event_dequeue: 0,
            event_ccs: true,
            context_size,
            info,
        }
    }

    pub fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let bar0 = ctx.dev.bars[0].ok_or(HalError::NotMapped)?;
        if !bar0.is_mmio || bar0.base == 0 {
            return Err(HalError::NotMapped);
        }
        ctx.ecam.enable_bus_master_and_mmio(ctx.dev.bdf);

        let mmio_size = (bar0.size as usize).clamp(0x4000, 0x10000);
        let cap_va = ctx
            .mmio_bridge
            .map_aperture(bar0.base, mmio_size, false, ctx.pt, ctx.alloc)?;
        let cap_base = cap_va.as_u64();
        let cap = MmioRegion::new(cap_base);

        // Capability registers
        let cap0 = cap.read32(0x00);
        let cap_len = (cap0 & 0xFF) as u64;
        let hci_version = (cap0 >> 16) as u16;
        let hcsparams1 = cap.read32(0x04);
        let hcsparams2 = cap.read32(0x08);
        let hccparams1 = cap.read32(0x10);
        let dboff = (cap.read32(0x14) & !0x3) as u64;
        let rtsoff = (cap.read32(0x18) & !0x1F) as u64;

        let max_slots = (hcsparams1 & 0xFF) as u8;
        let max_ports = ((hcsparams1 >> 24) & 0xFF) as u8;
        let scratchpad_count = decode_max_scratchpads(hcsparams2);
        let context_size = if (hccparams1 & (1 << 2)) != 0 { 64 } else { 32 };

        // 1. Perform USBLEGSUP BIOS-to-OS handoff before touching operational registers
        let _ = Self::perform_bios_handoff(&cap, hccparams1);

        let op = MmioRegion::new(cap_base + cap_len);
        let rt = MmioRegion::new(cap_base + rtsoff);
        let db = MmioRegion::new(cap_base + dboff);

        // 2. Wait for Controller Not Ready (USBSTS.CNR bit 11) == 0
        let mut spins = 0u32;
        while (op.read32(0x04) & (1 << 11)) != 0 {
            core::hint::spin_loop();
            spins += 1;
            if spins > 20_000_000 {
                return Err(HalError::Exhausted);
            }
        }

        // 3. Halt controller (USBCMD.RS = 0) and reset (USBCMD.HCRST = 1)
        let cmd = op.read32(0x00);
        op.write32(0x00, cmd & !1);
        spins = 0;
        while (op.read32(0x04) & 1) == 0 && spins < 20_000_000 {
            core::hint::spin_loop();
            spins += 1;
        }
        op.write32(0x00, 1 << 1); // HCRST
        spins = 0;
        while ((op.read32(0x00) & (1 << 1)) != 0 || (op.read32(0x04) & (1 << 11)) != 0)
            && spins < 20_000_000
        {
            core::hint::spin_loop();
            spins += 1;
        }

        // 4. Configure MaxSlotsEn, DCBAA, Scratchpad Buffer Array
        let enabled_slots = max_slots.min(32);
        op.write32(0x38, enabled_slots as u32);
        let dcbaa_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let cmd_ring_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let event_ring_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let erst_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;

        if scratchpad_count > 0 {
            let sp_array_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
            let sp_array = (ctx.hhdm_offset + sp_array_phys) as *mut u64;
            let n_sp = scratchpad_count.min(512);
            for i in 0..n_sp {
                let buf_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
                unsafe { core::ptr::write_volatile(sp_array.add(i), buf_phys) };
            }
            // DCBAA[0] points to the Scratchpad Buffer Array per xHCI Section 6.1
            unsafe {
                core::ptr::write_volatile(
                    (ctx.hhdm_offset + dcbaa_phys) as *mut u64,
                    sp_array_phys,
                )
            };
        }

        op.write64_lo_hi(0x30, dcbaa_phys);
        // Command Ring Control Register (CRCR): Ring Cycle State = 1
        op.write64_lo_hi(0x18, cmd_ring_phys | 1);

        // 5. Configure Event Ring Segment Table (ERST) and Interrupter 0
        let erst_entry = ErstEntry {
            ring_seg_base: event_ring_phys,
            ring_seg_size: EVENT_RING_TRBS as u32,
            reserved: 0,
        };
        unsafe {
            core::ptr::write_volatile(
                (ctx.hhdm_offset + erst_phys) as *mut ErstEntry,
                erst_entry,
            );
        }
        fence(Ordering::Release);
        rt.write32(INTR0_ERSTSZ, 1);
        rt.write64_lo_hi(INTR0_ERDP, event_ring_phys | (1 << 3));
        rt.write64_lo_hi(INTR0_ERSTBA, erst_phys);
        rt.write32(INTR0_IMOD, 0);
        rt.write32(INTR0_IMAN, 0x3); // Clear IP + enable IE

        // 6. Start controller (USBCMD.RS = 1, INTE = 1)
        op.write32(0x00, 1 | (1 << 2));

        // 7. Count connected root hub ports
        let mut connected_ports = 0u8;
        for port in 0..(max_ports as u64) {
            let portsc = op.read32(0x400 + port * 0x10);
            if (portsc & PORTSC_CCS) != 0 {
                connected_ports += 1;
            }
        }

        Ok(Self::from_raw_parts(
            cap,
            op,
            rt,
            db,
            ctx.hhdm_offset,
            rtsoff,
            dboff,
            dcbaa_phys,
            cmd_ring_phys,
            event_ring_phys,
            erst_phys,
            context_size,
            XhciInfo {
                hci_version,
                max_slots,
                max_ports,
                connected_ports,
                scratchpad_count,
            },
        ))
    }

    /// Enqueues a Command TRB onto the Command Ring (handling Link TRB wrap) and rings `DB[0]`.
    pub fn enqueue_command(&mut self, mut trb: XhciTrb) {
        if self.cmd_pcs {
            trb.control |= 1;
        } else {
            trb.control &= !1;
        }
        let cmd_ring_virt = self.hhdm_offset + self.cmd_ring_phys;
        let ring = unsafe {
            core::slice::from_raw_parts_mut(cmd_ring_virt as *mut XhciTrb, CMD_RING_TRBS)
        };
        unsafe { core::ptr::write_volatile(&mut ring[self.cmd_enqueue], trb) };
        self.cmd_enqueue += 1;
        if self.cmd_enqueue >= CMD_RING_TRBS - 1 {
            let mut link = XhciTrb::link(self.cmd_ring_phys, true);
            if self.cmd_pcs {
                link.control |= 1;
            }
            unsafe { core::ptr::write_volatile(&mut ring[CMD_RING_TRBS - 1], link) };
            self.cmd_enqueue = 0;
            self.cmd_pcs = !self.cmd_pcs;
        }
        fence(Ordering::Release);
        // Ring Host Controller Command Doorbell (DB[0] = 0)
        self.db.write32(0, 0);
    }

    /// Polls Interrupter 0's Event Ring for the next completed Event TRB, advancing `ERDP`.
    pub fn poll_event(&mut self) -> Option<XhciTrb> {
        let ev_ring_virt = self.hhdm_offset + self.event_ring_phys;
        let ring = unsafe {
            core::slice::from_raw_parts(ev_ring_virt as *const XhciTrb, EVENT_RING_TRBS)
        };
        let trb = unsafe { core::ptr::read_volatile(&ring[self.event_dequeue]) };
        if trb.cycle() != self.event_ccs {
            return None;
        }
        fence(Ordering::Acquire);
        self.event_dequeue += 1;
        if self.event_dequeue >= EVENT_RING_TRBS {
            self.event_dequeue = 0;
            self.event_ccs = !self.event_ccs;
        }
        let erdp = (self.event_ring_phys + (self.event_dequeue * 16) as u64) | (1 << 3);
        self.rt.write64_lo_hi(INTR0_ERDP, erdp);
        Some(trb)
    }

    /// Waits for a `TRB_CMD_COMPLETION_EVENT` on the Event Ring and verifies `CC_SUCCESS`.
    pub fn wait_command_completion(&mut self) -> Result<XhciTrb, HalError> {
        for _ in 0..5_000_000u32 {
            if let Some(ev) = self.poll_event()
                && ev.trb_type() == TRB_CMD_COMPLETION_EVENT
            {
                if ev.completion_code() == CC_SUCCESS {
                    return Ok(ev);
                }
                return Err(HalError::Unsupported);
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    pub fn cap_region(&self) -> MmioRegion {
        self.cap
    }
}

//! Intel 82574L / e1000e PCIe Gigabit Ethernet CRTP hardware leaf.


mod ring_hw;

use kernel_driver_kit::eth_ring_crtp::{
    EthernetRingEngine, EthernetRingHw, IrqStatus, IrqWakeSink, 
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, PageTable};
use crate::regs::{
    CTRL_PHY_RST, CTRL_RST, CTRL_SLU, EERD_DONE_MASK, EERD_START,
    RAH_AV, REG_CTRL, REG_EERD, REG_IMC, REG_RAH0, REG_RAL0, 
    
    
};

/// Intel 82574L / e1000e Interrupt Cause Read register (0x00C0).
pub const REG_ICR: u64 = 0x00C0;
/// Intel 82574L / e1000e Interrupt Mask Set/Read register (0x00D0).
pub const REG_IMS: u64 = 0x00D0;

/// Interrupt cause/mask bit: Transmit Descriptor Written Back.
pub const ICR_TXDW: u32 = 1 << 0;
/// Interrupt cause/mask bit: Transmit Queue Empty.
pub const ICR_TXQE: u32 = 1 << 1;
/// Interrupt cause/mask bit: Link Status Change.
pub const ICR_LSC: u32 = 1 << 2;
/// Interrupt cause/mask bit: Receive Descriptor Minimum Threshold.
pub const ICR_RXDMT0: u32 = 1 << 4;
/// Interrupt cause/mask bit: Receiver Overrun.
pub const ICR_RXO: u32 = 1 << 6;
/// Interrupt cause/mask bit: Receiver Timer Interrupt (packet ready).
pub const ICR_RXT0: u32 = 1 << 7;
/// Default interrupt enable mask for e1000e RX/TX/Link/Overrun events.
pub const IMS_ENABLE_MASK: u32 = ICR_RXT0 | ICR_TXDW | ICR_LSC | ICR_RXO;

pub struct IntelE1000eHw {
    pub(super) regs: Option<MmioRegion>,
    pub(super) mac: [u8; 6],
    pub(super) detached_ims: u32,
    pub(super) detached_imc: u32,
    pub(super) detached_icr: u32,
}

pub type IntelE1000eDevice<D> = EthernetRingEngine<IntelE1000eHw, D>;

impl IntelE1000eHw {
    /// Constructs a detached (`None` MMIO) e1000e hardware leaf for deterministic host testing.
    pub const fn new_detached(mac: [u8; 6]) -> Self {
        Self {
            regs: None,
            mac,
            detached_ims: 0,
            detached_imc: 0xFFFF_FFFF,
            detached_icr: 0,
        }
    }

    /// Returns `true` when operating in detached (`None` MMIO) mode.
    pub const fn is_detached(&self) -> bool {
        self.regs.is_none()
    }

    /// Returns the mapped MMIO register region, if attached.
    pub const fn regs(&self) -> Option<MmioRegion> {
        self.regs
    }

    /// Returns the active interrupt mask set register (`REG_IMS`).
    pub fn ims(&self) -> u32 {
        match self.regs {
            Some(regs) => regs.read32(REG_IMS),
            None => self.detached_ims,
        }
    }

    /// Returns the active interrupt mask clear register (`REG_IMC`).
    pub fn imc(&self) -> u32 {
        match self.regs {
            Some(regs) => regs.read32(REG_IMC),
            None => self.detached_imc,
        }
    }

    /// Latches a synthetic interrupt cause when running in detached (`None` MMIO) mode.
    pub fn inject_detached_irq(&mut self, cause: u32) {
        self.detached_icr |= cause;
    }

    /// Clears `REG_IMC` and writes `REG_IMS = ICR_RXT0 | ICR_TXDW | ICR_LSC | ICR_RXO`.
    pub fn enable_interrupts(&mut self) {
        self.hw_enable_interrupts();
    }

    /// Acknowledges `REG_ICR` and wakes RX/TX waiters via `wake` without dynamic dispatch.
    pub fn on_irq<W: IrqWakeSink>(&mut self, wake: &W, iface_idx: usize) -> IrqStatus {
        let status = self.hw_ack_irq();
        if status.rx_ready {
            wake.wake_rx_waiters(iface_idx);
        }
        if status.tx_done {
            wake.wake_tx_waiters(iface_idx);
        }
        status
    }
    /// Reads a 16-bit word from the e1000e EEPROM/NVM via `EERD` (0x0014).
    /// Supports both 82574L/e1000e (`addr << 2`, DONE bit 1) and 8254x (`addr << 8`, DONE bit 4).
    pub fn read_eeprom_word(regs: MmioRegion, word_addr: u16, legacy_8254x: bool) -> Option<u16> {
        let shift = if legacy_8254x { 8 } else { 2 };
        regs.write32(REG_EERD, ((word_addr as u32) << shift) | EERD_START);
        for _ in 0..10_000u32 {
            let val = regs.read32(REG_EERD);
            if (val & EERD_DONE_MASK) != 0 {
                return Some((val >> 16) as u16);
            }
            core::hint::spin_loop();
        }
        None
    }

    /// Performs hardware reset (`CTRL.RST`), clears interrupts, resolves MAC via RAL0/RAH0 with
    /// EEPROM/NVM fallback, and raises `CTRL.SLU`.
    pub fn init_from_mmio(regs: MmioRegion, device_id: u16, fallback_seed: u8) -> Self {
        // Silence interrupts before reset
        regs.write32(REG_IMC, 0xFFFF_FFFF);

        // Issue CTRL.RST (bit 26) and poll boundedly for self-clear
        let ctrl = regs.read32(REG_CTRL);
        regs.write32(REG_CTRL, ctrl | CTRL_RST);
        for _ in 0..100_000u32 {
            if (regs.read32(REG_CTRL) & CTRL_RST) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // Mask interrupts again after reset and bring link up (CTRL.SLU, clear PHY_RST)
        regs.write32(REG_IMC, 0xFFFF_FFFF);
        let post_ctrl = (regs.read32(REG_CTRL) & !(CTRL_RST | CTRL_PHY_RST)) | CTRL_SLU;
        regs.write32(REG_CTRL, post_ctrl);

        // 1. Read MAC from RAL0 (0x5400) / RAH0 (0x5404)
        let ral = regs.read32(REG_RAL0);
        let rah = regs.read32(REG_RAH0);
        let mut mac = [
            (ral & 0xFF) as u8,
            ((ral >> 8) & 0xFF) as u8,
            ((ral >> 16) & 0xFF) as u8,
            ((ral >> 24) & 0xFF) as u8,
            (rah & 0xFF) as u8,
            ((rah >> 8) & 0xFF) as u8,
        ];

        // 2. EEPROM/NVM MAC fallback if RAL0/RAH0 are blank or invalid
        let is_invalid = |m: [u8; 6]| m == [0; 6] || m == [0xFF; 6] || (m[0] & 0x01) != 0;
        if is_invalid(mac) {
            let legacy_8254x = device_id == 0x100E;
            if let (Some(w0), Some(w1), Some(w2)) = (
                Self::read_eeprom_word(regs, 0, legacy_8254x),
                Self::read_eeprom_word(regs, 1, legacy_8254x),
                Self::read_eeprom_word(regs, 2, legacy_8254x),
            ) {
                let nvm_mac = [
                    (w0 & 0xFF) as u8,
                    (w0 >> 8) as u8,
                    (w1 & 0xFF) as u8,
                    (w1 >> 8) as u8,
                    (w2 & 0xFF) as u8,
                    (w2 >> 8) as u8,
                ];
                if !is_invalid(nvm_mac) {
                    mac = nvm_mac;
                }
            }
        }

        // 3. Deterministic locally-administered MAC fallback if both RAL/RAH & EEPROM are blank
        if is_invalid(mac) {
            mac = [
                0x02,
                0x80,
                0x86,
                (device_id >> 8) as u8,
                (device_id & 0xFF) as u8,
                fallback_seed,
            ];
        }

        // Program resolved MAC back into RAL0/RAH0 with Address Valid (AV) bit
        let ral_val = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        let rah_val = (u16::from_le_bytes([mac[4], mac[5]]) as u32) | RAH_AV;
        regs.write32(REG_RAL0, ral_val);
        regs.write32(REG_RAH0, rah_val);

        Self {
            regs: Some(regs),
            mac,
            detached_ims: 0,
            detached_imc: 0xFFFF_FFFF,
            detached_icr: 0,
        }
    }
}

impl DriverMeta for IntelE1000eHw {
    const NAME: &'static str = "intel-e1000e";
    const KIND: DriverKind = DriverKind::Network;
}

impl PciDriverHw for IntelE1000eHw {
    const VENDOR_ID: u16 = 0x8086;
    const DEVICE_IDS: &'static [u16] = &[0x10D3, 0x100E, 0x153A];

    fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let bar0 = ctx.dev.bars[0].ok_or(HalError::NotMapped)?;
        if !bar0.is_mmio || bar0.base == 0 {
            return Err(HalError::NotMapped);
        }
        ctx.ecam.enable_bus_master_and_mmio(ctx.dev.bdf);

        let va = ctx
            .mmio_bridge
            .map_aperture(bar0.base, 0x20000, false, ctx.pt, ctx.alloc)?;
        let regs = MmioRegion::new(va.as_u64());
        let seed = ctx.dev.bdf.bus ^ (ctx.dev.bdf.device << 3) ^ ctx.dev.bdf.function;
        Ok(Self::init_from_mmio(regs, ctx.dev.device_id, seed))
    }
}


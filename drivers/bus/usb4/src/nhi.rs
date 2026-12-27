//! USB4 / Thunderbolt 5 Native Host Interface (NHI) CRTP hardware engine and hop programming.

use crate::config_pkt::{
    Usb4ConfigPacket, Usb4PathHopEntry, decode_config_packet, encode_config_packet,
};
use crate::descriptors::{
    AMD_STRIX_HALO_USB4_NHI, APPLE_M5_MAX_TB5_NHI, AppleTb5DartBinding, Usb4ControllerDescriptor,
};
use crate::regs::{
    NHI_PAGE_SIZE, NHI_REG_RX_OPTIONS_BASE, NHI_REG_RX_RING_BASE, NHI_REG_TX_OPTIONS_BASE,
    NHI_REG_TX_RING_BASE, NHI_RING_OPT_RAW, NHI_RING_OPT_VALID, NHI_RING_SIZE, NhiRingDesc,
    USB4_LANE_ASYM_CTRL_DW, Usb4ConfigSpace, Usb4LaneMode,
};
use core::sync::atomic::{Ordering, fence};
use drv_pci::PciDevice;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::{PciBindCtx, PciDriverHw};
use kernel_driver_kit::usb4_crtp::{Usb4ConnectionManager, Usb4LinkSpeed, Usb4RouterHw};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, PageTable};

#[derive(Clone, Copy)]
struct NhiRingHw {
    regs: MmioRegion,
    hhdm_offset: u64,
    tx_desc_phys: u64,
    rx_desc_phys: u64,
    tx_buf_phys: u64,
    rx_buf_phys: u64,
    tx_prod: u16,
    rx_cons: u16,
}

/// CRTP `Usb4RouterHw` + `PciDriverHw` leaf for USB4 v1/v2 & Thunderbolt 4/5 Host Interface (NHI)
/// routers (Barlow Ridge, AMD Strix Halo USB4, Apple Silicon CIO).
pub struct Usb4NhiHw {
    speed: Usb4LinkSpeed,
    lane_mode: Usb4LaneMode,
    descriptor: Option<Usb4ControllerDescriptor>,
    dart_binding: Option<AppleTb5DartBinding>,
    active_hops: u8,
    next_seq: u8,
    tx_packets_sent: u64,
    last_hop: Option<Usb4PathHopEntry>,
    hw: Option<NhiRingHw>,
}

pub type Usb4Controller = Usb4ConnectionManager<Usb4NhiHw>;

impl Usb4NhiHw {
    pub const fn new_tb5() -> Self {
        Self {
            speed: Usb4LinkSpeed::Tb5Asym120Gbps,
            lane_mode: Usb4LaneMode::Tb5Asymmetric120Tx40Rx,
            descriptor: None,
            dart_binding: None,
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: None,
        }
    }

    pub const fn new_usb4_v2() -> Self {
        Self {
            speed: Usb4LinkSpeed::Gen4_80Gbps,
            lane_mode: Usb4LaneMode::Gen4Symmetric80Gbps,
            descriptor: None,
            dart_binding: None,
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: None,
        }
    }

    /// Constructs a detached `Usb4NhiHw` initialized from a declarative `Usb4ControllerDescriptor`.
    pub const fn from_descriptor(desc: Usb4ControllerDescriptor) -> Self {
        Self {
            speed: desc.max_speed,
            lane_mode: desc.default_lane_mode(),
            descriptor: Some(desc),
            dart_binding: None,
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: None,
        }
    }

    /// Constructs an AMD Strix Halo dual-port USB4 40 Gb/s NHI controller instance.
    pub const fn new_amd_strix_halo() -> Self {
        Self::from_descriptor(AMD_STRIX_HALO_USB4_NHI)
    }

    /// Constructs an Apple M5 Max Thunderbolt 5 / USB4 v2 120 Gb/s NHI controller instance.
    pub const fn new_apple_m5_max_tb5() -> Self {
        Self::from_descriptor(APPLE_M5_MAX_TB5_NHI)
    }

    pub(crate) const fn from_dart_mmio(
        binding: AppleTb5DartBinding,
        regs: MmioRegion,
        hhdm_offset: u64,
        tx_desc_iova: u64,
        rx_desc_iova: u64,
        tx_buf_iova: u64,
        rx_buf_iova: u64,
    ) -> Self {
        Self {
            speed: Usb4LinkSpeed::Tb5Asym120Gbps,
            lane_mode: Usb4LaneMode::Tb5Asymmetric120Tx40Rx,
            descriptor: Some(APPLE_M5_MAX_TB5_NHI),
            dart_binding: Some(binding),
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: Some(NhiRingHw {
                regs,
                hhdm_offset,
                tx_desc_phys: tx_desc_iova,
                rx_desc_phys: rx_desc_iova,
                tx_buf_phys: tx_buf_iova,
                rx_buf_phys: rx_buf_iova,
                tx_prod: 0,
                rx_cons: 0,
            }),
        }
    }

    pub(crate) const fn from_dart_detached(binding: AppleTb5DartBinding) -> Self {
        Self {
            speed: Usb4LinkSpeed::Tb5Asym120Gbps,
            lane_mode: Usb4LaneMode::Tb5Asymmetric120Tx40Rx,
            descriptor: Some(APPLE_M5_MAX_TB5_NHI),
            dart_binding: Some(binding),
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: None,
        }
    }

    pub const fn descriptor(&self) -> Option<Usb4ControllerDescriptor> {
        self.descriptor
    }

    pub const fn dart_binding(&self) -> Option<AppleTb5DartBinding> {
        self.dart_binding
    }

    pub const fn lane_mode(&self) -> Usb4LaneMode {
        self.lane_mode
    }

    pub const fn supports_asymmetric_boost(&self) -> bool {
        match self.descriptor {
            Some(desc) => desc.supports_asymmetric_boost,
            None => matches!(self.speed, Usb4LinkSpeed::Tb5Asym120Gbps),
        }
    }

    /// Configures symmetric or 120 Gb/s asymmetric Bandwidth Boost lane mode on the host router.
    ///
    /// Rejects asymmetric boost requests on USB4 v1 40 Gb/s controllers (such as AMD Strix Halo)
    /// with `HalError::Unsupported`.
    pub fn set_asymmetric_boost(&mut self, mode: Usb4LaneMode) -> Result<Usb4LaneMode, HalError> {
        if mode.is_asymmetric() && !self.supports_asymmetric_boost() {
            return Err(HalError::Unsupported);
        }
        if matches!(mode, Usb4LaneMode::Gen4Symmetric80Gbps)
            && matches!(self.descriptor, Some(d) if d.symmetric_gbps < 80)
        {
            return Err(HalError::Unsupported);
        }
        let seq = self.next_seq & 0x3;
        self.next_seq = self.next_seq.wrapping_add(1);
        let ctrl_word = mode.encode_cs_ctrl_word();
        let pkt = Usb4ConfigPacket::write_req(
            0,
            Usb4ConfigSpace::Adapter,
            1,
            USB4_LANE_ASYM_CTRL_DW,
            &[ctrl_word],
            seq,
        );
        self.send_config_packet(&pkt)?;
        self.lane_mode = mode;
        self.speed = mode.link_speed();
        Ok(mode)
    }

    /// Matches any PCIe USB4 Native Host Interface controller (`class 0C.03.40`).
    pub fn matches_pci(dev: &PciDevice) -> bool {
        dev.class_code == 0x0C && dev.subclass == 0x03 && dev.prog_if == 0x40
    }

    pub fn is_hw_bound(&self) -> bool {
        self.hw.is_some()
    }

    pub fn tx_packets_sent(&self) -> u64 {
        self.tx_packets_sent
    }

    pub fn last_programmed_hop(&self) -> Option<Usb4PathHopEntry> {
        self.last_hop
    }

    /// Binds a real PCIe `0C.03.40` USB4 NHI controller via BAR0 MMIO and allocates DMA TX/RX
    /// control-channel Ring 0 descriptors & payload buffers.
    pub fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let bar0 = ctx.dev.bars[0].ok_or(HalError::NotMapped)?;
        if !bar0.is_mmio || bar0.base == 0 {
            return Err(HalError::NotMapped);
        }
        ctx.ecam.enable_bus_master_and_mmio(ctx.dev.bdf);

        let mmio_len = (bar0.size as usize).clamp(0x40000, 0x100000);
        let regs_va = ctx
            .mmio_bridge
            .map_aperture(bar0.base, mmio_len, false, ctx.pt, ctx.alloc)?;
        let regs = MmioRegion::new(regs_va.as_u64());

        let tx_desc_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let rx_desc_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let tx_buf_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;
        let rx_buf_phys = alloc_zero_frame(ctx.hhdm_offset, ctx.alloc)?;

        // Pre-populate RX Ring 0 descriptors pointing into rx_buf_phys (256B per slot)
        let rx_descs = unsafe {
            core::slice::from_raw_parts_mut(
                (ctx.hhdm_offset + rx_desc_phys) as *mut NhiRingDesc,
                NHI_RING_SIZE,
            )
        };
        for (i, d) in rx_descs.iter_mut().enumerate() {
            let slot_phys = rx_buf_phys + (i as u64) * 256;
            *d = NhiRingDesc::new(slot_phys, 256, 0);
        }
        fence(Ordering::Release);

        // Program NHI TX Ring 0 base + size + options (RAW + VALID)
        regs.write32(NHI_REG_TX_RING_BASE, tx_desc_phys as u32);
        regs.write32(NHI_REG_TX_RING_BASE + 4, (tx_desc_phys >> 32) as u32);
        regs.write32(NHI_REG_TX_RING_BASE + 8, 0); // prod=0, cons=0
        regs.write32(NHI_REG_TX_RING_BASE + 12, NHI_RING_SIZE as u32);
        regs.write32(
            NHI_REG_TX_OPTIONS_BASE,
            NHI_RING_OPT_VALID | NHI_RING_OPT_RAW,
        );

        // Program NHI RX Ring 0 base + size + buffer size + options (RAW + VALID)
        regs.write32(NHI_REG_RX_RING_BASE, rx_desc_phys as u32);
        regs.write32(NHI_REG_RX_RING_BASE + 4, (rx_desc_phys >> 32) as u32);
        regs.write32(NHI_REG_RX_RING_BASE + 8, ((NHI_RING_SIZE - 1) as u32) << 16);
        regs.write32(
            NHI_REG_RX_RING_BASE + 12,
            (256u32 << 16) | (NHI_RING_SIZE as u32),
        );
        regs.write32(
            NHI_REG_RX_OPTIONS_BASE,
            NHI_RING_OPT_VALID | NHI_RING_OPT_RAW,
        );

        // Infer max speed & descriptor from vendor/device family
        let (speed, lane_mode, descriptor) = if AMD_STRIX_HALO_USB4_NHI.matches_pci(ctx.dev) {
            (
                Usb4LinkSpeed::Gen3_40Gbps,
                Usb4LaneMode::Gen3Symmetric40Gbps,
                Some(AMD_STRIX_HALO_USB4_NHI),
            )
        } else if ctx.dev.vendor_id == 0x8086 && (ctx.dev.device_id & 0xFF00) == 0x5700 {
            (
                Usb4LinkSpeed::Tb5Asym120Gbps,
                Usb4LaneMode::Tb5Asymmetric120Tx40Rx,
                None,
            )
        } else {
            (
                Usb4LinkSpeed::Gen4_80Gbps,
                Usb4LaneMode::Gen4Symmetric80Gbps,
                None,
            )
        };

        Ok(Self {
            speed,
            lane_mode,
            descriptor,
            dart_binding: None,
            active_hops: 0,
            next_seq: 0,
            tx_packets_sent: 0,
            last_hop: None,
            hw: Some(NhiRingHw {
                regs,
                hhdm_offset: ctx.hhdm_offset,
                tx_desc_phys,
                rx_desc_phys,
                tx_buf_phys,
                rx_buf_phys,
                tx_prod: 0,
                rx_cons: 0,
            }),
        })
    }

    /// Encodes and transmits a USB4 Control-Channel Config Packet on NHI TX Ring 0 (or validates
    /// and counts it when running detached without MMIO hardware).
    pub fn send_config_packet(&mut self, pkt: &Usb4ConfigPacket) -> Result<usize, HalError> {
        let mut wire = [0u8; 64];
        let len = encode_config_packet(pkt, &mut wire)?;

        if let Some(hw) = &mut self.hw {
            let slot = (hw.tx_prod as usize) % NHI_RING_SIZE;
            let buf_phys = hw.tx_buf_phys + (slot as u64) * 256;
            let buf_virt = (hw.hhdm_offset + buf_phys) as *mut u8;
            unsafe {
                core::ptr::copy_nonoverlapping(wire.as_ptr(), buf_virt, len);
            }
            let desc = NhiRingDesc::new(buf_phys, len as u16, pkt.pdf);
            let desc_ptr =
                (hw.hhdm_offset + hw.tx_desc_phys + (slot * 16) as u64) as *mut NhiRingDesc;
            unsafe { core::ptr::write_volatile(desc_ptr, desc) };
            fence(Ordering::Release);

            hw.tx_prod = (hw.tx_prod + 1) % (NHI_RING_SIZE as u16);
            hw.regs
                .write32(NHI_REG_TX_RING_BASE + 8, (hw.tx_prod as u32) << 16);
        }
        self.tx_packets_sent = self.tx_packets_sent.saturating_add(1);
        Ok(len)
    }

    /// Polls NHI RX Ring 0 for an incoming USB4 Control-Channel Config Packet (returns `None` if
    /// detached or no packet is ready).
    pub fn poll_rx_packet(&mut self) -> Result<Option<Usb4ConfigPacket>, HalError> {
        let Some(hw) = &mut self.hw else {
            return Ok(None);
        };
        let slot = (hw.rx_cons as usize) % NHI_RING_SIZE;
        let desc_ptr = (hw.hhdm_offset + hw.rx_desc_phys + (slot * 16) as u64) as *const NhiRingDesc;
        let desc = unsafe { core::ptr::read_volatile(desc_ptr) };
        // Bit 22 = DESC_COMPLETED
        if (desc.attributes & (1 << 22)) == 0 {
            return Ok(None);
        }
        fence(Ordering::Acquire);
        let len = (desc.attributes & 0xFFF) as usize;
        let pdf = ((desc.attributes >> 12) & 0xF) as u8;
        let buf_virt = (hw.hhdm_offset + hw.rx_buf_phys + (slot as u64) * 256) as *const u8;
        let raw = unsafe { core::slice::from_raw_parts(buf_virt, len.min(256)) };
        let pkt = decode_config_packet(pdf, raw)?;
        hw.rx_cons = (hw.rx_cons + 1) % (NHI_RING_SIZE as u16);
        Ok(Some(pkt))
    }

    /// Programs a USB4 Router Path Configuration Space hop entry (`PATH_CS_0`/`PATH_CS_1`) on
    /// `route_string` / `adapter_num` at `dw_addr = in_hop_id * 2`.
    pub fn program_path_hop(
        &mut self,
        route_string: u64,
        adapter_num: u8,
        in_hop_id: u16,
        out_adapter: u8,
        out_hop_id: u16,
        credits: u8,
        enabled: bool,
    ) -> Result<Usb4PathHopEntry, HalError> {
        let entry = Usb4PathHopEntry::encode(in_hop_id, out_adapter, out_hop_id, credits, enabled);
        let seq = self.next_seq & 0x3;
        self.next_seq = self.next_seq.wrapping_add(1);
        let pkt = Usb4ConfigPacket::write_req(
            route_string,
            Usb4ConfigSpace::Path,
            adapter_num,
            in_hop_id * 2,
            &entry.dwords,
            seq,
        );
        self.send_config_packet(&pkt)?;
        self.last_hop = Some(entry);
        Ok(entry)
    }
}

impl DriverMeta for Usb4NhiHw {
    const NAME: &'static str = "usb4-tb5-nhi";
    const KIND: DriverKind = DriverKind::Tunnel;
}

impl PciDriverHw for Usb4NhiHw {
    const VENDOR_ID: u16 = 0x8086;
    const DEVICE_IDS: &'static [u16] = &[0x5781, 0x5784, 0x162E, 0x162F];

    fn matches(dev: &PciDevice) -> bool {
        Self::matches_pci(dev)
    }

    fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        Usb4NhiHw::bind(ctx)
    }
}

impl Usb4RouterHw for Usb4NhiHw {
    fn hw_max_speed(&self) -> Usb4LinkSpeed {
        self.speed
    }

    fn hw_setup_pcie_tunnel(&mut self, router_depth: u8, hop_id: u16) -> Result<(), HalError> {
        let route = if router_depth == 0 {
            0
        } else {
            1u64 << ((router_depth.min(7) - 1) * 8)
        };
        // Program bidirectional PCIe-Down (adapter 1 -> 2) and PCIe-Up (adapter 2 -> 1) path hops
        let _ = self.program_path_hop(route, 1, hop_id, 2, hop_id, 16, true)?;
        let _ = self.program_path_hop(route, 2, hop_id, 1, hop_id, 16, true)?;
        self.active_hops = self.active_hops.saturating_add(1);
        Ok(())
    }

    fn hw_teardown_pcie_tunnel(&mut self, hop_id: u16) -> Result<(), HalError> {
        let _ = self.program_path_hop(0, 1, hop_id, 0, 0, 0, false)?;
        let _ = self.program_path_hop(0, 2, hop_id, 0, 0, 0, false)?;
        self.active_hops = self.active_hops.saturating_sub(1);
        Ok(())
    }
}

pub const fn new_tb5_manager() -> Usb4Controller {
    Usb4ConnectionManager::new(Usb4NhiHw::new_tb5())
}

pub const fn new_amd_strix_halo_manager() -> Usb4Controller {
    Usb4ConnectionManager::new(Usb4NhiHw::new_amd_strix_halo())
}

pub const fn new_apple_m5_tb5_manager() -> Usb4Controller {
    Usb4ConnectionManager::new(Usb4NhiHw::new_apple_m5_max_tb5())
}

fn alloc_zero_frame<FA: FrameAllocator>(hhdm_offset: u64, alloc: &mut FA) -> Result<u64, HalError> {
    let phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
    unsafe { core::ptr::write_bytes((hhdm_offset + phys) as *mut u8, 0, NHI_PAGE_SIZE) };
    Ok(phys)
}

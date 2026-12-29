//! Qualcomm IPA v5 (`0x03E0_0000`) Hardware IP Packet Accelerator + GSI TX/RX DMA Ring Driver.
//!
//! Exposes cellular 5G NR / LTE data pipes (`rmnet_ipa0`, muxed `rmnet_data0..3`) via QMAP v5
//! framing (4-byte base header + optional 4-byte QMAP v5 hardware checksum offload header) and
//! implements `kernel_net::nic::NetDevice` so cellular packets flow directly through DinoForgeOS
//! VPP + Protocol Studio + TCP/IP!
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.


mod netdev;
mod qmap;
pub use qmap::*;

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError};

/// Caller-supplied DMA backing bundle for `IpaGsiDevice` (host RAM rings + packet buffers).
#[derive(Debug, Clone, Copy)]
pub struct IpaDmaBacking {
    pub mmio_regs: Option<MmioRegion>,
    pub hhdm_offset: u64,
    pub tx_ring_phys: u64,
    pub rx_ring_phys: u64,
    pub tx_bufs_phys: [u64; IPA_RING_LEN],
    pub rx_bufs_phys: [u64; IPA_RING_LEN],
}

/// Qualcomm IPA (`0x03E0_0000`) GSI TX/RX DMA Ring Engine implementing `NetDevice`.
pub struct IpaGsiDevice {
    pub(super) regs: Option<MmioRegion>,
    pub(super) hhdm_offset: u64,
    pub(super) mac: [u8; 6],
    pub(super) tx_ring_phys: u64,
    pub(super) tx_ring_virt: u64,
    pub(super) rx_ring_phys: u64,
    pub(super) rx_ring_virt: u64,
    pub(super) tx_bufs_phys: [u64; IPA_RING_LEN],
    pub(super) tx_bufs_virt: [u64; IPA_RING_LEN],
    pub(super) rx_bufs_phys: [u64; IPA_RING_LEN],
    pub(super) rx_bufs_virt: [u64; IPA_RING_LEN],
    pub(super) tx_tail: u16,
    pub(super) rx_head: u16,
    pub(super) default_mux_id: u8,
    pub(super) qmap_v5_enabled: bool,
    pub(super) ethernet_encap: bool,
    pub(super) local_ipv4: [u8; 4],
    pub(super) gateway_ipv4: [u8; 4],
    pub(super) pending_arp_reply: Option<[u8; 42]>,
    pub(super) tx_packets: u64,
    pub(super) rx_packets: u64,
    pub(super) tx_bytes: u64,
    pub(super) rx_bytes: u64,
    pub(super) csum_offload_tx: u64,
    pub(super) csum_offload_rx_ok: u64,
    pub(super) last_tx_wire_len: usize,
}

impl DriverMeta for IpaGsiDevice {
    const NAME: &'static str = "qcom-ipa-m7635";
    const KIND: DriverKind = DriverKind::Network;
}

impl IpaGsiDevice {
    /// Creates a detached IPA instance (useful for QMAP framing tests without DMA backing).
    pub const fn new_detached(mac: [u8; 6]) -> Self {
        Self {
            regs: None,
            hhdm_offset: 0,
            mac,
            tx_ring_phys: 0,
            tx_ring_virt: 0,
            rx_ring_phys: 0,
            rx_ring_virt: 0,
            tx_bufs_phys: [0; IPA_RING_LEN],
            tx_bufs_virt: [0; IPA_RING_LEN],
            rx_bufs_phys: [0; IPA_RING_LEN],
            rx_bufs_virt: [0; IPA_RING_LEN],
            tx_tail: 0,
            rx_head: 0,
            default_mux_id: 1, // rmnet_data0
            qmap_v5_enabled: true,
            ethernet_encap: true,
            local_ipv4: [0; 4],
            gateway_ipv4: [0; 4],
            pending_arp_reply: None,
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            csum_offload_tx: 0,
            csum_offload_rx_ok: 0,
            last_tx_wire_len: 0,
        }
    }

    /// Creates a DMA-backed `IpaGsiDevice`, initializes GSI TX/RX rings, replenishes all 32 RX
    /// TREs, and programs the IPA/GSI MMIO registers when `backing.mmio_regs` is present.
    ///
    /// # Safety
    /// All physical addresses + `hhdm_offset` in `backing` must point to valid writable DMA memory
    /// that outlives this `IpaGsiDevice`.
    pub unsafe fn new_with_dma_backing(mac: [u8; 6], backing: IpaDmaBacking) -> Self {
        let mut dev = Self::new_detached(mac);
        dev.regs = backing.mmio_regs;
        dev.hhdm_offset = backing.hhdm_offset;
        dev.tx_ring_phys = backing.tx_ring_phys;
        dev.tx_ring_virt = backing.hhdm_offset.wrapping_add(backing.tx_ring_phys);
        dev.rx_ring_phys = backing.rx_ring_phys;
        dev.rx_ring_virt = backing.hhdm_offset.wrapping_add(backing.rx_ring_phys);
        dev.tx_bufs_phys = backing.tx_bufs_phys;
        dev.rx_bufs_phys = backing.rx_bufs_phys;
        for i in 0..IPA_RING_LEN {
            dev.tx_bufs_virt[i] = backing.hhdm_offset.wrapping_add(backing.tx_bufs_phys[i]);
            dev.rx_bufs_virt[i] = backing.hhdm_offset.wrapping_add(backing.rx_bufs_phys[i]);
        }

        unsafe {
            dev.populate_rx_ring_all();
        }

        if let Some(regs) = dev.regs {
            // Enable IPA TX/RX pipes and unmask EE0 IRQs
            regs.write32(IPA_REG_IRQ_CLR_EE0, 0xFFFF_FFFF);
            regs.write32(IPA_REG_ENABLED_PIPES, 0x0000_0003); // TX pipe 0 + RX pipe 1
            regs.write32(IPA_REG_COMP_CFG, 0x0000_0001); // QMAP v5 + csum offload enabled

            // Program GSI TX channel 0 ring base & length
            let ring_bytes = (IPA_RING_LEN * core::mem::size_of::<GsiTre>()) as u32;
            regs.write32(gsi_ch_cntxt_1(GSI_CH_TX_DATA), ring_bytes);
            regs.write32(gsi_ch_cntxt_2(GSI_CH_TX_DATA), dev.tx_ring_phys as u32);
            regs.write32(
                gsi_ch_cntxt_3(GSI_CH_TX_DATA),
                (dev.tx_ring_phys >> 32) as u32,
            );
            regs.write32(gsi_ch_cntxt_0(GSI_CH_TX_DATA), 0x0000_0001); // Start TX ch

            // Program GSI RX channel 1 ring base & length
            regs.write32(gsi_ch_cntxt_1(GSI_CH_RX_DATA), ring_bytes);
            regs.write32(gsi_ch_cntxt_2(GSI_CH_RX_DATA), dev.rx_ring_phys as u32);
            regs.write32(
                gsi_ch_cntxt_3(GSI_CH_RX_DATA),
                (dev.rx_ring_phys >> 32) as u32,
            );
            regs.write32(gsi_ch_cntxt_0(GSI_CH_RX_DATA), 0x0000_0001); // Start RX ch

            fence(Ordering::Release);
            // Ring RX doorbell with all 32 descriptors posted
            regs.write32(gsi_ch_doorbell(GSI_CH_RX_DATA), (IPA_RING_LEN - 1) as u32);
            regs.write32(IPA_REG_IRQ_EN_EE0, 0x0000_000F);
        }

        dev
    }

    /// Binds Qualcomm IPA (`0x03E0_0000`) at its mapped virtual MMIO base `mmio_virt`, allocating
    /// real GSI TX/RX DMA descriptor rings and 32×2048B TX + 32×2048B RX buffers via `alloc`.
    pub fn bind_mmio<FA: FrameAllocator>(
        mmio_virt: u64,
        hhdm_offset: u64,
        alloc: &mut FA,
        mac: [u8; 6],
    ) -> Result<Self, HalError> {
        if mmio_virt == 0 {
            return Err(HalError::NotMapped);
        }
        let tx_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let rx_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        for p in [tx_ring_phys, rx_ring_phys] {
            unsafe {
                core::ptr::write_bytes(hhdm_offset.wrapping_add(p) as *mut u8, 0, 4096);
            }
        }
        let mut tx_bufs_phys = [0u64; IPA_RING_LEN];
        let mut rx_bufs_phys = [0u64; IPA_RING_LEN];
        for pair in 0..(IPA_RING_LEN / 2) {
            let tp = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let rp = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            unsafe {
                core::ptr::write_bytes(hhdm_offset.wrapping_add(tp) as *mut u8, 0, 4096);
                core::ptr::write_bytes(hhdm_offset.wrapping_add(rp) as *mut u8, 0, 4096);
            }
            tx_bufs_phys[pair * 2] = tp;
            tx_bufs_phys[pair * 2 + 1] = tp + IPA_BUF_SIZE as u64;
            rx_bufs_phys[pair * 2] = rp;
            rx_bufs_phys[pair * 2 + 1] = rp + IPA_BUF_SIZE as u64;
        }
        Ok(unsafe {
            Self::new_with_dma_backing(
                mac,
                IpaDmaBacking {
                    mmio_regs: Some(MmioRegion::new(mmio_virt)),
                    hhdm_offset,
                    tx_ring_phys,
                    rx_ring_phys,
                    tx_bufs_phys,
                    rx_bufs_phys,
                },
            )
        })
    }

    unsafe fn replenish_rx_tre(&self, idx: usize) {
        if self.rx_ring_virt == 0 {
            return;
        }
        let tre = GsiTre {
            buf_phys: self.rx_bufs_phys[idx],
            len_flags: GSI_TRE_VALID | GSI_TRE_EOT | (IPA_BUF_SIZE as u32),
            ctrl: GSI_TRE_TYPE_DMA | if self.qmap_v5_enabled { GSI_CTRL_QMAP_V5_CSUM } else { 0 },
        };
        unsafe {
            let slot = (self.rx_ring_virt as *mut GsiTre).add(idx);
            core::ptr::write_volatile(slot, tre);
        }
    }

    unsafe fn populate_rx_ring_all(&self) {
        for idx in 0..IPA_RING_LEN {
            unsafe {
                self.replenish_rx_tre(idx);
            }
        }
        fence(Ordering::Release);
    }

    /// Configures the default PDN mux ID (`1..=4` for `rmnet_data0..3`).
    pub fn set_default_mux_id(&mut self, mux_id: u8) {
        self.default_mux_id = mux_id.clamp(1, MAX_RMNET_MUX as u8);
    }

    pub fn default_mux_id(&self) -> u8 {
        self.default_mux_id
    }

    /// Enables or disables 8-byte QMAP v5 checksum offload headers (false = 4-byte QMAP v1).
    pub fn set_qmap_v5(&mut self, enabled: bool) {
        self.qmap_v5_enabled = enabled;
    }

    /// Enables or disables Ethernet II adaptation on `NetDevice::tx_frame` / `rx_poll`.
    pub fn set_ethernet_encap(&mut self, enabled: bool) {
        self.ethernet_encap = enabled;
    }

    /// Records the WDS-assigned IPv4 address & gateway so virtual cellular ARP resolves cleanly.
    pub fn configure_ipv4(&mut self, local_ip: [u8; 4], gateway_ip: [u8; 4]) {
        self.local_ipv4 = local_ip;
        self.gateway_ipv4 = gateway_ip;
    }

    /// Reads and acknowledges the IPA EE0 IRQ status register (returns `0` when detached).
    pub fn ack_ipa_irq(&self) -> u32 {
        match self.regs {
            Some(regs) => {
                let stts = regs.read32(IPA_REG_IRQ_STTS_EE0);
                if stts != 0 {
                    regs.write32(IPA_REG_IRQ_CLR_EE0, stts);
                }
                stts
            }
            None => 0,
        }
    }

}

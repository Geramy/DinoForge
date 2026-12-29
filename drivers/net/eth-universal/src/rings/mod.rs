
mod adminq;
mod bind;
mod descs;
mod netdev;
pub use descs::*;

use crate::profiles::{EthChipDescriptor, matches_pci};
use drv_pci::PciDevice;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};

/// Single universal PCIe 3.0+ Ethernet + Hardware Routing + RDMA DMA engine driven by `EthChipDescriptor`.
pub struct EthPciDevice {
    pub desc: &'static EthChipDescriptor,
    pub(super) regs: Option<MmioRegion>,
    pub(super) hhdm_offset: u64,
    pub(super) mac: [u8; 6],
    pub(super) tx_ring_phys: u64,
    pub(super) tx_ring_virt: u64,
    pub(super) rx_ring_phys: u64,
    pub(super) rx_ring_virt: u64,
    pub(super) adminq_phys: u64,
    pub(super) adminq_virt: u64,
    pub(super) admin_mbox_phys: u64,
    pub(super) admin_mbox_virt: u64,
    pub(super) tx_bufs_phys: [u64; DMA_RING_LEN],
    pub(super) tx_bufs_virt: [u64; DMA_RING_LEN],
    pub(super) rx_bufs_phys: [u64; DMA_RING_LEN],
    pub(super) rx_bufs_virt: [u64; DMA_RING_LEN],
    pub(crate) mtu: u16,
    pub(crate) rss_queues: u16,
    pub(crate) admin_seq: u16,
    pub(super) admin_tail: u16,
    pub(super) tx_tail: u16,
    pub(super) rx_head: u16,
    pub(super) tx_packets: u64,
    pub(super) rx_packets: u64,
    pub(crate) hw_flow_rules_installed: u32,
    pub(crate) rdma_qps_active: u32,
    pub(crate) rdma_wrs_posted: u64,
    pub(crate) inline_ipsec_active: bool,
    pub(crate) inline_tls_active: bool,
    pub(crate) last_admin_wire_len: usize,
}

impl DriverMeta for EthPciDevice {
    const NAME: &'static str = "eth-universal";
    const KIND: DriverKind = DriverKind::Network;
}

impl EthPciDevice {
    pub fn matches_pci(dev: &PciDevice) -> bool {
        matches_pci(dev)
    }

    /// Creates a detached (non-MMIO) universal Ethernet instance for any descriptor.
    pub const fn new_detached(desc: &'static EthChipDescriptor, mac: [u8; 6]) -> Self {
        Self {
            desc,
            regs: None,
            hhdm_offset: 0,
            mac,
            tx_ring_phys: 0,
            tx_ring_virt: 0,
            rx_ring_phys: 0,
            rx_ring_virt: 0,
            adminq_phys: 0,
            adminq_virt: 0,
            admin_mbox_phys: 0,
            admin_mbox_virt: 0,
            tx_bufs_phys: [0; DMA_RING_LEN],
            tx_bufs_virt: [0; DMA_RING_LEN],
            rx_bufs_phys: [0; DMA_RING_LEN],
            rx_bufs_virt: [0; DMA_RING_LEN],
            mtu: 1500,
            rss_queues: 1,
            admin_seq: 0,
            admin_tail: 0,
            tx_tail: 0,
            rx_head: 0,
            tx_packets: 0,
            rx_packets: 0,
            hw_flow_rules_installed: 0,
            rdma_qps_active: 0,
            rdma_wrs_posted: 0,
            inline_ipsec_active: false,
            inline_tls_active: false,
            last_admin_wire_len: 0,
        }
    }

    /// Attaches real DMA ring & packet buffer memory (e.g. host-RAM backed rings in tests or
    /// pre-allocated DMA pools), populates all 16 silicon-formatted RX descriptors, and runs the
    /// silicon-specific controller initialization sequence if `mmio_regs` is provided.
    ///
    /// # Safety
    /// All physical addresses + `hhdm_offset` in `backing` must point to valid writable 4 KiB-sized
    /// ring pages and 2048B-sized packet buffers that outlive this `EthPciDevice`.
    pub unsafe fn new_with_dma_backing(
        desc: &'static EthChipDescriptor,
        mac: [u8; 6],
        backing: EthDmaBacking,
    ) -> Self {
        let mut dev = Self::new_detached(desc, mac);
        dev.regs = backing.mmio_regs;
        dev.hhdm_offset = backing.hhdm_offset;
        dev.tx_ring_phys = backing.tx_ring_phys;
        dev.tx_ring_virt = backing.hhdm_offset.wrapping_add(backing.tx_ring_phys);
        dev.rx_ring_phys = backing.rx_ring_phys;
        dev.rx_ring_virt = backing.hhdm_offset.wrapping_add(backing.rx_ring_phys);
        dev.adminq_phys = backing.adminq_phys;
        dev.adminq_virt = backing.hhdm_offset.wrapping_add(backing.adminq_phys);
        dev.admin_mbox_phys = backing.admin_mbox_phys;
        dev.admin_mbox_virt = backing.hhdm_offset.wrapping_add(backing.admin_mbox_phys);
        dev.tx_bufs_phys = backing.tx_bufs_phys;
        dev.rx_bufs_phys = backing.rx_bufs_phys;
        for i in 0..DMA_RING_LEN {
            dev.tx_bufs_virt[i] = backing.hhdm_offset.wrapping_add(backing.tx_bufs_phys[i]);
            dev.rx_bufs_virt[i] = backing.hhdm_offset.wrapping_add(backing.rx_bufs_phys[i]);
        }
        unsafe {
            dev.populate_rx_ring_all();
        }
        if let Some(regs) = dev.regs {
            dev.init_silicon_hw(regs);
        }
        dev
    }

}

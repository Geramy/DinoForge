use crate::firmware::WIFI_FW_STAGING_PAGES;
use crate::profiles::{WifiChipDescriptor, matches_pci};
use core::sync::atomic::{Ordering, fence};
use drv_pci::PciDevice;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError};
use kernel_net::wifi::{
    BAND_6GHZ, ChannelWidth, WifiBand, 
};

/// Number of DMA slots per CMD / TX / RX ring in `WifiPciDevice`.
pub const WIFI_DMA_RING_LEN: usize = 16;
/// Per-slot DMA packet buffer size (2 KiB, 2 slots per 4 KiB page).
pub const WIFI_DMA_BUF_SIZE: usize = 2048;

/// Universal 16-byte silicon DMA ring descriptor for Wi-Fi CMD / TX / RX / FWDL queues
/// (maps cleanly to MediaTek WFDMA `mt76_desc`, Intel TFH/RFH, Qualcomm MHI/CE/TCL, Realtek TXBD/RXBD,
/// Broadcom MsgBuf, and Marvell TXBD/RXBD).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiDmaDesc16B {
    pub buf_phys: u64,
    pub len_flags: u32, // [15:0]=byte_len, bit 31=DONE/DD, bit 30=LAST/EOP, bit 29=OWNER/VALID
    pub meta: u32,      // vendor transport tag / seq / section type
}

pub const DESC_FLAG_DONE: u32 = 1 << 31;
pub const DESC_FLAG_LAST: u32 = 1 << 30;
pub const DESC_FLAG_VALID: u32 = 1 << 29;

/// Host-RAM DMA backing bundle enabling real DMA firmware staging, CMD ring commits, and
/// TX/RX 802.11 ring roundtrips in detached environments and unit tests.
#[derive(Debug, Clone, Copy)]
pub struct WifiDmaBacking {
    pub mmio_regs: Option<MmioRegion>,
    pub hhdm_offset: u64,
    pub cmd_ring_phys: u64,
    pub tx_ring_phys: u64,
    pub rx_ring_phys: u64,
    pub fw_desc_phys: u64,
    pub fw_dma_phys: [u64; WIFI_FW_STAGING_PAGES],
    pub cmd_bufs_phys: [u64; WIFI_DMA_RING_LEN],
    pub tx_bufs_phys: [u64; WIFI_DMA_RING_LEN],
    pub rx_bufs_phys: [u64; WIFI_DMA_RING_LEN],
}

/// Single universal PCIe Wi-Fi 5/6/6E/7/8 DMA hardware engine driven by `WifiChipDescriptor`.
pub struct WifiPciDevice {
    pub desc: &'static WifiChipDescriptor,
    pub(crate) regs: Option<MmioRegion>,
    pub(super) hhdm_offset: u64,
    pub(super) mac: [u8; 6],
    pub(super) cmd_ring_phys: u64,
    pub(super) cmd_ring_virt: u64,
    pub(super) tx_ring_phys: u64,
    pub(super) tx_ring_virt: u64,
    pub(super) rx_ring_phys: u64,
    pub(super) rx_ring_virt: u64,
    pub(crate) fw_desc_phys: u64,
    pub(crate) fw_desc_virt: u64,
    pub(crate) fw_dma_phys: [u64; WIFI_FW_STAGING_PAGES],
    pub(crate) fw_dma_virt: [u64; WIFI_FW_STAGING_PAGES],
    pub(super) cmd_bufs_phys: [u64; WIFI_DMA_RING_LEN],
    pub(super) cmd_bufs_virt: [u64; WIFI_DMA_RING_LEN],
    pub(super) tx_bufs_phys: [u64; WIFI_DMA_RING_LEN],
    pub(super) tx_bufs_virt: [u64; WIFI_DMA_RING_LEN],
    pub(super) rx_bufs_phys: [u64; WIFI_DMA_RING_LEN],
    pub(super) rx_bufs_virt: [u64; WIFI_DMA_RING_LEN],
    pub(crate) fw_loaded: bool,
    pub(crate) fw_size_bytes: usize,
    pub(crate) fw_checksum: u32,
    pub(crate) fw_chunks_staged: u32,
    pub(crate) fw_sections_parsed: u32,
    pub(super) cmd_seq: u16,
    pub(super) cmd_tail: u16,
    pub(super) tx_tail: u16,
    pub(super) rx_head: u16,
    pub(super) active_band: WifiBand,
    pub(super) active_channel: u16,
    pub(super) active_width: ChannelWidth,
    pub(super) active_mlo_links: u8,
    pub(super) tx_power_dbm: i8,
    pub(super) reg_domain: [u8; 2],
    pub(super) hw_crypto_ready: bool,
    pub(super) last_tx_wire_len: usize,
    pub(super) last_cmd_wire_len: usize,
    pub(super) rx_80211_count: u64,
}

impl DriverMeta for WifiPciDevice {
    const NAME: &'static str = "wifi-universal";
    const KIND: DriverKind = DriverKind::Network;
}

impl WifiPciDevice {
    /// Checks whether a PCIe device is supported by the universal Wi-Fi registry.
    pub fn matches_pci(dev: &PciDevice) -> bool {
        matches_pci(dev)
    }

    /// Creates a detached (non-MMIO) universal Wi-Fi instance for any chip descriptor.
    pub const fn new_detached(desc: &'static WifiChipDescriptor, mac: [u8; 6]) -> Self {
        Self {
            desc,
            regs: None,
            hhdm_offset: 0,
            mac,
            cmd_ring_phys: 0,
            cmd_ring_virt: 0,
            tx_ring_phys: 0,
            tx_ring_virt: 0,
            rx_ring_phys: 0,
            rx_ring_virt: 0,
            fw_desc_phys: 0,
            fw_desc_virt: 0,
            fw_dma_phys: [0; WIFI_FW_STAGING_PAGES],
            fw_dma_virt: [0; WIFI_FW_STAGING_PAGES],
            cmd_bufs_phys: [0; WIFI_DMA_RING_LEN],
            cmd_bufs_virt: [0; WIFI_DMA_RING_LEN],
            tx_bufs_phys: [0; WIFI_DMA_RING_LEN],
            tx_bufs_virt: [0; WIFI_DMA_RING_LEN],
            rx_bufs_phys: [0; WIFI_DMA_RING_LEN],
            rx_bufs_virt: [0; WIFI_DMA_RING_LEN],
            fw_loaded: false,
            fw_size_bytes: 0,
            fw_checksum: 0,
            fw_chunks_staged: 0,
            fw_sections_parsed: 0,
            cmd_seq: 0,
            cmd_tail: 0,
            tx_tail: 0,
            rx_head: 0,
            active_band: WifiBand::Band5GHz,
            active_channel: 36,
            active_width: desc.max_width,
            active_mlo_links: desc.mlo_links,
            tx_power_dbm: 20,
            reg_domain: *b"US",
            hw_crypto_ready: false,
            last_tx_wire_len: 0,
            last_cmd_wire_len: 0,
            rx_80211_count: 0,
        }
    }

    /// Creates a DMA-backed `WifiPciDevice` using caller-provided ring, staging, and packet buffers.
    ///
    /// # Safety
    /// All physical addresses + `hhdm_offset` in `backing` must point to valid writable 4 KiB pages
    /// and 2048B packet buffers that outlive this `WifiPciDevice`.
    pub unsafe fn new_with_dma_backing(
        desc: &'static WifiChipDescriptor,
        mac: [u8; 6],
        backing: WifiDmaBacking,
    ) -> Self {
        let mut dev = Self::new_detached(desc, mac);
        dev.regs = backing.mmio_regs;
        dev.hhdm_offset = backing.hhdm_offset;
        dev.cmd_ring_phys = backing.cmd_ring_phys;
        dev.cmd_ring_virt = backing.hhdm_offset.wrapping_add(backing.cmd_ring_phys);
        dev.tx_ring_phys = backing.tx_ring_phys;
        dev.tx_ring_virt = backing.hhdm_offset.wrapping_add(backing.tx_ring_phys);
        dev.rx_ring_phys = backing.rx_ring_phys;
        dev.rx_ring_virt = backing.hhdm_offset.wrapping_add(backing.rx_ring_phys);
        dev.fw_desc_phys = backing.fw_desc_phys;
        dev.fw_desc_virt = backing.hhdm_offset.wrapping_add(backing.fw_desc_phys);
        dev.fw_dma_phys = backing.fw_dma_phys;
        for i in 0..WIFI_FW_STAGING_PAGES {
            dev.fw_dma_virt[i] = backing.hhdm_offset.wrapping_add(backing.fw_dma_phys[i]);
        }
        dev.cmd_bufs_phys = backing.cmd_bufs_phys;
        dev.tx_bufs_phys = backing.tx_bufs_phys;
        dev.rx_bufs_phys = backing.rx_bufs_phys;
        for i in 0..WIFI_DMA_RING_LEN {
            dev.cmd_bufs_virt[i] = backing.hhdm_offset.wrapping_add(backing.cmd_bufs_phys[i]);
            dev.tx_bufs_virt[i] = backing.hhdm_offset.wrapping_add(backing.tx_bufs_phys[i]);
            dev.rx_bufs_virt[i] = backing.hhdm_offset.wrapping_add(backing.rx_bufs_phys[i]);
        }
        dev.active_band = if (desc.bands_mask & BAND_6GHZ) != 0 {
            WifiBand::Band6GHz
        } else {
            WifiBand::Band5GHz
        };
        dev.active_channel = if (desc.bands_mask & BAND_6GHZ) != 0 {
            37
        } else {
            36
        };

        // Populate all 16 RX DMA ring descriptors so hardware can deliver 802.11 frames immediately!
        unsafe {
            dev.populate_rx_ring_all();
        }
        if let Some(regs) = dev.regs {
            let r = &desc.reg_map;
            regs.write32(r.irq_mask_reg, r.irq_disable_val);
            regs.write32(r.reset_reg, r.reset_val);
            regs.write64_lo_hi(r.cmd_ring_lo_reg, dev.cmd_ring_phys);
            regs.write64_lo_hi(r.tx_ring_lo_reg, dev.tx_ring_phys);
            regs.write64_lo_hi(r.rx_ring_lo_reg, dev.rx_ring_phys);
            fence(Ordering::Release);
            regs.write32(r.rx_doorbell_reg, (WIFI_DMA_RING_LEN - 1) as u32);
        }
        dev
    }

    pub(super) unsafe fn replenish_rx_desc(&self, idx: usize) {
        if self.rx_ring_virt == 0 {
            return;
        }
        let desc = WifiDmaDesc16B {
            buf_phys: self.rx_bufs_phys[idx],
            len_flags: DESC_FLAG_VALID | (WIFI_DMA_BUF_SIZE as u32), // DONE=0 until HW writes RX
            meta: self.desc.dma_knobs.cmd_transport.tag() as u32,
        };
        unsafe {
            let slot = (self.rx_ring_virt as *mut WifiDmaDesc16B).add(idx);
            core::ptr::write_volatile(slot, desc);
        }
    }

    unsafe fn populate_rx_ring_all(&self) {
        for idx in 0..WIFI_DMA_RING_LEN {
            unsafe {
                self.replenish_rx_desc(idx);
            }
        }
        fence(Ordering::Release);
    }

    pub(super) fn allocate_dma_backing<FA: FrameAllocator>(
        regs: MmioRegion,
        hhdm_offset: u64,
        alloc: &mut FA,
    ) -> Result<WifiDmaBacking, HalError> {
        let cmd_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let tx_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let rx_ring_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
        let fw_desc_phys = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();

        for p in [cmd_ring_phys, tx_ring_phys, rx_ring_phys, fw_desc_phys] {
            unsafe { core::ptr::write_bytes(hhdm_offset.wrapping_add(p) as *mut u8, 0, 4096) };
        }

        let mut fw_dma_phys = [0u64; WIFI_FW_STAGING_PAGES];
        for slot in fw_dma_phys.iter_mut() {
            let p = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            unsafe { core::ptr::write_bytes(hhdm_offset.wrapping_add(p) as *mut u8, 0, 4096) };
            *slot = p;
        }

        let mut cmd_bufs_phys = [0u64; WIFI_DMA_RING_LEN];
        let mut tx_bufs_phys = [0u64; WIFI_DMA_RING_LEN];
        let mut rx_bufs_phys = [0u64; WIFI_DMA_RING_LEN];
        for pair in 0..(WIFI_DMA_RING_LEN / 2) {
            let cp = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let tp = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            let rp = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?.as_u64();
            for p in [cp, tp, rp] {
                unsafe {
                    core::ptr::write_bytes(hhdm_offset.wrapping_add(p) as *mut u8, 0, 4096);
                }
            }
            cmd_bufs_phys[pair * 2] = cp;
            cmd_bufs_phys[pair * 2 + 1] = cp + WIFI_DMA_BUF_SIZE as u64;
            tx_bufs_phys[pair * 2] = tp;
            tx_bufs_phys[pair * 2 + 1] = tp + WIFI_DMA_BUF_SIZE as u64;
            rx_bufs_phys[pair * 2] = rp;
            rx_bufs_phys[pair * 2 + 1] = rp + WIFI_DMA_BUF_SIZE as u64;
        }

        Ok(WifiDmaBacking {
            mmio_regs: Some(regs),
            hhdm_offset,
            cmd_ring_phys,
            tx_ring_phys,
            rx_ring_phys,
            fw_desc_phys,
            fw_dma_phys,
            cmd_bufs_phys,
            tx_bufs_phys,
            rx_bufs_phys,
        })
    }

}

//! Qualcomm IPA v5 (`0x03E0_0000`) Hardware IP Packet Accelerator + GSI TX/RX DMA Ring Driver.
//!
//! Exposes cellular 5G NR / LTE data pipes (`rmnet_ipa0`, muxed `rmnet_data0..3`) via QMAP v5
//! framing (4-byte base header + optional 4-byte QMAP v5 hardware checksum offload header) and
//! implements `kernel_net::nic::NetDevice` so cellular packets flow directly through DinoForgeOS
//! VPP + Protocol Studio + TCP/IP!
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError};
use kernel_net::eth_arp::{ArpPacket, ETH_TYPE_ARP, ETH_TYPE_IPV4, EthHeader};
use kernel_net::ipv4_icmp::{IP_PROTO_TCP, IP_PROTO_UDP, internet_checksum, transport_checksum};
use kernel_net::nic::{NetDevice, NicOffloads};

/// Probed physical MMIO base of Qualcomm IPA (`qcom,ipa`) on SM7635 (Motorola Edge 70 Fusion).
pub const QCOM_IPA_PHYS_BASE: u64 = 0x03E0_0000;
/// MMIO aperture size for IPA + GSI register block (128 KiB).
pub const QCOM_IPA_MMIO_LEN: usize = 0x0002_0000;

/// IPA register offsets relative to `QCOM_IPA_PHYS_BASE`.
pub const IPA_REG_ENABLED_PIPES: u64 = 0x0038;
pub const IPA_REG_COMP_CFG: u64 = 0x003C;
pub const IPA_REG_IRQ_STTS_EE0: u64 = 0x3008;
pub const IPA_REG_IRQ_EN_EE0: u64 = 0x300C;
pub const IPA_REG_IRQ_CLR_EE0: u64 = 0x3010;

/// GSI (Generic Software Interface) register offsets inside the IPA aperture.
pub const GSI_BASE_OFF: u64 = 0x4000;
pub const GSI_CH_STRIDE: u64 = 0x0080;
pub const GSI_CH_TX_DATA: u64 = 0; // APSS -> Modem UL pipe (`rmnet_ipa0` TX)
pub const GSI_CH_RX_DATA: u64 = 1; // Modem -> APSS DL pipe (`rmnet_ipa0` RX)
pub const GSI_CH_DOORBELL_BASE: u64 = 0x4800;
pub const GSI_EV_DOORBELL_BASE: u64 = 0x5800;
pub const GSI_IRQ_STTS_REG: u64 = 0x5C00;

#[inline]
pub const fn gsi_ch_cntxt_0(ch: u64) -> u64 {
    GSI_BASE_OFF + ch * GSI_CH_STRIDE
}

#[inline]
pub const fn gsi_ch_cntxt_1(ch: u64) -> u64 {
    GSI_BASE_OFF + ch * GSI_CH_STRIDE + 0x04
}

#[inline]
pub const fn gsi_ch_cntxt_2(ch: u64) -> u64 {
    GSI_BASE_OFF + ch * GSI_CH_STRIDE + 0x08
}

#[inline]
pub const fn gsi_ch_cntxt_3(ch: u64) -> u64 {
    GSI_BASE_OFF + ch * GSI_CH_STRIDE + 0x0C
}

#[inline]
pub const fn gsi_ch_doorbell(ch: u64) -> u64 {
    GSI_CH_DOORBELL_BASE + ch * 0x08
}

/// Number of GSI TX/RX DMA ring slots per channel.
pub const IPA_RING_LEN: usize = 32;
/// Per-slot DMA buffer capacity (2 KiB, 2 slots per 4 KiB physical frame).
pub const IPA_BUF_SIZE: usize = 2048;
/// Maximum multiplexed cellular PDN interfaces (`rmnet_data0..3`).
pub const MAX_RMNET_MUX: usize = 4;

/// EtherType for IPv6 frames when bridging `rmnet_ipa0` with Ethernet-framed VPP.
pub const ETH_TYPE_IPV6: u16 = 0x86DD;
/// Synthetic cellular gateway MAC used when presenting L3 IP packets to Ethernet-based VPP.
pub const CELLULAR_GW_MAC: [u8; 6] = [0x02, 0x76, 0x35, 0xC0, 0x11, 0x01];

/// GSI Transfer Ring Element (TRE, 16 bytes) matching Qualcomm IPA/GSI hardware descriptor layout.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GsiTre {
    pub buf_phys: u64,
    /// `[15:0]` = byte length, bit 31 = `DONE`, bit 30 = `EOT`, bit 29 = `BEI`, bit 27 = `VALID`.
    pub len_flags: u32,
    /// `[7:0]` = TRE type (`0x22` DMA), `[15:8]` = mux_id, `[31:16]` = QMAP/checksum flags.
    pub ctrl: u32,
}

pub const GSI_TRE_DONE: u32 = 1 << 31;
pub const GSI_TRE_EOT: u32 = 1 << 30;
pub const GSI_TRE_BEI: u32 = 1 << 29;
pub const GSI_TRE_VALID: u32 = 1 << 27;
pub const GSI_TRE_TYPE_DMA: u32 = 0x22;
pub const GSI_CTRL_QMAP_V5_CSUM: u32 = 1 << 16;

/// Base 4-byte QMAP header (`rmnet_map_header`, big-endian on wire).
pub const QMAP_HDR_LEN: usize = 4;
/// Extended 8-byte QMAP v5 header (4B base + 4B QMAP v5 checksum/metadata header).
pub const QMAP_V5_HDR_LEN: usize = 8;
/// QMAP v5 checksum offload extension header type (`RMNET_MAP_HEADER_TYPE_CSUM_OFFLOAD`).
pub const QMAP_V5_TYPE_CSUM: u8 = 0x02;

/// Qualcomm Multiplexing and Aggregation Protocol (QMAP v1 / v5) header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmapHeader {
    /// `true` = QMAP control command packet, `false` = IP data packet.
    pub is_command: bool,
    /// `true` = 4-byte QMAP v5 extension header follows (`8B` total header).
    pub next_hdr: bool,
    /// Trailing zero padding bytes included in `pkt_len` (`0..=63`).
    pub pad_len: u8,
    /// Multiplexed PDN interface ID (`1..=4` for `rmnet_data0..3`).
    pub mux_id: u8,
    /// Payload length + `pad_len` (excludes the 4B/8B QMAP header itself).
    pub pkt_len: u16,
    /// Optional 4-byte QMAP v5 hardware checksum offload extension header.
    pub v5_csum: Option<QmapV5CsumExt>,
}

/// 4-byte QMAP v5 hardware checksum offload extension header (UL/DL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmapV5CsumExt {
    /// Extension header type (`QMAP_V5_TYPE_CSUM = 0x02`).
    pub header_type: u8,
    /// On TX: enable hardware checksum offload. On RX: hardware verified L3+L4 checksum valid!
    pub csum_valid_or_enable: bool,
    /// Starting byte offset of checksummed region (or 0 on RX).
    pub csum_start_offset: u16,
}

impl QmapHeader {
    /// Creates a 4-byte QMAP v1 data header (no v5 extension).
    pub const fn new_v1_data(mux_id: u8, ip_len: u16, pad_len: u8) -> Self {
        Self {
            is_command: false,
            next_hdr: false,
            pad_len: pad_len & 0x3F,
            mux_id,
            pkt_len: ip_len + (pad_len & 0x3F) as u16,
            v5_csum: None,
        }
    }

    /// Creates an 8-byte QMAP v5 data header with hardware checksum offload metadata.
    pub const fn new_v5_data(
        mux_id: u8,
        ip_len: u16,
        pad_len: u8,
        csum_valid_or_enable: bool,
        csum_start_offset: u16,
    ) -> Self {
        Self {
            is_command: false,
            next_hdr: true,
            pad_len: pad_len & 0x3F,
            mux_id,
            pkt_len: ip_len + (pad_len & 0x3F) as u16,
            v5_csum: Some(QmapV5CsumExt {
                header_type: QMAP_V5_TYPE_CSUM,
                csum_valid_or_enable,
                csum_start_offset,
            }),
        }
    }

    /// Header size on wire (`4` for QMAP v1, `8` for QMAP v5 with checksum extension).
    pub const fn wire_len(&self) -> usize {
        if self.next_hdr && self.v5_csum.is_some() {
            QMAP_V5_HDR_LEN
        } else {
            QMAP_HDR_LEN
        }
    }

    /// Encodes this QMAP header into `out` (4B or 8B big-endian).
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let hlen = self.wire_len();
        if out.len() < hlen {
            return None;
        }
        let cd_rsvd_pad = ((self.is_command as u8) << 7)
            | (((self.next_hdr && self.v5_csum.is_some()) as u8) << 6)
            | (self.pad_len & 0x3F);
        out[0] = cd_rsvd_pad;
        out[1] = self.mux_id;
        out[2..4].copy_from_slice(&self.pkt_len.to_be_bytes());
        if let Some(ext) = self.v5_csum
            && self.next_hdr
        {
            out[4] = (ext.header_type << 1) | 0x01; // header_type + last_hdr bit
            out[5] = ext.csum_valid_or_enable as u8;
            out[6..8].copy_from_slice(&ext.csum_start_offset.to_be_bytes());
        }
        Some(hlen)
    }

    /// Decodes a 4B or 8B QMAP header from `buf`.
    pub fn decode(buf: &[u8]) -> Option<(Self, usize)> {
        if buf.len() < QMAP_HDR_LEN {
            return None;
        }
        let is_command = (buf[0] & 0x80) != 0;
        let next_hdr = (buf[0] & 0x40) != 0;
        let pad_len = buf[0] & 0x3F;
        let mux_id = buf[1];
        let pkt_len = u16::from_be_bytes([buf[2], buf[3]]);
        if next_hdr {
            if buf.len() < QMAP_V5_HDR_LEN {
                return None;
            }
            let header_type = buf[4] >> 1;
            let csum_valid_or_enable = (buf[5] & 0x01) != 0;
            let csum_start_offset = u16::from_be_bytes([buf[6], buf[7]]);
            Some((
                Self {
                    is_command,
                    next_hdr: true,
                    pad_len,
                    mux_id,
                    pkt_len,
                    v5_csum: Some(QmapV5CsumExt {
                        header_type,
                        csum_valid_or_enable,
                        csum_start_offset,
                    }),
                },
                QMAP_V5_HDR_LEN,
            ))
        } else {
            Some((
                Self {
                    is_command,
                    next_hdr: false,
                    pad_len,
                    mux_id,
                    pkt_len,
                    v5_csum: None,
                },
                QMAP_HDR_LEN,
            ))
        }
    }
}

/// Computes/populates IPv4 header + TCP/UDP checksums in place (software mirror of IPA HW TX
/// checksum offload when packet arrives with zeroed L3/L4 checksums).
pub fn apply_ipv4_tx_csum_offload(ip_pkt: &mut [u8]) -> bool {
    if ip_pkt.len() < 20 || (ip_pkt[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((ip_pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip_pkt.len() < ihl {
        return false;
    }
    // IPv4 header checksum
    ip_pkt[10] = 0;
    ip_pkt[11] = 0;
    let hdr_csum = internet_checksum(&ip_pkt[..ihl]);
    ip_pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());

    let proto = ip_pkt[9];
    let src_ip = [ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]];
    let dst_ip = [ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]];
    let total_len = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
    let end = total_len.min(ip_pkt.len());
    if end <= ihl {
        return true;
    }
    let l4 = &mut ip_pkt[ihl..end];
    match proto {
        IP_PROTO_TCP if l4.len() >= 20 => {
            l4[16] = 0;
            l4[17] = 0;
            let csum = transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, l4);
            l4[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        IP_PROTO_UDP if l4.len() >= 8 => {
            l4[6] = 0;
            l4[7] = 0;
            let mut csum = transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, l4);
            if csum == 0 {
                csum = 0xFFFF;
            }
            l4[6..8].copy_from_slice(&csum.to_be_bytes());
        }
        _ => {}
    }
    true
}

/// Verifies IPv4 header checksum (and TCP/UDP checksum if present) on RX packets.
pub fn verify_ipv4_rx_csum(ip_pkt: &[u8]) -> bool {
    if ip_pkt.len() < 20 || (ip_pkt[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((ip_pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip_pkt.len() < ihl {
        return false;
    }
    if internet_checksum(&ip_pkt[..ihl]) != 0 {
        return false;
    }
    let proto = ip_pkt[9];
    let src_ip = [ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]];
    let dst_ip = [ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]];
    let total_len = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
    let end = total_len.min(ip_pkt.len());
    if end <= ihl {
        return true;
    }
    let l4 = &ip_pkt[ihl..end];
    match proto {
        IP_PROTO_TCP if l4.len() >= 20 => transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, l4) == 0,
        IP_PROTO_UDP if l4.len() >= 8 => {
            let udp_csum = u16::from_be_bytes([l4[6], l4[7]]);
            udp_csum == 0 || transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, l4) == 0
        }
        _ => true,
    }
}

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
    regs: Option<MmioRegion>,
    hhdm_offset: u64,
    mac: [u8; 6],
    tx_ring_phys: u64,
    tx_ring_virt: u64,
    rx_ring_phys: u64,
    rx_ring_virt: u64,
    tx_bufs_phys: [u64; IPA_RING_LEN],
    tx_bufs_virt: [u64; IPA_RING_LEN],
    rx_bufs_phys: [u64; IPA_RING_LEN],
    rx_bufs_virt: [u64; IPA_RING_LEN],
    tx_tail: u16,
    rx_head: u16,
    default_mux_id: u8,
    qmap_v5_enabled: bool,
    ethernet_encap: bool,
    local_ipv4: [u8; 4],
    gateway_ipv4: [u8; 4],
    pending_arp_reply: Option<[u8; 42]>,
    tx_packets: u64,
    rx_packets: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    csum_offload_tx: u64,
    csum_offload_rx_ok: u64,
    last_tx_wire_len: usize,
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

    /// Encapsulates a raw IPv4/IPv6 packet into a QMAP v1/v5 frame (4B-aligned with pad bytes)
    /// and commits it to the IPA GSI TX DMA ring!
    pub fn tx_ip_packet(&mut self, mux_id: u8, ip_pkt: &[u8]) -> Result<usize, HalError> {
        if ip_pkt.is_empty() {
            return Err(HalError::InvalidAlignment);
        }
        let hlen = if self.qmap_v5_enabled {
            QMAP_V5_HDR_LEN
        } else {
            QMAP_HDR_LEN
        };
        let pad_len = ((4 - (ip_pkt.len() & 3)) & 3) as u8;
        let wire_len = hlen + ip_pkt.len() + pad_len as usize;
        if wire_len > IPA_BUF_SIZE {
            return Err(HalError::InvalidAlignment);
        }

        let mut wire = [0u8; IPA_BUF_SIZE];
        wire[hlen..hlen + ip_pkt.len()].copy_from_slice(ip_pkt);

        let mut csum_offloaded = false;
        if self.qmap_v5_enabled && (ip_pkt[0] >> 4) == 4 {
            csum_offloaded = apply_ipv4_tx_csum_offload(&mut wire[hlen..hlen + ip_pkt.len()]);
            if csum_offloaded {
                self.csum_offload_tx = self.csum_offload_tx.saturating_add(1);
            }
        }

        let qmap = if self.qmap_v5_enabled {
            let ihl = if (ip_pkt[0] >> 4) == 4 {
                ((ip_pkt[0] & 0x0F) as u16) * 4
            } else {
                40
            };
            QmapHeader::new_v5_data(mux_id, ip_pkt.len() as u16, pad_len, csum_offloaded, ihl)
        } else {
            QmapHeader::new_v1_data(mux_id, ip_pkt.len() as u16, pad_len)
        };
        qmap.encode(&mut wire[..hlen]).ok_or(HalError::InvalidAlignment)?;

        let slot = (self.tx_tail as usize) % IPA_RING_LEN;
        if self.tx_ring_virt != 0 && self.tx_bufs_virt[slot] != 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    wire.as_ptr(),
                    self.tx_bufs_virt[slot] as *mut u8,
                    wire_len,
                );
                let tre = GsiTre {
                    buf_phys: self.tx_bufs_phys[slot],
                    len_flags: GSI_TRE_VALID | GSI_TRE_EOT | GSI_TRE_BEI | (wire_len as u32),
                    ctrl: GSI_TRE_TYPE_DMA
                        | ((mux_id as u32) << 8)
                        | if self.qmap_v5_enabled {
                            GSI_CTRL_QMAP_V5_CSUM
                        } else {
                            0
                        },
                };
                core::ptr::write_volatile((self.tx_ring_virt as *mut GsiTre).add(slot), tre);
            }
            fence(Ordering::Release);
        }

        self.tx_tail = ((slot + 1) % IPA_RING_LEN) as u16;
        self.tx_packets = self.tx_packets.saturating_add(1);
        self.tx_bytes = self.tx_bytes.saturating_add(ip_pkt.len() as u64);
        self.last_tx_wire_len = wire_len;

        if let Some(regs) = self.regs {
            regs.write32(gsi_ch_doorbell(GSI_CH_TX_DATA), self.tx_tail as u32);
        }

        Ok(wire_len)
    }

    /// Polls the IPA GSI RX DMA ring for a completed QMAP packet, strips the 4B/8B QMAP header
    /// and trailing pad bytes, verifies checksum offload status, replenishes the RX TRE, and
    /// returns `Ok(Some((mux_id, ip_payload_len)))`.
    pub fn rx_ip_packet(&mut self, out: &mut [u8]) -> Result<Option<(u8, usize)>, HalError> {
        if self.rx_ring_virt == 0 || out.is_empty() {
            return Ok(None);
        }
        let idx = (self.rx_head as usize) % IPA_RING_LEN;
        let tre =
            unsafe { core::ptr::read_volatile((self.rx_ring_virt as *const GsiTre).add(idx)) };
        if (tre.len_flags & GSI_TRE_DONE) == 0 {
            return Ok(None);
        }
        fence(Ordering::Acquire);

        let raw_len = ((tre.len_flags & 0xFFFF) as usize).min(IPA_BUF_SIZE);
        let mut raw_buf = [0u8; IPA_BUF_SIZE];
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.rx_bufs_virt[idx] as *const u8,
                raw_buf.as_mut_ptr(),
                raw_len,
            );
            self.replenish_rx_tre(idx);
        }
        fence(Ordering::Release);

        self.rx_head = ((idx + 1) % IPA_RING_LEN) as u16;
        if let Some(regs) = self.regs {
            regs.write32(gsi_ch_doorbell(GSI_CH_RX_DATA), idx as u32);
        }

        let Some((qmap, hlen)) = QmapHeader::decode(&raw_buf[..raw_len]) else {
            return Ok(None);
        };
        if qmap.is_command {
            return Ok(None);
        }
        let pkt_total = qmap.pkt_len as usize;
        if pkt_total < qmap.pad_len as usize || hlen + pkt_total > raw_len {
            return Ok(None);
        }
        let ip_len = pkt_total - qmap.pad_len as usize;
        let ip_slice = &raw_buf[hlen..hlen + ip_len];

        if let Some(ext) = qmap.v5_csum
            && ext.csum_valid_or_enable
            && ((ip_slice[0] >> 4) != 4 || verify_ipv4_rx_csum(ip_slice))
        {
            self.csum_offload_rx_ok = self.csum_offload_rx_ok.saturating_add(1);
        }

        if out.len() < ip_len {
            return Err(HalError::InvalidAlignment);
        }
        out[..ip_len].copy_from_slice(ip_slice);
        self.rx_packets = self.rx_packets.saturating_add(1);
        self.rx_bytes = self.rx_bytes.saturating_add(ip_len as u64);
        Ok(Some((qmap.mux_id, ip_len)))
    }

    pub fn tx_tail(&self) -> u16 {
        self.tx_tail
    }

    pub fn rx_head(&self) -> u16 {
        self.rx_head
    }

    pub fn tx_packets(&self) -> u64 {
        self.tx_packets
    }

    pub fn rx_packets(&self) -> u64 {
        self.rx_packets
    }

    pub fn csum_offload_stats(&self) -> (u64, u64) {
        (self.csum_offload_tx, self.csum_offload_rx_ok)
    }

    pub fn last_tx_wire_len(&self) -> usize {
        self.last_tx_wire_len
    }

    pub fn ring_phys_addrs(&self) -> (u64, u64) {
        (self.tx_ring_phys, self.rx_ring_phys)
    }
}

impl NetDevice for IpaGsiDevice {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn offloads(&self) -> NicOffloads {
        NicOffloads::CSUM_RX
            .union(NicOffloads::CSUM_TX)
            .union(NicOffloads::TSO_V4)
            .union(NicOffloads::TSO_V6)
            .union(NicOffloads::HW_FLOW_OFFLOAD)
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        if frame.is_empty() {
            return Err(HalError::InvalidAlignment);
        }
        if self.ethernet_encap
            && let Some(eth) = EthHeader::parse(frame)
        {
            match eth.ethertype {
                ETH_TYPE_IPV4 | ETH_TYPE_IPV6 => {
                    let ip_payload = &frame[eth.payload_offset..];
                    self.tx_ip_packet(self.default_mux_id, ip_payload)?;
                    return Ok(());
                }
                ETH_TYPE_ARP => {
                    // Cellular L3 point-to-point links have no physical ARP; synthesize a
                    // gateway ARP reply so VPP/TCP/IP resolves the cellular next hop cleanly.
                    if let Some(req) = ArpPacket::decode(&frame[eth.payload_offset..])
                        && req.op == 1
                    {
                        let mut reply = [0u8; 42];
                        let _ = EthHeader::write(
                            req.sender_mac,
                            CELLULAR_GW_MAC,
                            ETH_TYPE_ARP,
                            &mut reply[..14],
                        );
                        let arp_reply = ArpPacket {
                            op: 2,
                            sender_mac: CELLULAR_GW_MAC,
                            sender_ip: req.target_ip,
                            target_mac: req.sender_mac,
                            target_ip: req.sender_ip,
                        };
                        let _ = arp_reply.encode(&mut reply[14..42]);
                        self.pending_arp_reply = Some(reply);
                    }
                    return Ok(());
                }
                _ => {}
            }
        }
        // Raw IPv4 / IPv6 packet fallback
        let ver = frame[0] >> 4;
        if ver == 4 || ver == 6 {
            self.tx_ip_packet(self.default_mux_id, frame)?;
            Ok(())
        } else {
            Err(HalError::Unsupported)
        }
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        if let Some(arp) = self.pending_arp_reply.take() {
            if out.len() < arp.len() {
                return Err(HalError::InvalidAlignment);
            }
            out[..arp.len()].copy_from_slice(&arp);
            return Ok(Some(arp.len()));
        }

        if !self.ethernet_encap {
            return match self.rx_ip_packet(out)? {
                Some((_mux, len)) => Ok(Some(len)),
                None => Ok(None),
            };
        }

        let mut ip_buf = [0u8; IPA_BUF_SIZE];
        let Some((_mux, ip_len)) = self.rx_ip_packet(&mut ip_buf)? else {
            return Ok(None);
        };
        if ip_len == 0 {
            return Ok(None);
        }
        let ethertype = match ip_buf[0] >> 4 {
            4 => ETH_TYPE_IPV4,
            6 => ETH_TYPE_IPV6,
            _ => return Ok(None),
        };
        let total = 14 + ip_len;
        if out.len() < total {
            return Err(HalError::InvalidAlignment);
        }
        EthHeader::write(self.mac, CELLULAR_GW_MAC, ethertype, &mut out[..14])
            .ok_or(HalError::InvalidAlignment)?;
        out[14..total].copy_from_slice(&ip_buf[..ip_len]);
        Ok(Some(total))
    }
}

use kernel_net::ipv4_icmp::{IP_PROTO_TCP, IP_PROTO_UDP, internet_checksum, transport_checksum};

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


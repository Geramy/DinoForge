
/// Ring depth per zero-copy Ethernet queue.
pub const ETH_ZC_RING_LEN: usize = 32;
/// Maximum L2/L3/L4 header length captured in the kernel-verified HDS metadata ring.
pub const ETH_HDS_MAX_HDR_BYTES: usize = 128;
/// Maximum number of flow-steering rules tracked per multi-queue NIC.
pub const ETH_MAX_ZC_FLOW_RULES: usize = 32;

/// Explicit user/policy consent token mirroring `PendingConsentQueue` approval.
///
/// Per `AGENTS.md` Rule 5, hardware flow-steering & per-queue IOMMU attachment NEVER auto-approve:
/// `Pending` and `Denied` states must always be rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowConsentStatus {
    Pending,
    Approved { consent_epoch: u64 },
    Denied,
}

/// 5-tuple flow steering rule targeting an isolated RX queue `#k` and IOMMU domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FiveTupleFlowRule {
    pub rule_id: u32,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub target_queue: u16,
    pub owner_pid: u32,
    pub domain_id: u32,
}

/// Header-Data Split operating mode for an Ethernet queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdsSplitMode {
    /// NIC hardware splits headers into kernel HDS header buffer and DMAs payload at offset 0
    /// of the 4 KiB RX page (ConnectX-6/7/BF3, E810 ADQ, Broadcom Thor 2).
    HardwareSplit,
    /// Single-buffer DMA where kernel parses/verifies headers into the HDS metadata ring and
    /// flips the 4 KiB page directly to the socket VMO at `payload_offset`.
    HeaderCopyPayloadFlip,
}

/// Parsed L2/L3/L4 header fields used for both HDS metadata rings and software VPP fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedFlowHeader {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub hdr_len: u16,
    pub payload_len: u16,
}

/// Parses Ethernet II (+ optional 802.1Q VLAN) + IPv4 + TCP/UDP headers.
pub fn parse_l2_l3_l4_header(frame: &[u8]) -> Option<ParsedFlowHeader> {
    if frame.len() < 34 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut l3_off = 14usize;
    if ethertype == 0x8100 {
        if frame.len() < 38 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        l3_off = 18;
    }
    if ethertype != 0x0800 || frame.len() < l3_off + 20 {
        return None;
    }
    if (frame[l3_off] >> 4) != 4 {
        return None;
    }
    let ihl = ((frame[l3_off] & 0x0F) as usize) * 4;
    if ihl < 20 || frame.len() < l3_off + ihl {
        return None;
    }
    let ip_total_len = u16::from_be_bytes([frame[l3_off + 2], frame[l3_off + 3]]) as usize;
    let proto = frame[l3_off + 9];
    let mut src_ip = [0u8; 4];
    let mut dst_ip = [0u8; 4];
    src_ip.copy_from_slice(&frame[l3_off + 12..l3_off + 16]);
    dst_ip.copy_from_slice(&frame[l3_off + 16..l3_off + 20]);

    let l4_off = l3_off + ihl;
    let (src_port, dst_port, l4_hdr_len) = if proto == 6 {
        if frame.len() < l4_off + 20 {
            return None;
        }
        let sp = u16::from_be_bytes([frame[l4_off], frame[l4_off + 1]]);
        let dp = u16::from_be_bytes([frame[l4_off + 2], frame[l4_off + 3]]);
        let doff = (((frame[l4_off + 12] >> 4) as usize) * 4).max(20);
        if frame.len() < l4_off + doff {
            return None;
        }
        (sp, dp, doff)
    } else if proto == 17 {
        if frame.len() < l4_off + 8 {
            return None;
        }
        let sp = u16::from_be_bytes([frame[l4_off], frame[l4_off + 1]]);
        let dp = u16::from_be_bytes([frame[l4_off + 2], frame[l4_off + 3]]);
        (sp, dp, 8usize)
    } else {
        return None;
    };

    let hdr_len = l4_off + l4_hdr_len;
    let effective_frame_len = frame.len().min(l3_off + ip_total_len.max(ihl + l4_hdr_len));
    let payload_len = effective_frame_len.saturating_sub(hdr_len);

    Some(ParsedFlowHeader {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto,
        hdr_len: hdr_len as u16,
        payload_len: payload_len as u16,
    })
}

/// Kernel-verified Header-Data Split metadata entry produced per completed RX packet.
#[derive(Debug, Clone, Copy)]
pub struct HdsHeaderMeta {
    pub valid: bool,
    pub queue_id: u16,
    pub split_mode: HdsSplitMode,
    pub hdr_len: u16,
    pub payload_offset: u16,
    pub payload_len: u16,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub csum_good: bool,
    pub header_bytes: [u8; ETH_HDS_MAX_HDR_BYTES],
}

impl HdsHeaderMeta {
    pub const EMPTY: Self = Self {
        valid: false,
        queue_id: 0,
        split_mode: HdsSplitMode::HeaderCopyPayloadFlip,
        hdr_len: 0,
        payload_offset: 0,
        payload_len: 0,
        src_ip: [0; 4],
        dst_ip: [0; 4],
        src_port: 0,
        dst_port: 0,
        proto: 0,
        csum_good: false,
        header_bytes: [0; ETH_HDS_MAX_HDR_BYTES],
    };

    pub fn header_slice(&self) -> &[u8] {
        let n = (self.hdr_len as usize).min(ETH_HDS_MAX_HDR_BYTES);
        &self.header_bytes[..n]
    }
}

/// Zero-copy RX descriptor storing silicon-formatted RX WQE/BD bytes alongside HDS split info.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EthZcRxDesc {
    /// Silicon descriptor (`Mlx5RxSlot32B`, `IntelIceRxDesc16B`, `BnxtBd16B`, etc.).
    pub silicon_raw: [u8; 32],
    /// Kernel-side header buffer IOVA for `HardwareSplit` mode (`0` if single-buffer).
    pub hds_hdr_iova: u64,
    pub total_len: u16,
    pub hdr_len: u16,
    pub payload_offset: u16,
    pub hds_hardware_split: bool,
    pub csum_good: bool,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<EthZcRxDesc>() * ETH_ZC_RING_LEN <= 4096);

/// Zero-copy TX descriptor storing silicon-formatted TX WQE/BD bytes (`Mlx5Wqe64B`, `IntelIceTxDesc16B`, `BnxtBd16B`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EthZcTxDesc {
    /// Silicon TX descriptor (`Mlx5Wqe64B`, `IntelIceTxDesc16B`, `BnxtBd16B`, etc.).
    pub silicon_raw: [u8; 64],
    pub hdr_iova: u64,
    pub hdr_len: u16,
    pub payload_len: u16,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<EthZcTxDesc>() * ETH_ZC_RING_LEN <= 4096);


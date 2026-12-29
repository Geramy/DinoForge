use crate::regs::{
    E1000RxDesc, E1000TxDesc, 
    
};

/// Ring depth for zero-copy e1000e channels (32 descriptors * 24B = 768B <= 4 KiB).
pub const E1000E_ZC_RING_LEN: usize = 32;
/// Maximum L2/L3/L4 header length stored in the kernel-verified HDS metadata ring.
pub const E1000E_HDS_MAX_HDR: usize = 128;
/// Maximum software VPP fallback 5-tuple rules.
pub const E1000E_MAX_VPP_RULES: usize = 16;

/// Explicit consent gate mirroring `PendingConsentQueue` approval (never auto-approved).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E1000eFlowConsent {
    Pending,
    Approved { consent_epoch: u64 },
    Denied,
}

/// Software VPP 5-tuple flow steering rule for single-queue e1000e.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E1000eVppFlowRule {
    pub rule_id: u32,
    pub dst_ip: [u8; 4],
    pub dst_port: u16,
    pub proto: u8,
    pub target_queue: u16,
    pub owner_pid: u32,
}

/// Kernel-verified Header-Data Split metadata entry.
#[derive(Debug, Clone, Copy)]
pub struct E1000eHdsMeta {
    pub valid: bool,
    pub hdr_len: u16,
    pub payload_offset: u16,
    pub payload_len: u16,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub csum_good: bool,
    pub header_bytes: [u8; E1000E_HDS_MAX_HDR],
}

impl E1000eHdsMeta {
    pub const EMPTY: Self = Self {
        valid: false,
        hdr_len: 0,
        payload_offset: 0,
        payload_len: 0,
        src_ip: [0; 4],
        dst_ip: [0; 4],
        src_port: 0,
        dst_port: 0,
        proto: 0,
        csum_good: false,
        header_bytes: [0; E1000E_HDS_MAX_HDR],
    };
}

/// Parses Ethernet II (+ optional 802.1Q VLAN) + IPv4 + TCP/UDP headers.
pub fn parse_e1000e_hds_header(frame: &[u8]) -> Option<(E1000eHdsMeta, usize)> {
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
    if ethertype != 0x0800 || frame.len() < l3_off + 20 || (frame[l3_off] >> 4) != 4 {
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
    let (src_port, dst_port, l4_len) = if proto == 6 {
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

    let hdr_len = l4_off + l4_len;
    let eff_len = frame.len().min(l3_off + ip_total_len.max(ihl + l4_len));
    let payload_len = eff_len.saturating_sub(hdr_len);

    let mut meta = E1000eHdsMeta::EMPTY;
    meta.valid = true;
    meta.hdr_len = hdr_len as u16;
    meta.payload_offset = hdr_len as u16;
    meta.payload_len = payload_len as u16;
    meta.src_ip = src_ip;
    meta.dst_ip = dst_ip;
    meta.src_port = src_port;
    meta.dst_port = dst_port;
    meta.proto = proto;
    let hcopy = hdr_len.min(E1000E_HDS_MAX_HDR);
    meta.header_bytes[..hcopy].copy_from_slice(&frame[..hcopy]);
    Some((meta, hdr_len))
}

/// Silicon RX descriptor wrapper containing real `E1000RxDesc`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct E1000eZcRxDesc {
    pub raw: E1000RxDesc,
    pub payload_offset: u16,
}

const _: () = assert!(core::mem::size_of::<E1000eZcRxDesc>() * E1000E_ZC_RING_LEN <= 4096);

/// Silicon TX descriptor wrapper containing real `E1000TxDesc`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct E1000eZcTxDesc {
    pub raw: E1000TxDesc,
}

const _: () = assert!(core::mem::size_of::<E1000eZcTxDesc>() * E1000E_ZC_RING_LEN <= 4096);


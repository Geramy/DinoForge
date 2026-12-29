use crate::device::{QUEUE_SIZE};
use crate::header::{VirtioNetHdrV1};
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, 
    
    
};

/// Ring depth matching `virtio-net` `QUEUE_SIZE` (16).
pub const VIRTIO_NET_ZC_RING_LEN: usize = QUEUE_SIZE as usize;
/// Maximum L2/L3/L4 header length stored in the kernel-verified HDS metadata ring.
pub const VIRTIO_NET_HDS_MAX_HDR: usize = 128;
/// Maximum software VPP 5-tuple flow steering rules.
pub const VIRTIO_NET_MAX_VPP_RULES: usize = 16;
pub(super) const VIRTQ_DESC_F_NEXT: u16 = 1;
pub(super) const VIRTIO_ISR_QUEUE: u8 = 1 << 0;

/// Required IOMMU aperture bytes when mapping the VirtIO-net `VirtioNetHdrV1` metadata page
/// alongside RX/TX/ring pages.
pub const fn virtio_net_zc_required_iova_bytes(ring_len: usize) -> u64 {
    ((ring_len * 2 + 3) * ZC_PAGE_SIZE) as u64
}

/// Explicit consent gate mirroring `PendingConsentQueue` approval (never auto-approved).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioNetFlowConsent {
    Pending,
    Approved { consent_epoch: u64 },
    Denied,
}

/// Software VPP 5-tuple steering rule for single-queue `virtio-net`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioNetVppFlowRule {
    pub rule_id: u32,
    pub dst_ip: [u8; 4],
    pub dst_port: u16,
    pub proto: u8,
    pub target_queue: u16,
    pub owner_pid: u32,
}

/// Kernel-verified Header-Data Split metadata entry for `virtio-net`.
#[derive(Debug, Clone, Copy)]
pub struct VirtioNetHdsMeta {
    pub valid: bool,
    pub net_hdr: VirtioNetHdrV1,
    pub hdr_len: u16,
    pub payload_offset: u16,
    pub payload_len: u16,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub header_bytes: [u8; VIRTIO_NET_HDS_MAX_HDR],
}

impl VirtioNetHdsMeta {
    pub const EMPTY: Self = Self {
        valid: false,
        net_hdr: VirtioNetHdrV1 {
            flags: 0,
            gso_type: 0,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
            num_buffers: 0,
        },
        hdr_len: 0,
        payload_offset: 0,
        payload_len: 0,
        src_ip: [0; 4],
        dst_ip: [0; 4],
        src_port: 0,
        dst_port: 0,
        proto: 0,
        header_bytes: [0; VIRTIO_NET_HDS_MAX_HDR],
    };
}

/// Parses Ethernet II + IPv4 + TCP/UDP headers starting after optional `VirtioNetHdrV1`.
pub fn parse_virtio_hds_frame(raw_buf: &[u8], has_virtio_hdr: bool) -> Option<(VirtioNetHdsMeta, usize)> {
    let vhdr_len = if has_virtio_hdr {
        core::mem::size_of::<VirtioNetHdrV1>()
    } else {
        0
    };
    if raw_buf.len() < vhdr_len + 34 {
        return None;
    }
    let net_hdr = if has_virtio_hdr {
        unsafe { core::ptr::read_unaligned(raw_buf.as_ptr() as *const VirtioNetHdrV1) }
    } else {
        VirtioNetHdsMeta::EMPTY.net_hdr
    };
    let frame = &raw_buf[vhdr_len..];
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

    let net_hdr_len = l4_off + l4_len;
    let total_hdr_offset = vhdr_len + net_hdr_len;
    let eff_len = frame.len().min(l3_off + ip_total_len.max(ihl + l4_len));
    let payload_len = eff_len.saturating_sub(net_hdr_len);

    let mut meta = VirtioNetHdsMeta::EMPTY;
    meta.valid = true;
    meta.net_hdr = net_hdr;
    meta.hdr_len = net_hdr_len as u16;
    meta.payload_offset = total_hdr_offset as u16;
    meta.payload_len = payload_len as u16;
    meta.src_ip = src_ip;
    meta.dst_ip = dst_ip;
    meta.src_port = src_port;
    meta.dst_port = dst_port;
    meta.proto = proto;
    let hcopy = net_hdr_len.min(VIRTIO_NET_HDS_MAX_HDR);
    meta.header_bytes[..hcopy].copy_from_slice(&frame[..hcopy]);
    Some((meta, total_hdr_offset))
}

/// Zero-copy VirtIO-net RX descriptor slot.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioNetZcRxDesc {
    pub buf_iova: u64,
    pub total_len: u16,
    pub payload_offset: u16,
    pub has_virtio_hdr: bool,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<VirtioNetZcRxDesc>() * VIRTIO_NET_ZC_RING_LEN <= 4096);

/// Zero-copy VirtIO-net TX descriptor slot.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtioNetZcTxDesc {
    pub buf_iova: u64,
    pub len: u16,
    pub csum_ip: bool,
    pub csum_l4: bool,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<VirtioNetZcTxDesc>() * VIRTIO_NET_ZC_RING_LEN <= 4096);


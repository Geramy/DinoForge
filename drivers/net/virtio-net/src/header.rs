//! VirtIO 1.0+ network feature bits and `VirtioNetHdrV1` TX checksum offload header.

use kernel_net::nic::NicOffloads;

pub const VIRTIO_NET_F_CSUM: u32 = 1 << 0;
pub const VIRTIO_NET_F_MAC: u32 = 1 << 5;
pub const VIRTIO_NET_F_HOST_TSO4: u32 = 1 << 11;
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1 << 0;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioNetHdrV1 {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub num_buffers: u16,
}

impl VirtioNetHdrV1 {
    /// Builds a `VirtioNetHdrV1` with `VIRTIO_NET_HDR_F_NEEDS_CSUM` populated when
    /// `CSUM_TX` is negotiated and `frame` is an Ethernet+IPv4 TCP/UDP packet.
    pub fn for_tx_frame(frame: &[u8], offloads: NicOffloads) -> Self {
        let mut hdr = Self {
            flags: 0,
            gso_type: 0,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
            num_buffers: 0,
        };
        if !offloads.contains(NicOffloads::CSUM_TX) || frame.len() < 34 {
            return hdr;
        }
        let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let mut l3_off = 14usize;
        if ethertype == 0x8100 && frame.len() >= 38 {
            ethertype = u16::from_be_bytes([frame[16], frame[17]]);
            l3_off = 18;
        }
        if ethertype != 0x0800 || frame.len() < l3_off + 20 || (frame[l3_off] >> 4) != 4 {
            return hdr;
        }
        let ihl = ((frame[l3_off] & 0x0F) as usize) * 4;
        if ihl < 20 || frame.len() < l3_off + ihl {
            return hdr;
        }
        let l4_off = l3_off + ihl;
        let proto = frame[l3_off + 9];
        if proto == 6 && frame.len() >= l4_off + 20 {
            hdr.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            hdr.csum_start = l4_off as u16;
            hdr.csum_offset = 16; // TCP checksum field offset
            hdr.hdr_len = (l4_off + 20) as u16;
        } else if proto == 17 && frame.len() >= l4_off + 8 {
            hdr.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
            hdr.csum_start = l4_off as u16;
            hdr.csum_offset = 6; // UDP checksum field offset
            hdr.hdr_len = (l4_off + 8) as u16;
        }
        hdr
    }
}

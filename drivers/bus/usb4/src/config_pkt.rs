//! USB4 Control-Channel Config Packet encoder/decoder with CRC-32C and Path Hop encoding.

use crate::regs::{USB4_PDF_NOTIFY, USB4_PDF_READ_REQ, USB4_PDF_WRITE_REQ, Usb4ConfigSpace};
use kernel_hal::{HalError, crc32c_sw};

/// Decoded USB4 Control-Channel Configuration Packet (Read, Write, or Notification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usb4ConfigPacket {
    pub pdf: u8,
    pub route_string: u64,
    pub cs: Usb4ConfigSpace,
    pub adapter_num: u8,
    pub dw_addr: u16,
    pub dw_count: u8,
    pub seq: u8,
    pub payload: [u32; 8],
}

impl Usb4ConfigPacket {
    pub const fn read_req(
        route_string: u64,
        cs: Usb4ConfigSpace,
        adapter_num: u8,
        dw_addr: u16,
        dw_count: u8,
        seq: u8,
    ) -> Self {
        Self {
            pdf: USB4_PDF_READ_REQ,
            route_string,
            cs,
            adapter_num,
            dw_addr,
            dw_count,
            seq,
            payload: [0; 8],
        }
    }

    pub const fn write_req(
        route_string: u64,
        cs: Usb4ConfigSpace,
        adapter_num: u8,
        dw_addr: u16,
        dwords: &[u32],
        seq: u8,
    ) -> Self {
        let mut payload = [0u32; 8];
        let count = if dwords.len() > 8 { 8 } else { dwords.len() };
        let mut i = 0;
        while i < count {
            payload[i] = dwords[i];
            i += 1;
        }
        Self {
            pdf: USB4_PDF_WRITE_REQ,
            route_string,
            cs,
            adapter_num,
            dw_addr,
            dw_count: count as u8,
            seq,
            payload,
        }
    }

    pub const fn notify(route_string: u64, adapter_num: u8, event_code: u8) -> Self {
        Self {
            pdf: USB4_PDF_NOTIFY,
            route_string,
            cs: Usb4ConfigSpace::Router,
            adapter_num,
            dw_addr: event_code as u16,
            dw_count: 0,
            seq: 0,
            payload: [0; 8],
        }
    }
}

/// Encodes a USB4 Control-Channel Config Packet in big-endian wire order with trailing CRC-32C.
/// Returns the total encoded packet byte length.
pub fn encode_config_packet(pkt: &Usb4ConfigPacket, out: &mut [u8]) -> Result<usize, HalError> {
    let payload_dws = if pkt.pdf == USB4_PDF_WRITE_REQ {
        (pkt.dw_count as usize).min(pkt.payload.len())
    } else {
        0
    };
    let body_bytes = (3 + payload_dws) * 4;
    let total_bytes = body_bytes + 4; // + 4-byte CRC-32C
    if out.len() < total_bytes {
        return Err(HalError::OutOfMemory);
    }

    let dw0 = (pkt.route_string >> 32) as u32;
    let dw1 = pkt.route_string as u32;
    let dw2 = ((pkt.dw_addr as u32) & 0x1FFF)
        | (((pkt.dw_count as u32) & 0x3F) << 13)
        | (((pkt.adapter_num as u32) & 0x3F) << 19)
        | (((pkt.cs as u32) & 0x3) << 25)
        | (((pkt.seq as u32) & 0x3) << 27);

    out[0..4].copy_from_slice(&dw0.to_be_bytes());
    out[4..8].copy_from_slice(&dw1.to_be_bytes());
    out[8..12].copy_from_slice(&dw2.to_be_bytes());

    for i in 0..payload_dws {
        let off = 12 + i * 4;
        out[off..off + 4].copy_from_slice(&pkt.payload[i].to_be_bytes());
    }

    let crc = crc32c_sw(&out[..body_bytes]);
    out[body_bytes..total_bytes].copy_from_slice(&crc.to_be_bytes());
    Ok(total_bytes)
}

/// Decodes and CRC-32C-authenticates a big-endian USB4 Control-Channel Config Packet.
pub fn decode_config_packet(pdf: u8, raw: &[u8]) -> Result<Usb4ConfigPacket, HalError> {
    if raw.len() < 16 || (raw.len() % 4) != 0 {
        return Err(HalError::InvalidAlignment);
    }
    let body_len = raw.len() - 4;
    let expected_crc = crc32c_sw(&raw[..body_len]);
    let got_crc = u32::from_be_bytes([
        raw[body_len],
        raw[body_len + 1],
        raw[body_len + 2],
        raw[body_len + 3],
    ]);
    if expected_crc != got_crc {
        return Err(HalError::Unsupported);
    }

    let dw0 = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let dw1 = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let dw2 = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);

    let route_string = ((dw0 as u64) << 32) | (dw1 as u64);
    let dw_addr = (dw2 & 0x1FFF) as u16;
    let dw_count = ((dw2 >> 13) & 0x3F) as u8;
    let adapter_num = ((dw2 >> 19) & 0x3F) as u8;
    let cs = Usb4ConfigSpace::from_u8(((dw2 >> 25) & 0x3) as u8);
    let seq = ((dw2 >> 27) & 0x3) as u8;

    let payload_dws = (body_len - 12) / 4;
    let mut payload = [0u32; 8];
    for (i, slot) in payload.iter_mut().enumerate().take(payload_dws.min(8)) {
        let off = 12 + i * 4;
        *slot = u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
    }

    Ok(Usb4ConfigPacket {
        pdf,
        route_string,
        cs,
        adapter_num,
        dw_addr,
        dw_count,
        seq,
        payload,
    })
}

/// Encoded 2-DWORD USB4 Path Configuration Space Hop Entry (`PATH_CS_0` + `PATH_CS_1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usb4PathHopEntry {
    pub in_hop_id: u16,
    pub out_hop_id: u16,
    pub out_adapter: u8,
    pub credits: u8,
    pub enabled: bool,
    pub dwords: [u32; 2],
}

impl Usb4PathHopEntry {
    pub const fn encode(
        in_hop_id: u16,
        out_adapter: u8,
        out_hop_id: u16,
        credits: u8,
        enabled: bool,
    ) -> Self {
        // PATH_CS_0: Valid(31), IngressCredits[30:24], OutAdapter[16:11], OutHopID[10:0]
        let dw0 = (if enabled { 1u32 << 31 } else { 0 })
            | (((credits as u32) & 0x7F) << 24)
            | (((out_adapter as u32) & 0x3F) << 11)
            | ((out_hop_id as u32) & 0x7FF);
        // PATH_CS_1: FlowControl Enable (bits 29:28 = 0b11), Priority = 3 (bits 22:20)
        let dw1 = (0b11u32 << 28) | (3u32 << 20);
        Self {
            in_hop_id,
            out_hop_id,
            out_adapter,
            credits,
            enabled,
            dwords: [dw0, dw1],
        }
    }
}

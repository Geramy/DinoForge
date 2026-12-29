//! AMD RDNA 3.5 / RDNA 4 & CDNA Queue, Packet, MQD & Interrupt Codec (`#![no_std]`).
//!
//! Provides bit-exact hardware packet structures and encoders/decoders for:
//! - **HSA AQL 64-byte Kernel Dispatch Packets** (`HsaAqlDispatchPacket`)
//! - **MES (Micro Engine Scheduler) v11/v12 256-byte (64-dword) `ADD_QUEUE` packets** (`MesAddQueuePacket`)
//! - **Real Compute MQDs (`V11ComputeMqd` for GFX11/GFX12 & `Gfx9ComputeMqd` for CDNA 1–4)**
//! - **SDMA v6/v7 DMA engine packets** (`COPY_LINEAR`, `FENCE`, `CONST_FILL`)
//! - **IH (Interrupt Handler) v6/v7 32-byte IV entries** (`IhIvEntry::decode`)


mod aql;
mod mqd;
pub use aql::*;
pub use mqd::*;

use kernel_hal::HalError;

pub const SDMA_OP_NOP: u32 = 0;
pub const SDMA_OP_COPY: u32 = 1;
pub const SDMA_SUBOP_COPY_LINEAR: u32 = 0;
pub const SDMA_OP_FENCE: u32 = 5;
pub const SDMA_OP_TRAP: u32 = 6;
pub const SDMA_OP_CONST_FILL: u32 = 11;

/// Maximum single SDMA v6/v7 linear transfer byte count (2^30 bytes; encoded as `count - 1`).
pub const SDMA_MAX_COPY_BYTES: u32 = 1 << 30;

/// Encodes an SDMA v6/v7 7-dword `COPY_LINEAR` packet.
///
/// On SDMA v6/v7, `DW1` encodes `byte_count - 1` in bits `[29:0]`.
pub fn encode_sdma_copy_linear(
    src_addr: u64,
    dst_addr: u64,
    byte_count: u32,
) -> Result<[u32; 7], HalError> {
    if byte_count == 0 || byte_count > SDMA_MAX_COPY_BYTES {
        return Err(HalError::InvalidAlignment);
    }
    let header = (SDMA_OP_COPY & 0xFF) | ((SDMA_SUBOP_COPY_LINEAR & 0xFF) << 8);
    Ok([
        header,
        (byte_count - 1) & 0x3FFF_FFFF,
        0, // parameter (linear, default MTYPE)
        src_addr as u32,
        (src_addr >> 32) as u32,
        dst_addr as u32,
        (dst_addr >> 32) as u32,
    ])
}

/// Encodes an SDMA v6/v7 4-dword `FENCE` packet.
#[inline]
pub const fn encode_sdma_fence(fence_addr: u64, fence_value: u32, mtype_uc: bool) -> [u32; 4] {
    let mtype_bits = if mtype_uc { 3u32 << 20 } else { 0u32 };
    let header = (SDMA_OP_FENCE & 0xFF) | mtype_bits;
    [
        header,
        fence_addr as u32,
        (fence_addr >> 32) as u32,
        fence_value,
    ]
}

/// Encodes an SDMA v6/v7 5-dword `CONST_FILL` packet (32-bit dword fill pattern).
///
/// `byte_count` must be non-zero, 4-byte aligned, and `<= SDMA_MAX_COPY_BYTES`.
pub fn encode_sdma_const_fill(
    dst_addr: u64,
    fill_value: u32,
    byte_count: u32,
) -> Result<[u32; 5], HalError> {
    if byte_count == 0 || (byte_count & 3) != 0 || byte_count > SDMA_MAX_COPY_BYTES {
        return Err(HalError::InvalidAlignment);
    }
    // Bits [31:30] = fillsize (`2` = 32-bit dword fill).
    let header = (SDMA_OP_CONST_FILL & 0xFF) | (2u32 << 30);
    Ok([
        header,
        dst_addr as u32,
        (dst_addr >> 32) as u32,
        fill_value,
        (byte_count - 1) & 0x3FFF_FFFF,
    ])
}

// ---------------------------------------------------------------------------
// 4. Real IH (Interrupt Handler) v6/v7 32-byte IV Entry Decoder
// ---------------------------------------------------------------------------

/// Hardware IH source IDs (`ivsrcid` for GFX11/GFX12).
pub const IV_SRCID_GFX_EOP: u8 = 181;
pub const IV_SRCID_SDMA_TRAP: u8 = 224;

/// Common IH client IDs (`soc15_ih_clientid.h`).
pub const IV_CLIENTID_SDMA0: u8 = 0x10;
pub const IV_CLIENTID_GRBM_CP: u8 = 0x14;

/// Decoded 32-byte (8-dword) AMD IH v6/v7 Interrupt Vector entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IhIvEntry {
    pub client_id: u8,
    pub src_id: u8,
    pub ring_id: u8,
    pub vmid: u8,
    pub vmid_src: bool,
    pub timestamp: u64,
    pub timestamp_src: bool,
    pub pasid: u16,
    pub node_id: u8,
    pub src_data: [u32; 4],
}

impl IhIvEntry {
    /// Decodes an 8-dword (32-byte) raw hardware IH ring entry.
    #[inline]
    pub const fn decode(raw: &[u32; 8]) -> Self {
        let dw0 = raw[0];
        let dw1 = raw[1];
        let dw2 = raw[2];
        let dw3 = raw[3];

        Self {
            client_id: (dw0 & 0xFF) as u8,
            src_id: ((dw0 >> 8) & 0xFF) as u8,
            ring_id: ((dw0 >> 16) & 0xFF) as u8,
            vmid: ((dw0 >> 24) & 0x0F) as u8,
            vmid_src: (dw0 & (1 << 31)) != 0,
            timestamp: (dw1 as u64) | (((dw2 & 0xFFFF) as u64) << 32),
            timestamp_src: (dw2 & (1 << 31)) != 0,
            pasid: (dw3 & 0xFFFF) as u16,
            node_id: ((dw3 >> 16) & 0xFF) as u8,
            src_data: [raw[4], raw[5], raw[6], raw[7]],
        }
    }

    /// Decodes a 32-byte little-endian byte slice directly from an IH ring buffer.
    pub fn decode_bytes(bytes: &[u8; 32]) -> Self {
        let mut dwords = [0u32; 8];
        for (i, slot) in dwords.iter_mut().enumerate() {
            let off = i * 4;
            *slot = u32::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
            ]);
        }
        Self::decode(&dwords)
    }

    /// Encodes this IV entry back into 8 hardware dwords (32 bytes).
    #[inline]
    pub const fn encode(&self) -> [u32; 8] {
        let dw0 = (self.client_id as u32)
            | ((self.src_id as u32) << 8)
            | ((self.ring_id as u32) << 16)
            | (((self.vmid & 0x0F) as u32) << 24)
            | ((self.vmid_src as u32) << 31);
        let dw1 = self.timestamp as u32;
        let dw2 = (((self.timestamp >> 32) & 0xFFFF) as u32) | ((self.timestamp_src as u32) << 31);
        let dw3 = (self.pasid as u32) | ((self.node_id as u32) << 16);
        [
            dw0,
            dw1,
            dw2,
            dw3,
            self.src_data[0],
            self.src_data[1],
            self.src_data[2],
            self.src_data[3],
        ]
    }

    #[inline]
    pub const fn is_gfx_eop(&self) -> bool {
        self.src_id == IV_SRCID_GFX_EOP
    }

    #[inline]
    pub const fn is_sdma_trap(&self) -> bool {
        self.src_id == IV_SRCID_SDMA_TRAP
    }
}

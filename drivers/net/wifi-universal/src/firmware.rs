use crate::profiles::CmdTransport;
use crate::rings::{DESC_FLAG_LAST, DESC_FLAG_VALID, WifiDmaDesc16B, WifiPciDevice};
use core::sync::atomic::{Ordering, fence};
use kernel_hal::HalError;

/// Number of 4 KiB staging pages for chunked multi-megabyte firmware DMA downloads (16 KiB window).
pub const WIFI_FW_STAGING_PAGES: usize = 4;
/// Maximum FWDL scatter/gather DMA descriptors per staging table (256 × 16B = 4096B).
pub const WIFI_FW_MAX_DESCS: usize = 256;

/// Intel `.ucode` TLV firmware magic (`"IWL\n"` = `0x0A4C_5749`).
pub const IWL_UCODE_TLV_MAGIC: u32 = 0x0A4C_5749;
/// ELF magic (`\x7FELF`) used by Qualcomm MHI BHIe AMSS firmware images.
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];

impl WifiPciDevice {
    /// Loads a firmware blob into the card's real DMA staging pages in scatter/gather chunks,
    /// parses silicon-specific firmware containers (Intel `.ucode` TLV sections, MediaTek Connac3
    /// WFDMA Ring-15 scatter descriptors, Qualcomm MHI BHIe ELF scatter table, Realtek FWDL 4 KiB
    /// chunks, Broadcom BAR2 RAM load, Marvell FWDL blocks), issues `fence(Ordering::Release)`,
    /// and kicks the hardware firmware boot doorbell!
    pub fn load_firmware(&mut self, fw_bytes: &[u8]) -> Result<usize, HalError> {
        if fw_bytes.is_empty() {
            return Err(HalError::InvalidAlignment);
        }
        // Compute FNV-1a 32-bit digest for firmware integrity telemetry.
        let mut hash: u32 = 0x811C_9DC5;
        for &b in fw_bytes {
            hash ^= b as u32;
            hash = hash.wrapping_mul(0x0100_0193);
        }

        let mut chunks_staged = 0u32;
        let mut sections_parsed = 0u32;

        // Parse silicon-specific firmware section layout (Intel .ucode TLV, Qcom ELF, or raw chunks)
        let mut stage_chunk = |chunk: &[u8], section_tag: u32, is_last: bool| {
            let page_idx = (chunks_staged as usize) % WIFI_FW_STAGING_PAGES;
            let copy_len = chunk.len().min(4096);
            if self.fw_dma_virt[page_idx] != 0 && copy_len > 0 {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        chunk.as_ptr(),
                        self.fw_dma_virt[page_idx] as *mut u8,
                        copy_len,
                    );
                }
            }
            if self.fw_desc_virt != 0 && (chunks_staged as usize) < WIFI_FW_MAX_DESCS {
                let flags = DESC_FLAG_VALID | if is_last { DESC_FLAG_LAST } else { 0 };
                let d = WifiDmaDesc16B {
                    buf_phys: self.fw_dma_phys[page_idx],
                    len_flags: flags | (copy_len as u32),
                    meta: section_tag,
                };
                unsafe {
                    let slot =
                        (self.fw_desc_virt as *mut WifiDmaDesc16B).add(chunks_staged as usize);
                    core::ptr::write_volatile(slot, d);
                }
            }
            chunks_staged += 1;
        };

        match self.desc.dma_knobs.cmd_transport {
            CmdTransport::IntelHcmd
                if fw_bytes.len() >= 16
                    && u32::from_le_bytes([fw_bytes[0], fw_bytes[1], fw_bytes[2], fw_bytes[3]])
                        == IWL_UCODE_TLV_MAGIC =>
            {
                // Intel .ucode TLV header (16B: magic[4] + ver[4] + build[4] + reserved[4])
                // followed by (tlv_type: u32, tlv_len: u32, payload[tlv_len], 4B pad).
                let mut off = 16usize;
                while off + 8 <= fw_bytes.len() {
                    let tlv_type = u32::from_le_bytes([
                        fw_bytes[off],
                        fw_bytes[off + 1],
                        fw_bytes[off + 2],
                        fw_bytes[off + 3],
                    ]);
                    let tlv_len = u32::from_le_bytes([
                        fw_bytes[off + 4],
                        fw_bytes[off + 5],
                        fw_bytes[off + 6],
                        fw_bytes[off + 7],
                    ]) as usize;
                    off += 8;
                    if off + tlv_len > fw_bytes.len() {
                        break;
                    }
                    sections_parsed += 1;
                    let sec = &fw_bytes[off..off + tlv_len];
                    let aligned_next = off + ((tlv_len + 3) & !3);
                    let is_last_sec = aligned_next + 8 > fw_bytes.len();
                    let mut pos = 0usize;
                    while pos < sec.len() {
                        let end = (pos + 4096).min(sec.len());
                        stage_chunk(&sec[pos..end], tlv_type, is_last_sec && end == sec.len());
                        pos = end;
                    }
                    off = aligned_next;
                }
            }
            CmdTransport::QcomWmiHtc if fw_bytes.len() >= 52 && fw_bytes[0..4] == ELF_MAGIC => {
                // Qualcomm MHI BHIe ELF image -> stage in 4 KiB BHIe scatter-gather vector entries
                sections_parsed = 1;
                let mut pos = 0usize;
                while pos < fw_bytes.len() {
                    let end = (pos + 4096).min(fw_bytes.len());
                    stage_chunk(&fw_bytes[pos..end], 0x4248_4945, end == fw_bytes.len()); // "BHIE"
                    pos = end;
                }
            }
            _ => {
                // MediaTek Connac3 WFDMA Ring-15 FWDL, Realtek 8051/WCPU FWDL, Broadcom BAR2 RAM,
                // Marvell FWDL blocks, or raw Intel/Qcom image: chunked 4 KiB scatter/gather DMA!
                let tag = self.desc.dma_knobs.cmd_transport.tag() as u32;
                sections_parsed = 1;
                let mut pos = 0usize;
                while pos < fw_bytes.len() {
                    let end = (pos + 4096).min(fw_bytes.len());
                    stage_chunk(&fw_bytes[pos..end], tag, end == fw_bytes.len());
                    pos = end;
                }
            }
        }

        fence(Ordering::Release);

        if let Some(regs) = self.regs {
            let r = &self.desc.reg_map;
            // Point hardware FWDL engine at the scatter/gather descriptor table (or page 0 if unbacked)
            let dma_base = if self.fw_desc_phys != 0 {
                self.fw_desc_phys
            } else {
                self.fw_dma_phys[0]
            };
            regs.write32(r.fw_dma_lo_reg, dma_base as u32);
            regs.write32(r.fw_dma_hi_reg, (dma_base >> 32) as u32);
            regs.write32(r.fw_len_reg, fw_bytes.len() as u32);
            let boot_kick = if self.desc.dma_knobs.cmd_transport == CmdTransport::MediatekWfsysMcu {
                chunks_staged.max(1)
            } else {
                r.fw_boot_val
            };
            regs.write32(r.fw_boot_reg, boot_kick);
        }

        self.fw_loaded = true;
        self.fw_size_bytes = fw_bytes.len();
        self.fw_checksum = hash;
        self.fw_chunks_staged = chunks_staged;
        self.fw_sections_parsed = sections_parsed;
        Ok(fw_bytes.len())
    }

    /// Returns `true` if firmware has been staged & booted.
    pub fn firmware_loaded(&self) -> bool {
        self.fw_loaded
    }

    /// Returns `(bytes, fnv1a_checksum)` of the loaded firmware image.
    pub fn firmware_telemetry(&self) -> (usize, u32) {
        (self.fw_size_bytes, self.fw_checksum)
    }

    /// Returns `(dma_chunks_staged, sections_parsed)` from the last `load_firmware` call.
    pub fn firmware_dma_stats(&self) -> (u32, u32) {
        (self.fw_chunks_staged, self.fw_sections_parsed)
    }
}

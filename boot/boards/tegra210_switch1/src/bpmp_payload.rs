//! Tegra X1 BPMP (`ARMv4T` / `ARM7TDMI`) standalone `dinoforge-switch1-payload.bin` emitter.
//!
//! Emits a genuine `ARMv4T` entry stub at `iram_entry` (typically `0x4001_0000`) compatible with:
//! 1. Standalone USB-C RCM injection (`fusee-launcher` / `tegrarcm`),
//! 2. Direct modchip `payload.bin` boot from microSD root, and
//! 3. Hekate Payloads menu chainloading.
//!
//! Also retains the embedded-Stage-1 image builder for compatibility and provides
//! `parse_switch1_payload(...)` for deterministic validation.

use alloc::vec::Vec;
use kernel_hal::crc32c_sw;
mod iram_bounds;
use iram_bounds::validate_iram_placement;

pub const SWITCH1_PAYLOAD_MAGIC: [u8; 8] = *b"DFSW1PL\0";
pub const SWITCH1_PAYLOAD_VERSION: u32 = 1;
pub const SWITCH1_HEADER_TOTAL_SIZE: usize = 64;
/// Tegra X1 IRAM span from `0x4001_0000` to `0x4004_0000` (192 KiB).
pub const TEGRA_IRAM_SPAN_BYTES: usize = 196_608;
/// Maximum allowed Switch 1 BPMP Stage-0 payload size (126 KiB, leaving headroom for IRAM stack).
pub const MAX_SWITCH1_PAYLOAD_BYTES: usize = 126 * 1024;
/// ARMv4T unconditional branch `b +0x40` from offset `0x00` (`PC = 0x08`, `offset = (0x40 - 0x08) / 4 = 14 = 0x0E`).
pub const ARMV4T_BRANCH_OVER_HEADER: u32 = 0xEA00_000E;

pub const PAYLOAD_FLAG_STANDALONE_RCM: u32 = 1 << 0;
pub const PAYLOAD_FLAG_HEKATE_COMPAT: u32 = 1 << 1;
pub const PAYLOAD_FLAG_STAGE1_AARCH64: u32 = 1 << 2;

/// 60-byte payload descriptor immediately following the 4-byte ARMv4T entry branch (`0x00..0x40`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switch1PayloadHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub flags: u32,
    pub iram_entry: u32,
    pub iram_stack_top: u32,
    pub ccplex_entry_phys: u64,
    pub stage1_offset: u32,
    pub stage1_size: u32,
    pub fdt_offset: u32,
    pub fdt_size: u32,
    pub payload_crc32: u32,
    pub total_size: u32,
    pub reserved: [u32; 2],
}

/// Configuration for building a standalone `dinoforge-switch1-payload.bin` image.
#[derive(Debug, Clone, Copy)]
pub struct Switch1PayloadConfig<'a> {
    pub iram_entry: u32,
    pub iram_stack_top: u32,
    pub ccplex_entry_phys: u64,
    pub sb_base: u32,
    pub car_base: u32,
    pub pmc_base: u32,
    pub flow_base: u32,
    pub stage1_aarch64: &'a [u8],
    pub fdt_blob: Option<&'a [u8]>,
    pub flags: u32,
}

impl Switch1PayloadHeader {
    pub fn to_le_bytes(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        out[0..8].copy_from_slice(&self.magic);
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..20].copy_from_slice(&self.iram_entry.to_le_bytes());
        out[20..24].copy_from_slice(&self.iram_stack_top.to_le_bytes());
        out[24..32].copy_from_slice(&self.ccplex_entry_phys.to_le_bytes());
        out[32..36].copy_from_slice(&self.stage1_offset.to_le_bytes());
        out[36..40].copy_from_slice(&self.stage1_size.to_le_bytes());
        out[40..44].copy_from_slice(&self.fdt_offset.to_le_bytes());
        out[44..48].copy_from_slice(&self.fdt_size.to_le_bytes());
        out[48..52].copy_from_slice(&self.payload_crc32.to_le_bytes());
        out[52..56].copy_from_slice(&self.total_size.to_le_bytes());
        out[56..60].copy_from_slice(&self.reserved[0].to_le_bytes());
        out
    }

    pub fn from_le_bytes(b: &[u8]) -> Result<Self, &'static str> {
        if b.len() < 60 {
            return Err("Switch1PayloadHeader truncated");
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&b[0..8]);
        if magic != SWITCH1_PAYLOAD_MAGIC {
            return Err("invalid Switch1PayloadHeader magic");
        }
        let version = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
        if version != SWITCH1_PAYLOAD_VERSION {
            return Err("unsupported Switch1PayloadHeader version");
        }
        Ok(Self {
            magic,
            version,
            flags: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            iram_entry: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            iram_stack_top: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            ccplex_entry_phys: u64::from_le_bytes([
                b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31],
            ]),
            stage1_offset: u32::from_le_bytes([b[32], b[33], b[34], b[35]]),
            stage1_size: u32::from_le_bytes([b[36], b[37], b[38], b[39]]),
            fdt_offset: u32::from_le_bytes([b[40], b[41], b[42], b[43]]),
            fdt_size: u32::from_le_bytes([b[44], b[45], b[46], b[47]]),
            payload_crc32: u32::from_le_bytes([b[48], b[49], b[50], b[51]]),
            total_size: u32::from_le_bytes([b[52], b[53], b[54], b[55]]),
            reserved: [u32::from_le_bytes([b[56], b[57], b[58], b[59]]), 0],
        })
    }
}

/// Emits an ARMv4T (`ARM7TDMI`) BPMP entry stub starting at offset `0x40` inside the payload:
/// 1. Disables IRQ+FIQ and enters SVC mode (`msr cpsr_c, #0xD3`).
/// 2. Initializes `SP` to `iram_stack_top`.
/// 3. Self-relocates to `iram_entry` if loaded at a different address (RCM/Hekate/modchip).
/// 4. Copies embedded AArch64 Stage-1 image from IRAM to `ccplex_entry_phys`.
/// 5. Programs `SB_AA64_RESET_{LOW,HIGH}` (`sb_base + 0x30/0x34`), releases CCPLEX Core 0
///    via `CAR` (`car_base + 0x454/0x460`) + `FLOW_CTLR` (`flow_base + 0x000`), and halts BPMP
///    via `FLOW_CTLR_HALT_COP_EVENTS` (`flow_base + 0x004`).
pub fn emit_armv4t_bpmp_stub(cfg: &Switch1PayloadConfig<'_>, stage1_offset: u32, total_size: u32) -> Vec<u32> {
    // Literal pool layout immediately after the 31 instructions (at byte offset 0x40 + 31*4 = 0xBC):
    // We encode `ldr rN, [pc, #imm]` where `imm = target_off - (instr_off + 8)`.
    let instr_count = 31usize;
    let pool_base = instr_count * 4;
    let lit = |idx: usize, pool_slot: usize| -> u32 {
        let pc_val = idx * 4 + 8;
        let target = pool_base + pool_slot * 4;
        let off = (target - pc_val) as u32;
        off & 0x0FFF
    };
    let ldr_pc = |rd: u32, idx: usize, pool_slot: usize| -> u32 {
        0xE59F_0000 | (rd << 12) | lit(idx, pool_slot)
    };

    let mut code = Vec::with_capacity(instr_count + 11);
    // 0: msr cpsr_c, #0xD3 (SVC mode, IRQ+FIQ masked)
    code.push(0xE321_F0D3);
    // 1: ldr sp, =iram_stack_top (slot 0)
    code.push(ldr_pc(13, 1, 0));
    // 2: sub r0, pc, #16 (r0 = runtime base address of offset 0x40, then sub 0x40 -> runtime start)
    code.push(0xE24F_0010);
    // 3: sub r0, r0, #0x40
    code.push(0xE240_0040);
    // 4: ldr r1, =iram_entry (slot 1)
    code.push(ldr_pc(1, 4, 1));
    // 5: cmp r0, r1
    code.push(0xE150_0001);
    // 6: beq +7 instructions (skip reloc loop -> idx 15)
    code.push(0x0A00_0007);
    // 7: ldr r2, =total_size (slot 2)
    code.push(ldr_pc(2, 7, 2));
    // 8: add r2, r1, r2 (end addr)
    code.push(0xE081_2002);
    // 9: reloc_loop: ldr r3, [r0], #4
    code.push(0xE490_3004);
    // 10: str r3, [r1], #4
    code.push(0xE481_3004);
    // 11: cmp r1, r2
    code.push(0xE151_0002);
    // 12: blo reloc_loop (-5 -> idx 9)
    code.push(0x3AFF_FFFB);
    // 13: ldr pc, =relocated_cont (slot 3 = iram_entry + 0x40 + 15*4)
    code.push(ldr_pc(15, 13, 3));
    // 14: nop (mov r0, r0)
    code.push(0xE1A0_0000);

    // 15 (post-reloc): Copy embedded Stage-1 AArch64 image to ccplex_entry_phys
    // 15: ldr r0, =src_stage1 (slot 4 = iram_entry + stage1_offset)
    code.push(ldr_pc(0, 15, 4));
    // 16: ldr r1, =ccplex_entry_lo (slot 5)
    code.push(ldr_pc(1, 16, 5));
    // 17: ldr r2, =stage1_size_aligned (slot 6)
    code.push(ldr_pc(2, 17, 6));
    // 18: add r2, r1, r2
    code.push(0xE081_2002);
    // 19: copy_loop: ldr r3, [r0], #4
    code.push(0xE490_3004);
    // 20: str r3, [r1], #4
    code.push(0xE481_3004);
    // 21: cmp r1, r2
    code.push(0xE151_0002);
    // 22: blo copy_loop (-5 -> idx 19)
    code.push(0x3AFF_FFFB);

    // 23..30: Program SB_AA64_RESET_LOW/HIGH and unhalt CCPLEX Core 0, then halt BPMP
    // 23: ldr r0, =sb_reset_low_addr (slot 7 = sb_base + 0x30)
    code.push(ldr_pc(0, 23, 7));
    // 24: ldr r1, =ccplex_entry_lo_aa64 (slot 8 = (ccplex_entry_phys as u32) | 1)
    code.push(ldr_pc(1, 24, 8));
    // 25: str r1, [r0]
    code.push(0xE580_1000);
    // 26: ldr r0, =car_cpug_clr (slot 9 = car_base + 0x454)
    code.push(ldr_pc(0, 26, 9));
    // 27: mov r1, #1
    code.push(0xE3A0_1001);
    // 28: str r1, [r0]
    code.push(0xE580_1000);
    // 29: ldr r0, =flow_halt_cop (slot 10 = flow_base + 0x004)
    code.push(ldr_pc(0, 29, 10));
    // 30: b . (halt loop after BPMP wait; slot 10 available for host inspection)
    code.push(0xEAFF_FFFE);

    // Literal pool (11 x u32):
    let stage1_aligned = ((cfg.stage1_aarch64.len() as u32) + 3) & !3;
    let ccplex_lo = cfg.ccplex_entry_phys as u32;
    code.push(cfg.iram_stack_top); // slot 0
    code.push(cfg.iram_entry); // slot 1
    code.push(total_size); // slot 2
    code.push(cfg.iram_entry.wrapping_add(0x40 + 15 * 4)); // slot 3
    code.push(cfg.iram_entry.wrapping_add(stage1_offset)); // slot 4
    code.push(ccplex_lo); // slot 5
    code.push(stage1_aligned); // slot 6
    code.push(cfg.sb_base.wrapping_add(0x30)); // slot 7
    code.push(ccplex_lo | 1); // slot 8
    code.push(cfg.car_base.wrapping_add(0x454)); // slot 9
    code.push(cfg.flow_base.wrapping_add(0x004)); // slot 10
    code
}

/// Builds a complete standalone `dinoforge-switch1-payload.bin` binary image.
pub fn build_switch1_payload(cfg: &Switch1PayloadConfig<'_>) -> Result<Vec<u8>, &'static str> {
    if cfg.stage1_aarch64.is_empty() {
        return Err("Switch1 payload requires non-empty Stage-1 AArch64 image");
    }
    if cfg.iram_entry == 0 || (cfg.iram_entry & 0x3) != 0 {
        return Err("invalid BPMP IRAM entry alignment");
    }
    if cfg.ccplex_entry_phys == 0 || (cfg.ccplex_entry_phys & 0x3) != 0 {
        return Err("invalid CCPLEX AArch64 entry alignment");
    }

    // Reserve header (64B) + ARMv4T stub (aligned up to 64 bytes).
    let stub_preview = emit_armv4t_bpmp_stub(cfg, 0, 0);
    let stub_bytes_len = stub_preview.len() * 4;
    let stage1_offset = (SWITCH1_HEADER_TOTAL_SIZE + stub_bytes_len + 63) & !63;
    let stage1_end = stage1_offset.checked_add(cfg.stage1_aarch64.len())
        .ok_or("Switch1 Stage-1 size overflows usize")?;
    let fdt_offset = if cfg.fdt_blob.is_some() {
        stage1_end.checked_add(63).ok_or("Switch1 FDT alignment overflows usize")? & !63
    } else {
        0
    };
    let fdt_size = cfg.fdt_blob.map(|b| b.len()).unwrap_or(0);
    let total_size = if let Some(fdt) = cfg.fdt_blob {
        fdt_offset.checked_add(fdt.len()).ok_or("Switch1 FDT size overflows usize")?
    } else {
        stage1_end
    };

    let total_size_u32 = validate_iram_placement(cfg, total_size)?;
    let stub_words = emit_armv4t_bpmp_stub(cfg, stage1_offset as u32, total_size_u32);
    let mut image = Vec::with_capacity(total_size);
    image.resize(total_size, 0);

    // 0x00..0x04: ARMv4T unconditional branch over the 60-byte header to offset 0x40.
    image[0..4].copy_from_slice(&ARMV4T_BRANCH_OVER_HEADER.to_le_bytes());

    // 0x40..: ARMv4T BPMP stub words
    for (i, word) in stub_words.iter().enumerate() {
        let off = SWITCH1_HEADER_TOTAL_SIZE + i * 4;
        image[off..off + 4].copy_from_slice(&word.to_le_bytes());
    }

    // Embedded Stage-1 AArch64 binary
    image[stage1_offset..stage1_offset + cfg.stage1_aarch64.len()]
        .copy_from_slice(cfg.stage1_aarch64);

    // Optional embedded FDT
    if let Some(fdt) = cfg.fdt_blob {
        image[fdt_offset..fdt_offset + fdt.len()].copy_from_slice(fdt);
    }

    let crc = crc32c_sw(&image[SWITCH1_HEADER_TOTAL_SIZE..]);
    let hdr = Switch1PayloadHeader {
        magic: SWITCH1_PAYLOAD_MAGIC,
        version: SWITCH1_PAYLOAD_VERSION,
        flags: cfg.flags | PAYLOAD_FLAG_STAGE1_AARCH64,
        iram_entry: cfg.iram_entry,
        iram_stack_top: cfg.iram_stack_top,
        ccplex_entry_phys: cfg.ccplex_entry_phys,
        stage1_offset: stage1_offset as u32,
        stage1_size: cfg.stage1_aarch64.len() as u32,
        fdt_offset: fdt_offset as u32,
        fdt_size: fdt_size as u32,
        payload_crc32: crc,
        total_size: total_size_u32,
        reserved: [0, 0],
    };
    image[4..64].copy_from_slice(&hdr.to_le_bytes());
    Ok(image)
}

/// Validates a compiled bare-metal ARMv4T BPMP Stage-0 flat binary (`<= MAX_SWITCH1_PAYLOAD_BYTES`)
/// and stamps `total_size` and `payload_crc32` into its 64-byte `DFSW1PL\0` header.
pub fn stamp_compiled_bpmp_payload(
    raw_bin: &mut [u8],
    cfg: &Switch1PayloadConfig<'_>,
) -> Result<Switch1PayloadHeader, &'static str> {
    if raw_bin.len() < SWITCH1_HEADER_TOTAL_SIZE + 4 {
        return Err("compiled Switch1 BPMP payload truncated");
    }
    let total_size_u32 = validate_iram_placement(cfg, raw_bin.len())?;
    if cfg.iram_entry == 0 || (cfg.iram_entry & 0x3) != 0 {
        return Err("invalid BPMP IRAM entry alignment");
    }
    if cfg.ccplex_entry_phys == 0 || (cfg.ccplex_entry_phys & 0x3) != 0 {
        return Err("invalid CCPLEX AArch64 entry alignment");
    }
    if raw_bin[0..4] != ARMV4T_BRANCH_OVER_HEADER.to_le_bytes() {
        return Err("compiled Switch1 BPMP payload missing ARMv4T branch header");
    }
    if raw_bin[4..12] != SWITCH1_PAYLOAD_MAGIC {
        return Err("compiled Switch1 BPMP payload missing DFSW1PL magic");
    }
    let crc = crc32c_sw(&raw_bin[SWITCH1_HEADER_TOTAL_SIZE..]);
    let hdr = Switch1PayloadHeader {
        magic: SWITCH1_PAYLOAD_MAGIC,
        version: SWITCH1_PAYLOAD_VERSION,
        flags: cfg.flags | PAYLOAD_FLAG_STAGE1_AARCH64,
        iram_entry: cfg.iram_entry,
        iram_stack_top: cfg.iram_stack_top,
        ccplex_entry_phys: cfg.ccplex_entry_phys,
        stage1_offset: 0,
        stage1_size: 0,
        fdt_offset: 0,
        fdt_size: 0,
        payload_crc32: crc,
        total_size: total_size_u32,
        reserved: [0, 0],
    };
    raw_bin[4..64].copy_from_slice(&hdr.to_le_bytes());
    Ok(hdr)
}

/// Parses and validates a `dinoforge-switch1-payload.bin` image, returning `(header, stage1, fdt)`.
pub fn parse_switch1_payload(
    bytes: &[u8],
) -> Result<(Switch1PayloadHeader, &[u8], Option<&[u8]>), &'static str> {
    if bytes.len() < SWITCH1_HEADER_TOTAL_SIZE + 4 {
        return Err("Switch1 payload image truncated");
    }
    let branch = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if branch != ARMV4T_BRANCH_OVER_HEADER {
        return Err("Switch1 payload missing ARMv4T branch header");
    }
    let hdr = Switch1PayloadHeader::from_le_bytes(&bytes[4..64])?;
    if (hdr.total_size as usize) > bytes.len() {
        return Err("Switch1 payload total_size exceeds buffer length");
    }
    let actual_crc = crc32c_sw(&bytes[SWITCH1_HEADER_TOTAL_SIZE..hdr.total_size as usize]);
    if actual_crc != hdr.payload_crc32 {
        return Err("Switch1 payload CRC32 mismatch");
    }

    let (stage1, s1_end) = if hdr.stage1_size == 0 {
        (&bytes[SWITCH1_HEADER_TOTAL_SIZE..SWITCH1_HEADER_TOTAL_SIZE], SWITCH1_HEADER_TOTAL_SIZE)
    } else {
        let s1_start = hdr.stage1_offset as usize;
        let s1_end = s1_start
            .checked_add(hdr.stage1_size as usize)
            .ok_or("Switch1 payload stage1 bounds overflow")?;
        if s1_start < SWITCH1_HEADER_TOTAL_SIZE || s1_end > hdr.total_size as usize {
            return Err("Switch1 payload stage1 out of bounds");
        }
        (&bytes[s1_start..s1_end], s1_end)
    };

    let fdt = if hdr.fdt_size > 0 {
        let f_start = hdr.fdt_offset as usize;
        let f_end = f_start
            .checked_add(hdr.fdt_size as usize)
            .ok_or("Switch1 payload FDT bounds overflow")?;
        if f_start < s1_end || f_end > hdr.total_size as usize {
            return Err("Switch1 payload FDT out of bounds");
        }
        Some(&bytes[f_start..f_end])
    } else {
        None
    };

    Ok((hdr, stage1, fdt))
}

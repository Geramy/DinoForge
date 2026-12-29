//! Real AMDGCN `.hsaco` ELF64 Code-Object Parser & GFX11/GFX9 Bytecode Interpreter (`#![no_std]`).
//!
//! Parses standard `EM_AMDGPU` (`0x00E0`) ELF64 `.hsaco` objects (`.text` instructions,
//! `.rodata` `amdhsa_kernel_descriptor_t`, `.note` `NT_AMDGPU_METADATA`) and executes
//! real GFX11 (RDNA 3 / 3.5) and GFX9 (CDNA) scalar/vector/global memory instructions:
//! - `s_load_b32` / `s_load_b64` / `s_load_b128` (SMEM)
//! - `v_mov_b32` (VOP1)
//! - `v_lshlrev_b32`, `v_add_nc_u32`, `v_add_f32`, `v_mul_f32`, `v_fmac_f32` (VOP2)
//! - `v_fma_f32`, `v_add_nc_u32`, `v_lshlrev_b32`, `v_mul_lo_u32` (VOP3)
//! - `global_load_b32`, `global_store_b32` (FLAT/GLOBAL)
//! - `s_nop`, `s_waitcnt`, `s_endpgm` (SOPP)


mod hsaco;
pub use hsaco::*;


/// Memory bridge trait used by the AMDGCN interpreter to read/write GPUVM VMO memory.
pub trait GpuMemBus {
    fn read_u32(&self, iova: u64) -> Option<u32>;
    fn write_u32(&self, iova: u64, val: u32) -> bool;
}

/// Execution telemetry returned by the AMDGCN GFX11/GFX9 bytecode interpreter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AmdgcnExecStats {
    pub workitems_executed: u32,
    pub instructions_executed: u64,
    pub stores_executed: u64,
    pub hit_endpgm: bool,
}

#[inline]
fn read_src(code: u16, sgpr: &[u32; 64], vgpr: &[u32; 32]) -> u32 {
    match code {
        0..=63 => sgpr[code as usize],
        128 => 0,
        129..=192 => (code - 128) as u32,
        193..=208 => (-(code as i32 - 192)) as u32,
        240 => 0.5f32.to_bits(),
        241 => (-0.5f32).to_bits(),
        242 => 1.0f32.to_bits(),
        243 => (-1.0f32).to_bits(),
        244 => 2.0f32.to_bits(),
        245 => (-2.0f32).to_bits(),
        246 => 4.0f32.to_bits(),
        247 => (-4.0f32).to_bits(),
        256..=287 => vgpr[(code - 256) as usize],
        _ => 0,
    }
}

#[inline]
fn sign_ext_13(v: u32) -> i64 {
    let raw = (v & 0x1FFF) as i32;
    let shifted = (raw << 19) >> 19;
    shifted as i64
}

#[inline]
fn sign_ext_24(v: u32) -> i64 {
    let raw = (v & 0x00FF_FFFF) as i32;
    let shifted = (raw << 8) >> 8;
    shifted as i64
}

/// Executes a real AMDGCN GFX11/GFX9 bytecode stream across `grid_size_x` work-items.
///
/// Standard AMDHSA ABI initialization per work-item `tid in 0..grid_size_x`:
/// - `s[0:1]` = `kernarg_address`
/// - `s[2]`   = `tid / workgroup_size_x` (workgroup_id_x)
/// - `v[0]`   = `tid` (global 1D work-item ID)
pub fn execute_amdgcn_kernel<M: GpuMemBus>(
    code_bytes: &[u8],
    kernarg_address: u64,
    grid_size_x: u32,
    workgroup_size_x: u16,
    mem: &M,
) -> AmdgcnExecStats {
    let num_dwords = code_bytes.len() / 4;
    if num_dwords == 0 || grid_size_x == 0 {
        return AmdgcnExecStats::default();
    }

    let wg_x = (workgroup_size_x as u32).max(1);
    let mut stats = AmdgcnExecStats::default();
    const MAX_AMDGCN_WORKITEMS: u32 = 4096;
    const MAX_DISPATCH_STEPS: u64 = 65_536;
    let capped_grid = grid_size_x.min(MAX_AMDGCN_WORKITEMS);
    let max_steps = 4096usize;

    let fetch_dw = |idx: usize| -> Option<u32> {
        let off = idx.checked_mul(4)?;
        r_u32(code_bytes, off)
    };

    for tid in 0..capped_grid {
        if stats.instructions_executed >= MAX_DISPATCH_STEPS {
            break;
        }
        let mut sgpr = [0u32; 64];
        let mut vgpr = [0u32; 32];
        sgpr[0] = kernarg_address as u32;
        sgpr[1] = (kernarg_address >> 32) as u32;
        sgpr[2] = tid / wg_x;
        vgpr[0] = tid;

        let mut pc = 0usize;
        let mut steps = 0usize;

        while pc < num_dwords && steps < max_steps && stats.instructions_executed < MAX_DISPATCH_STEPS {
            let Some(dw0) = fetch_dw(pc) else {
                break;
            };
            steps += 1;
            stats.instructions_executed = stats.instructions_executed.wrapping_add(1);

            // 1. SOPP (32-bit): bits [31:23] == 0b1011_1111_1
            if (dw0 >> 23) == 0b1011_1111_1 {
                let op = (dw0 >> 16) & 0x7F;
                match op {
                    0x01 | 0x30 => {
                        // GFX9 s_endpgm (0x01) / GFX11 s_endpgm (0x30)
                        stats.hit_endpgm = true;
                        break;
                    }
                    0x00 | 0x09 | 0x0C => {
                        // s_nop / s_waitcnt
                        pc += 1;
                        continue;
                    }
                    0x02 => {
                        // s_branch simm16
                        let rel = (dw0 & 0xFFFF) as i16 as isize;
                        let next = (pc as isize) + 1 + rel;
                        if next < 0 {
                            break;
                        }
                        pc = next as usize;
                        continue;
                    }
                    _ => {
                        pc += 1;
                        continue;
                    }
                }
            }

            // 2. SMEM (64-bit): GFX11 [31:26] == 0b111101 (0xF4..), GFX9 [31:26] == 0b110000 (0xC0..)
            let top6 = dw0 >> 26;
            if top6 == 0b111101 || top6 == 0b110000 {
                let Some(dw1) = fetch_dw(pc + 1) else {
                    break;
                };
                let op = (dw0 >> 18) & 0xFF;
                let sdata = ((dw0 >> 6) & 0x7F) as usize;
                let sbase = ((dw0 & 0x3F) as usize) * 2;
                let off = if top6 == 0b111101 {
                    sign_ext_24(dw1)
                } else {
                    (dw1 & 0x000F_FFFF) as i64
                };

                if sbase + 1 < sgpr.len() {
                    let base_addr = (sgpr[sbase] as u64) | ((sgpr[sbase + 1] as u64) << 32);
                    let addr = (base_addr as i64).wrapping_add(off) as u64;
                    let count = match op {
                        0x00 => 1usize, // s_load_b32 / s_load_dword
                        0x01 => 2usize, // s_load_b64 / s_load_dwordx2
                        0x02 => 4usize, // s_load_b128 / s_load_dwordx4
                        _ => 0usize,
                    };
                    for i in 0..count {
                        if sdata + i < sgpr.len() {
                            if let Some(val) = mem.read_u32(addr.wrapping_add((i * 4) as u64)) {
                                sgpr[sdata + i] = val;
                            }
                        }
                    }
                }
                pc += 2;
                continue;
            }

            // 3. FLAT / GLOBAL (64-bit): [31:26] == 0b110111 (0xDC.. / 0xDD..)
            if top6 == 0b110111 {
                let Some(dw1) = fetch_dw(pc + 1) else {
                    break;
                };
                let op = (dw0 >> 18) & 0x7F;
                let offset = sign_ext_13(dw0);
                let vaddr = (dw1 & 0xFF) as usize;
                let vdata = ((dw1 >> 8) & 0xFF) as usize;
                let saddr = ((dw1 >> 16) & 0x7F) as usize;
                let vdst = ((dw1 >> 24) & 0xFF) as usize;

                let base_addr = if saddr < 0x7C && saddr + 1 < sgpr.len() {
                    let sbase = (sgpr[saddr] as u64) | ((sgpr[saddr + 1] as u64) << 32);
                    let voff = if vaddr < vgpr.len() {
                        vgpr[vaddr] as u64
                    } else {
                        0
                    };
                    sbase.wrapping_add(voff)
                } else if vaddr + 1 < vgpr.len() {
                    (vgpr[vaddr] as u64) | ((vgpr[vaddr + 1] as u64) << 32)
                } else {
                    0
                };
                let ea = (base_addr as i64).wrapping_add(offset) as u64;

                match op {
                    0x14 => {
                        // global_load_b32 / global_load_dword
                        if vdst < vgpr.len() {
                            if let Some(val) = mem.read_u32(ea) {
                                vgpr[vdst] = val;
                            }
                        }
                    }
                    0x1C | 0x1D => {
                        // GFX9 global_store_dword (0x1C) / GFX11 global_store_b32 (0x1D)
                        if vdata < vgpr.len() && mem.write_u32(ea, vgpr[vdata]) {
                            stats.stores_executed = stats.stores_executed.wrapping_add(1);
                        }
                    }
                    _ => {}
                }
                pc += 2;
                continue;
            }

            // 4. VOP3 (64-bit): [31:26] == 0b110101 (0xD4.. / 0xD5.. / 0xD6..)
            if top6 == 0b110101 {
                let Some(dw1) = fetch_dw(pc + 1) else {
                    break;
                };
                let op = (dw0 >> 16) & 0x3FF;
                let vdst = (dw0 & 0xFF) as usize;
                let src0 = (dw1 & 0x1FF) as u16;
                let src1 = ((dw1 >> 9) & 0x1FF) as u16;
                let src2 = ((dw1 >> 18) & 0x1FF) as u16;
                let a = read_src(src0, &sgpr, &vgpr);
                let b = read_src(src1, &sgpr, &vgpr);
                let c = read_src(src2, &sgpr, &vgpr);

                if vdst < vgpr.len() {
                    match op {
                        0x213 | 0x1CB => {
                            // GFX11 (0x213) / GFX9 (0x1CB) v_fma_f32
                            let res = f32::from_bits(a) * f32::from_bits(b) + f32::from_bits(c);
                            vgpr[vdst] = res.to_bits();
                        }
                        0x225 | 0x134 => {
                            // v_add_nc_u32
                            vgpr[vdst] = a.wrapping_add(b);
                        }
                        0x218 | 0x112 => {
                            // v_lshlrev_b32
                            vgpr[vdst] = b << (a & 31);
                        }
                        0x269 | 0x285 => {
                            // v_mul_lo_u32
                            vgpr[vdst] = a.wrapping_mul(b);
                        }
                        _ => {}
                    }
                }
                pc += 2;
                continue;
            }

            // 5. VOP1 (32-bit): [31:25] == 0b0111_111
            if (dw0 >> 25) == 0b0111_111 {
                let op = (dw0 >> 9) & 0xFF;
                let vdst = ((dw0 >> 17) & 0xFF) as usize;
                let src0 = (dw0 & 0x1FF) as u16;
                if op == 0x01 && vdst < vgpr.len() {
                    // v_mov_b32
                    vgpr[vdst] = read_src(src0, &sgpr, &vgpr);
                }
                pc += 1;
                continue;
            }

            // 6. VOP2 (32-bit): bit 31 == 0
            if (dw0 >> 31) == 0 {
                let op = (dw0 >> 25) & 0x3F;
                let vdst = ((dw0 >> 17) & 0xFF) as usize;
                let vsrc1 = ((dw0 >> 9) & 0xFF) as usize;
                let src0 = (dw0 & 0x1FF) as u16;
                let a = read_src(src0, &sgpr, &vgpr);
                let b = if vsrc1 < vgpr.len() { vgpr[vsrc1] } else { 0 };
                if vdst < vgpr.len() {
                    match op {
                        0x18 | 0x12 => {
                            // GFX11 (0x18) / GFX9 (0x12) v_lshlrev_b32
                            vgpr[vdst] = b << (a & 31);
                        }
                        0x25 | 0x34 | 0x19 => {
                            // GFX11 (0x25) / GFX9 (0x34/0x19) v_add_nc_u32
                            vgpr[vdst] = a.wrapping_add(b);
                        }
                        0x03 => {
                            // v_add_f32
                            vgpr[vdst] = (f32::from_bits(a) + f32::from_bits(b)).to_bits();
                        }
                        0x08 => {
                            // v_mul_f32
                            vgpr[vdst] = (f32::from_bits(a) * f32::from_bits(b)).to_bits();
                        }
                        0x2B | 0x3B => {
                            // v_fmac_f32
                            let cur = f32::from_bits(vgpr[vdst]);
                            vgpr[vdst] = (f32::from_bits(a) * f32::from_bits(b) + cur).to_bits();
                        }
                        _ => {}
                    }
                }
                pc += 1;
                continue;
            }

            // Unknown opcode: advance 1 dword safely.
            pc += 1;
        }

        stats.workitems_executed = stats.workitems_executed.wrapping_add(1);
    }

    stats
}

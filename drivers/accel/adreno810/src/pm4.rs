//! Qualcomm Adreno 810 Command Processor (CP) PM4 Type-4 & Type-7 packet encoder
//! and 64-byte-aligned hardware ring buffer manager.

use core::sync::atomic::{Ordering, fence};
use kernel_hal::{HalError, PhysAddr};

/// Default ring buffer capacity in 32-bit dwords (1024 dwords = 4 KiB page, 64B aligned).
pub const PM4_RING_DWORDS: usize = 1024;
/// Hardware alignment requirement for Adreno `CP_RB_BASE` (64 bytes).
pub const PM4_RING_ALIGN_BYTES: u64 = 64;

/// Qualcomm Adreno CP PM4 Type-7 packet opcodes (A6xx/A7xx/A8xx SQE).
pub const CP_NOP: u32 = 0x10;
pub const CP_WAIT_MEM_WRITES: u32 = 0x12;
pub const CP_WAIT_FOR_IDLE: u32 = 0x26;
pub const CP_EXEC_CS: u32 = 0x33;
pub const CP_LOAD_STATE6_FRAG: u32 = 0x34;
pub const CP_LOAD_STATE6_COMPUTE: u32 = 0x34;
pub const CP_LOAD_STATE6: u32 = 0x36;
pub const CP_MEM_WRITE: u32 = 0x3D;
pub const CP_INDIRECT_BUFFER: u32 = 0x3F;
pub const CP_EVENT_WRITE: u32 = 0x46;
pub const CP_SET_MARKER: u32 = 0x65;

/// `CP_EVENT_WRITE` hardware event IDs.
pub const EVENT_CACHE_FLUSH_TS: u32 = 0x04;
pub const EVENT_CS_DONE: u32 = 0x1C;

/// `CP_SET_MARKER` mode selector for compute pipelines.
pub const RM6_COMPUTE: u32 = 0x05;

/// `CP_LOAD_STATE6` state-block & state-type selectors for compute shaders.
pub const SB6_CS_SHADER: u32 = 0x0D;
pub const SB6_CS_TEX: u32 = 0x05;
pub const SB6_CS_IBO: u32 = 0x0F;
pub const ST6_SHADER: u32 = 0x00;
pub const ST6_CONSTANTS: u32 = 0x01;
pub const SS6_INDIRECT: u32 = 0x04;
pub const SS6_DIRECT: u32 = 0x00;

/// Computes Qualcomm Adreno PM4 odd-parity bit for packet header protection.
#[inline]
pub const fn pm4_odd_parity(v: u32) -> u32 {
    (v.count_ones() + 1) & 1
}

/// Encodes a Qualcomm Adreno PM4 Type-4 register-write header.
///
/// Layout:
/// - `bits[31:28]` = `0x4` (Type-4 packet)
/// - `bit 27`      = `odd_parity(reg_dword)`
/// - `bits[26:8]`  = 19-bit dword register offset
/// - `bit 7`       = `odd_parity(count)`
/// - `bits[6:0]`   = number of consecutive register dwords following the header
#[inline]
pub const fn pm4_type4_header(reg_dword: u32, count: u32) -> u32 {
    let reg = reg_dword & 0x7_FFFF;
    let cnt = count & 0x7F;
    (0x4 << 28) | (pm4_odd_parity(reg) << 27) | (reg << 8) | (pm4_odd_parity(cnt) << 7) | cnt
}

/// Encodes a Qualcomm Adreno PM4 Type-7 command-processor opcode header.
///
/// Layout:
/// - `bits[31:28]` = `0x7` (Type-7 packet)
/// - `bit 27`      = `odd_parity(opcode)`
/// - `bits[22:16]` = 7-bit CP opcode
/// - `bit 15`      = `odd_parity(count)`
/// - `bits[14:0]`  = number of payload dwords following the header
#[inline]
pub const fn pm4_type7_header(opcode: u32, count: u32) -> u32 {
    let op = opcode & 0x7F;
    let cnt = count & 0x7FFF;
    (0x7 << 28) | (pm4_odd_parity(op) << 27) | (op << 16) | (pm4_odd_parity(cnt) << 15) | cnt
}

/// Validates odd-parity bits on a Type-4 header and extracts `(reg_dword, count)`.
#[inline]
pub const fn decode_type4_header(hdr: u32) -> Option<(u32, u32)> {
    if (hdr >> 28) != 0x4 {
        return None;
    }
    let reg = (hdr >> 8) & 0x7_FFFF;
    let cnt = hdr & 0x7F;
    let p_reg = (hdr >> 27) & 1;
    let p_cnt = (hdr >> 7) & 1;
    if p_reg != pm4_odd_parity(reg) || p_cnt != pm4_odd_parity(cnt) {
        return None;
    }
    Some((reg, cnt))
}

/// Validates odd-parity bits on a Type-7 header and extracts `(opcode, count)`.
#[inline]
pub const fn decode_type7_header(hdr: u32) -> Option<(u32, u32)> {
    if (hdr >> 28) != 0x7 {
        return None;
    }
    let op = (hdr >> 16) & 0x7F;
    let cnt = hdr & 0x7FFF;
    let p_op = (hdr >> 27) & 1;
    let p_cnt = (hdr >> 15) & 1;
    if p_op != pm4_odd_parity(op) || p_cnt != pm4_odd_parity(cnt) {
        return None;
    }
    Some((op, cnt))
}

/// Encodes `CP_LOAD_STATE6_FRAG` / `CP_LOAD_STATE6_COMPUTE` descriptor word 0.
#[inline]
pub const fn load_state6_word0(
    dst_offset: u32,
    state_source: u32,
    state_block: u32,
    num_units: u32,
) -> u32 {
    (dst_offset & 0x3FFF)
        | ((state_source & 0x7) << 16)
        | ((state_block & 0x1F) << 18)
        | ((num_units & 0x1FF) << 22)
}

/// Encodes `CP_LOAD_STATE6_FRAG` / `CP_LOAD_STATE6_COMPUTE` state type word 1 (high bits).
#[inline]
pub const fn load_state6_ext_addr_hi(addr_hi: u32, state_type: u32) -> u32 {
    (addr_hi & 0x1_FFFF) | ((state_type & 0x3) << 28)
}

/// 64-byte-aligned Adreno CP ring buffer (`RB_BASE`, `RB_RPTR`, `RB_WPTR`).
///
/// Writes directly to physical DMA ring RAM when bound via `bind_dma()`, and also
/// maintains a local shadow mirror so offline unit tests can inspect exact emitted dwords.
pub struct AdrenoRingBuffer {
    rb_base_phys: u64,
    rb_base_va: u64,
    capacity_dwords: u32,
    rptr: u32,
    wptr: u32,
    packets_emitted: u64,
    shadow: [u32; PM4_RING_DWORDS],
}

impl AdrenoRingBuffer {
    pub const fn new() -> Self {
        Self {
            rb_base_phys: 0,
            rb_base_va: 0,
            capacity_dwords: PM4_RING_DWORDS as u32,
            rptr: 0,
            wptr: 0,
            packets_emitted: 0,
            shadow: [0; PM4_RING_DWORDS],
        }
    }

    /// Binds a 64-byte-aligned DMA ring page (`capacity_dwords` must be a power of two <= 1024).
    pub fn bind_dma(
        &mut self,
        rb_base_phys: PhysAddr,
        rb_base_va: u64,
        capacity_dwords: u32,
    ) -> Result<(), HalError> {
        if (rb_base_phys.as_u64() & (PM4_RING_ALIGN_BYTES - 1)) != 0
            || capacity_dwords == 0
            || !capacity_dwords.is_power_of_two()
            || (capacity_dwords as usize) > PM4_RING_DWORDS
        {
            return Err(HalError::InvalidAlignment);
        }
        self.rb_base_phys = rb_base_phys.as_u64();
        self.rb_base_va = rb_base_va;
        self.capacity_dwords = capacity_dwords;
        self.rptr = 0;
        self.wptr = 0;
        if rb_base_va != 0 {
            unsafe {
                core::ptr::write_bytes(
                    rb_base_va as *mut u8,
                    0,
                    (capacity_dwords as usize) * 4,
                );
            }
            fence(Ordering::Release);
        }
        Ok(())
    }

    pub const fn rb_base_phys(&self) -> PhysAddr {
        PhysAddr::new(self.rb_base_phys)
    }

    pub const fn rb_base_va(&self) -> u64 {
        self.rb_base_va
    }

    pub const fn capacity_dwords(&self) -> u32 {
        self.capacity_dwords
    }

    pub const fn rptr(&self) -> u32 {
        self.rptr
    }

    pub const fn wptr(&self) -> u32 {
        self.wptr
    }

    pub const fn packets_emitted(&self) -> u64 {
        self.packets_emitted
    }

    pub fn set_rptr(&mut self, rptr: u32) {
        self.rptr = rptr & (self.capacity_dwords - 1);
    }

    /// Returns the number of free dword slots remaining in the ring.
    pub const fn free_dwords(&self) -> u32 {
        let mask = self.capacity_dwords - 1;
        let used = self.wptr.wrapping_sub(self.rptr) & mask;
        self.capacity_dwords - 1 - used
    }

    /// Reads back a dword from the shadow ring buffer at `index`.
    pub fn read_shadow(&self, index: u32) -> u32 {
        let idx = (index & (self.capacity_dwords - 1)) as usize;
        self.shadow[idx]
    }

    /// Appends a slice of PM4 dwords atomically into the ring buffer, checking space.
    pub fn push_dwords(&mut self, dwords: &[u32]) -> Result<u32, HalError> {
        if dwords.is_empty() {
            return Ok(self.wptr);
        }
        if (dwords.len() as u32) > self.free_dwords() {
            return Err(HalError::Exhausted);
        }
        let start_wptr = self.wptr;
        let mask = self.capacity_dwords - 1;
        for &dw in dwords {
            let slot = (self.wptr & mask) as usize;
            self.shadow[slot] = dw;
            if self.rb_base_va != 0 {
                unsafe {
                    core::ptr::write_volatile((self.rb_base_va as *mut u32).add(slot), dw);
                }
            }
            self.wptr = (self.wptr + 1) & mask;
        }
        fence(Ordering::Release);
        self.packets_emitted = self.packets_emitted.saturating_add(1);
        Ok(start_wptr)
    }

    /// Emits `CP_NOP` with optional payload dwords.
    pub fn emit_nop(&mut self, payload: &[u32]) -> Result<u32, HalError> {
        let start = self.push_dwords(&[pm4_type7_header(CP_NOP, payload.len() as u32)])?;
        if !payload.is_empty() {
            self.push_dwords(payload)?;
        }
        Ok(start)
    }

    /// Emits `CP_WAIT_FOR_IDLE` (zero payload dwords).
    pub fn emit_wait_for_idle(&mut self) -> Result<u32, HalError> {
        self.push_dwords(&[pm4_type7_header(CP_WAIT_FOR_IDLE, 0)])
    }

    /// Emits `CP_WAIT_MEM_WRITES` (zero payload dwords).
    pub fn emit_wait_mem_writes(&mut self) -> Result<u32, HalError> {
        self.push_dwords(&[pm4_type7_header(CP_WAIT_MEM_WRITES, 0)])
    }

    /// Emits `CP_SET_MARKER` (e.g. `RM6_COMPUTE` = `0x05`).
    pub fn emit_set_marker(&mut self, mode: u32) -> Result<u32, HalError> {
        self.push_dwords(&[pm4_type7_header(CP_SET_MARKER, 1), mode & 0x1F])
    }

    /// Emits a Type-4 consecutive register write starting at `reg_dword`.
    pub fn emit_type4_reg_write(
        &mut self,
        reg_dword: u32,
        values: &[u32],
    ) -> Result<u32, HalError> {
        if values.is_empty() || values.len() > 127 {
            return Err(HalError::InvalidAlignment);
        }
        let start = self.push_dwords(&[pm4_type4_header(reg_dword, values.len() as u32)])?;
        self.push_dwords(values)?;
        Ok(start)
    }

    /// Emits `CP_LOAD_STATE6_FRAG` / `CP_LOAD_STATE6_COMPUTE` indirect state load
    /// (used for loading Adreno compute shader instructions or constants from GPUVA).
    pub fn emit_load_state6_compute(
        &mut self,
        state_block: u32,
        state_type: u32,
        dst_offset: u32,
        num_units: u32,
        src_gpuva: u64,
    ) -> Result<u32, HalError> {
        let w0 = load_state6_word0(dst_offset, SS6_INDIRECT, state_block, num_units);
        let w1 = src_gpuva as u32;
        let w2 = load_state6_ext_addr_hi((src_gpuva >> 32) as u32, state_type);
        self.push_dwords(&[pm4_type7_header(CP_LOAD_STATE6_COMPUTE, 3), w0, w1, w2])
    }

    /// Emits `CP_EXEC_CS` 3D compute grid dispatch (`grid_x`, `grid_y`, `grid_z`).
    pub fn emit_exec_cs(&mut self, grid: [u32; 3]) -> Result<u32, HalError> {
        if grid[0] == 0 || grid[1] == 0 || grid[2] == 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.push_dwords(&[
            pm4_type7_header(CP_EXEC_CS, 4),
            0, // reserved / indirect selector = 0 (direct 3D grid)
            grid[0],
            grid[1],
            grid[2],
        ])
    }

    /// Emits `CP_EVENT_WRITE` (`CACHE_FLUSH_TS`) to flush GPU caches and write a
    /// 64-bit hardware fence timestamp value to DMA memory at `fence_gpuva`.
    pub fn emit_event_write_cache_flush_ts(
        &mut self,
        fence_gpuva: u64,
        fence_seqno: u64,
    ) -> Result<u32, HalError> {
        // Adreno CP_EVENT_WRITE with timestamp carries 5 dwords:
        //   [0] event word (CACHE_FLUSH_TS | INTERRUPT=bit31)
        //   [1] addr_lo
        //   [2] addr_hi
        //   [3] seqno_lo
        //   [4] seqno_hi
        let event_word = EVENT_CACHE_FLUSH_TS | (1u32 << 31);
        self.push_dwords(&[
            pm4_type7_header(CP_EVENT_WRITE, 5),
            event_word,
            fence_gpuva as u32,
            (fence_gpuva >> 32) as u32,
            fence_seqno as u32,
            (fence_seqno >> 32) as u32,
        ])
    }

    /// Emits `CP_MEM_WRITE` writing a 64-bit value directly to `dst_gpuva`.
    pub fn emit_mem_write(&mut self, dst_gpuva: u64, value: u64) -> Result<u32, HalError> {
        self.push_dwords(&[
            pm4_type7_header(CP_MEM_WRITE, 4),
            dst_gpuva as u32,
            (dst_gpuva >> 32) as u32,
            value as u32,
            (value >> 32) as u32,
        ])
    }

    /// Emits `CP_INDIRECT_BUFFER` (IB1) chaining an indirect command buffer in GPUVA.
    pub fn emit_indirect_buffer(
        &mut self,
        ib_gpuva: u64,
        ib_dwords: u32,
    ) -> Result<u32, HalError> {
        if ib_dwords == 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.push_dwords(&[
            pm4_type7_header(CP_INDIRECT_BUFFER, 3),
            ib_gpuva as u32,
            (ib_gpuva >> 32) as u32,
            ib_dwords & 0xF_FFFF,
        ])
    }
}

impl Default for AdrenoRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

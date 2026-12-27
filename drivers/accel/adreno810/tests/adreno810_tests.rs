use core::sync::atomic::{Ordering, fence};
use drv_adreno810::gmu::{
    ADRENO_810_OPP_TABLE, GMU_FW_INIT_SUCCESS, GMU_HFI_CTRL_STATUS_READY, GMU_RAIL_POWERED_ON,
    GmuState, HFI_QTBL_VERSION, HFI_QUEUE_COUNT, REG_CP_RB_BASE, REG_CP_RB_BASE_HI,
    REG_CP_RB_RPTR, REG_CP_RB_RPTR_ADDR_HI, REG_CP_RB_RPTR_ADDR_LO, REG_CP_RB_WPTR,
    REG_GMU_CM3_FW_INIT_RESULT, REG_GMU_CM3_SYSRESET, REG_GMU_CX_RAIL_CTRL,
    REG_GMU_CX_RAIL_STATUS, REG_GMU_GX_RAIL_CTRL, REG_GMU_GX_RAIL_STATUS, REG_GMU_HFI_CTRL_INIT,
    REG_GMU_HFI_CTRL_STATUS, REG_GMU_PERF_LEVEL_ACK, REG_GMU_PERF_LEVEL_REQ,
    REG_SP_CS_CTRL_REG0_DW,
};
use drv_adreno810::pm4::{
    AdrenoRingBuffer, CP_EVENT_WRITE, CP_EXEC_CS, CP_INDIRECT_BUFFER, CP_LOAD_STATE6_COMPUTE,
    CP_MEM_WRITE, CP_NOP, CP_SET_MARKER, CP_WAIT_FOR_IDLE, CP_WAIT_MEM_WRITES, PM4_RING_DWORDS,
    RM6_COMPUTE, SB6_CS_SHADER, ST6_SHADER, decode_type4_header, decode_type7_header,
    pm4_type4_header, pm4_type7_header,
};
use drv_adreno810::smmu::{
    self, AdrenoSmmu, SMMU_CB_SCTLR, SMMU_CB_SCTLR_ENABLE, SMMU_CB_TTBR0_LO, SMMU_CB0_OFFSET,
};
use drv_adreno810::*;
use kernel_driver_kit::DriverMeta;
use kernel_driver_kit::accel_crtp::AccelHw;
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PhysAddr, VirtAddr};
use std::boxed::Box;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::vec;
use std::vec::Vec;

struct DummyCoherent;
impl DmaCoherency for DummyCoherent {
    const COHERENT: bool = true;
    fn clean_for_device(_: VirtAddr, _: usize) {}
    fn invalidate_from_device(_: VirtAddr, _: usize) {}
}

struct MockPhysAllocator {
    _mem: Box<[u8]>,
    base_va: u64,
    hhdm: u64,
    next_frame: usize,
    total_frames: usize,
}

impl MockPhysAllocator {
    fn new(frames: usize) -> Self {
        let mem = vec![0u8; (frames + 4) * 4096].into_boxed_slice();
        let raw = mem.as_ptr() as u64;
        let aligned = (raw + 4095) & !4095;
        let hhdm = 0x1000u64;
        Self {
            _mem: mem,
            base_va: aligned,
            hhdm,
            next_frame: 0,
            total_frames: frames,
        }
    }
}

impl FrameAllocator for MockPhysAllocator {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        self.alloc_contiguous(1)
    }

    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if count == 0 || self.next_frame + count > self.total_frames {
            return None;
        }
        let va = self.base_va + (self.next_frame as u64) * 4096;
        self.next_frame += count;
        Some(PhysAddr::new(va - self.hhdm))
    }

    fn dealloc_frame(&mut self, _frame: PhysAddr) {}
}

/// Helper building a real `A810` compute shader binary matching Loom's `code_object.c`.
fn build_test_a810_binary(kernel_name: &str, instructions: &[u64]) -> Vec<u8> {
    let desc_offset = A810_HEADER_SIZE;
    let text_offset = desc_offset + A810_KERNEL_DESC_SIZE; // 128
    let code_size = instructions.len() * A810_INST_BYTES;
    let text_size = (code_size + A810_SECTION_ALIGN - 1) & !(A810_SECTION_ALIGN - 1);
    let total_size = text_offset + text_size;

    let mut buf = vec![0u8; total_size];
    buf[0..4].copy_from_slice(&A810_MAGIC);
    buf[0x04..0x06].copy_from_slice(&1u16.to_le_bytes());
    buf[0x06..0x08].copy_from_slice(&0u16.to_le_bytes());
    buf[0x08..0x0C].copy_from_slice(&A810_ARCH_ID.to_le_bytes());
    buf[0x0C..0x10].copy_from_slice(&0x0Du32.to_le_bytes()); // FP16 | VK1.3 | CL3.0
    buf[0x10..0x14].copy_from_slice(&(desc_offset as u32).to_le_bytes());
    buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    buf[0x18..0x1C].copy_from_slice(&(text_offset as u32).to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&(text_size as u32).to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&(total_size as u32).to_le_bytes());
    buf[0x28..0x2A].copy_from_slice(&(A810_ALU_COUNT as u16).to_le_bytes());
    buf[0x2A..0x2C].copy_from_slice(&A810_MAX_FULL_REGS.to_le_bytes());
    buf[0x2C..0x30].copy_from_slice(&A810_SLM_CAPACITY_BYTES.to_le_bytes());

    let name_bytes = kernel_name.as_bytes();
    let copy_len = name_bytes.len().min(23);
    buf[desc_offset..desc_offset + copy_len].copy_from_slice(&name_bytes[..copy_len]);
    buf[desc_offset + 0x18..desc_offset + 0x1C].copy_from_slice(&0u32.to_le_bytes());
    buf[desc_offset + 0x1C..desc_offset + 0x20]
        .copy_from_slice(&(code_size as u32).to_le_bytes());
    buf[desc_offset + 0x20..desc_offset + 0x22].copy_from_slice(&64u16.to_le_bytes());
    buf[desc_offset + 0x22..desc_offset + 0x24].copy_from_slice(&1u16.to_le_bytes());
    buf[desc_offset + 0x24..desc_offset + 0x26].copy_from_slice(&1u16.to_le_bytes());
    buf[desc_offset + 0x26..desc_offset + 0x28].copy_from_slice(&64u16.to_le_bytes());
    buf[desc_offset + 0x28] = 12; // full_reg_count
    buf[desc_offset + 0x29] = 4; // half_reg_count
    buf[desc_offset + 0x2A..desc_offset + 0x2C].copy_from_slice(&8u16.to_le_bytes());
    buf[desc_offset + 0x2C..desc_offset + 0x30].copy_from_slice(&4096u32.to_le_bytes());
    let sp_ctrl0 = 1u32 | (1 << 1) | (4 << 4) | (12 << 10);
    let instrlen = ((code_size as u32) + 31) / 32;
    buf[desc_offset + 0x34..desc_offset + 0x38].copy_from_slice(&sp_ctrl0.to_le_bytes());
    buf[desc_offset + 0x38..desc_offset + 0x3C].copy_from_slice(&instrlen.to_le_bytes());

    for (i, &inst) in instructions.iter().enumerate() {
        let off = text_offset + i * 8;
        buf[off..off + 8].copy_from_slice(&inst.to_le_bytes());
    }

    let crc = a810_crc32(&buf, true);
    buf[0x24..0x28].copy_from_slice(&crc.to_le_bytes());
    buf
}

#[test]
fn pm4_type4_and_type7_headers_encode_and_verify_odd_parity() {
    let h4 = pm4_type4_header(REG_SP_CS_CTRL_REG0_DW, 3);
    assert_eq!(decode_type4_header(h4), Some((REG_SP_CS_CTRL_REG0_DW, 3)));
    // Corrupting parity bit must fail decode.
    assert_eq!(decode_type4_header(h4 ^ (1 << 27)), None);

    for &(op, cnt) in &[
        (CP_NOP, 2),
        (CP_WAIT_FOR_IDLE, 0),
        (CP_WAIT_MEM_WRITES, 0),
        (CP_SET_MARKER, 1),
        (CP_LOAD_STATE6_COMPUTE, 3),
        (CP_EXEC_CS, 4),
        (CP_EVENT_WRITE, 5),
        (CP_MEM_WRITE, 4),
        (CP_INDIRECT_BUFFER, 3),
    ] {
        let h7 = pm4_type7_header(op, cnt);
        assert_eq!(decode_type7_header(h7), Some((op, cnt)));
        assert_eq!(decode_type7_header(h7 ^ (1 << 15)), None);
    }
}

#[test]
fn pm4_ring_buffer_emits_all_packets_and_wraps_cleanly() {
    let mut ring = AdrenoRingBuffer::new();
    let mut alloc = MockPhysAllocator::new(8);
    let rb_pa = alloc.alloc_frame().expect("ring frame");
    let rb_va = alloc.hhdm.wrapping_add(rb_pa.as_u64());
    ring.bind_dma(rb_pa, rb_va, 64).expect("bind 64-dword ring");

    let p0 = ring.emit_nop(&[0xDEAD_BEEF]).expect("CP_NOP");
    assert_eq!(decode_type7_header(ring.read_shadow(p0)), Some((CP_NOP, 1)));
    ring.emit_wait_for_idle().expect("CP_WAIT_FOR_IDLE");
    ring.emit_wait_mem_writes().expect("CP_WAIT_MEM_WRITES");
    ring.emit_set_marker(RM6_COMPUTE).expect("CP_SET_MARKER");
    ring.emit_load_state6_compute(SB6_CS_SHADER, ST6_SHADER, 0, 2, 0x1_0000_0000)
        .expect("CP_LOAD_STATE6_COMPUTE");
    ring.emit_exec_cs([16, 4, 1]).expect("CP_EXEC_CS");
    ring.emit_mem_write(0x2_0000_0000, 0xCAFE_BABE_1234_5678)
        .expect("CP_MEM_WRITE");
    ring.emit_event_write_cache_flush_ts(0x2_0000_1000, 42)
        .expect("CP_EVENT_WRITE");

    assert_eq!(ring.packets_emitted(), 9); // emit_nop does header + payload
    // Advance RPTR so we can wrap around 64 dwords.
    ring.set_rptr(ring.wptr());
    for _ in 0..40 {
        ring.emit_wait_for_idle().expect("wrap emit");
    }
    assert!(ring.wptr() < 64);
}

#[test]
fn smmu_allocates_physical_4k_page_tables_walks_and_flushes_tlb() {
    let mut alloc = MockPhysAllocator::new(32);
    let hhdm = alloc.hhdm;
    let mut smmu_mmio = vec![0u32; 0x3000].into_boxed_slice(); // 48 KiB
    let smmu_va = smmu_mmio.as_mut_ptr() as u64;
    let smmu_size = smmu_mmio.len() * 4;

    let mut smmu = AdrenoSmmu::new(smmu_va, smmu_size, 0, 7);
    let ttbr0 = smmu
        .init_context_bank(&mut alloc, hhdm)
        .expect("init SMMU CB0");
    assert_ne!(ttbr0.as_u64(), 0);
    assert_eq!(smmu.ttbr0_phys(), ttbr0);

    // Verify hardware CB0 registers were programmed.
    let sctlr = smmu_mmio[((SMMU_CB0_OFFSET + SMMU_CB_SCTLR) as usize) / 4];
    assert_eq!(sctlr, SMMU_CB_SCTLR_ENABLE);
    let ttbr0_lo = smmu_mmio[((SMMU_CB0_OFFSET + SMMU_CB_TTBR0_LO) as usize) / 4];
    assert_eq!(ttbr0_lo, ttbr0.as_u64() as u32);

    // Map 16 KiB (4 x 4 KiB pages) into GPUVA and walk physical L0->L1->L2->L3 tables.
    let pte = smmu
        .map_range_phys(
            0x0001_2000_0000,
            PhysAddr::new(0x0000_9000_0000),
            16384,
            true,
            true,
            true,
            &mut alloc,
        )
        .expect("4-level SMMU map");
    assert_ne!(pte & smmu::PTE_VALID, 0);
    assert_eq!(pte & smmu::PTE_UXN, 0); // executable

    let (_, walked_pa) = smmu
        .walk_physical(0x0001_2000_3ABC)
        .expect("physical 4-level walk");
    assert_eq!(walked_pa, PhysAddr::new(0x0000_9000_3ABC));
    assert_eq!(smmu.walk_physical(0x0001_2000_4000), None);

    smmu.invalidate_tlb(1000).expect("TLB invalidation");
    smmu.invalidate_tlb_va(0x0001_2000_0000, 1000)
        .expect("TLB VA invalidation");
    assert_eq!(smmu.tlb_flushes(), 2);
}

#[test]
fn a810_code_object_parser_verifies_header_descriptor_and_crc32() {
    let code = [
        0xC000_0000_0000_0000u64, // cat6 placeholder
        0x0060_0000_0000_0000u64, // cat0 end
    ];
    let mut bin = build_test_a810_binary("matmul_a810", &code);
    let parsed = parse_a810_code_object(&bin).expect("valid A810 binary");
    assert_eq!(parsed.header.magic, A810_MAGIC);
    assert_eq!(parsed.header.arch_id, A810_ARCH_ID);
    assert_eq!(parsed.header.alu_count, 256);
    assert_eq!(parsed.header.max_full_regs, 48);
    assert_eq!(parsed.header.slm_capacity_bytes, 32768);
    assert_eq!(parsed.primary_kernel.name_str(), "matmul_a810");
    assert_eq!(parsed.primary_kernel.wave_size, 64);
    assert_eq!(parsed.primary_kernel.full_reg_count, 12);
    assert_eq!(parsed.primary_kernel.local_mem_bytes, 4096);
    assert_eq!(parsed.text.len(), 64);

    // Corrupt a byte in .text -> CRC32 failure!
    bin[128] ^= 0x55;
    assert_eq!(
        parse_a810_code_object(&bin).unwrap_err(),
        HalError::InvalidAlignment
    );

    // Corrupt magic -> Unsupported!
    bin[0] = b'X';
    assert_eq!(
        parse_a810_code_object(&bin).unwrap_err(),
        HalError::Unsupported
    );
}

#[test]
fn full_mock_hardware_gmu_boot_pm4_submit_and_real_dma_fence_readback() {
    let mut alloc = MockPhysAllocator::new(64);
    let hhdm = alloc.hhdm;

    let mut kgsl_mmio = vec![0u32; 0x3000].into_boxed_slice(); // 48 KiB
    let kgsl_va = kgsl_mmio.as_mut_ptr() as u64;
    let kgsl_size = kgsl_mmio.len() * 4;

    let mut smmu_mmio = vec![0u32; 0x3000].into_boxed_slice();
    let smmu_va = smmu_mmio.as_mut_ptr() as u64;
    let smmu_size = smmu_mmio.len() * 4;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    // Spawn mock Adreno 810 GMU + CP SQE firmware thread reacting to real MMIO writes!
    let hw_thread = thread::spawn(move || {
        let mut last_wptr = 0u32;
        while !stop_bg.load(Ordering::Relaxed) {
            unsafe {
                // 1. Mock GMU CX/GX power rail handshakes.
                if core::ptr::read_volatile((kgsl_va + REG_GMU_CX_RAIL_CTRL) as *const u32) != 0 {
                    core::ptr::write_volatile(
                        (kgsl_va + REG_GMU_CX_RAIL_STATUS) as *mut u32,
                        GMU_RAIL_POWERED_ON,
                    );
                }
                if core::ptr::read_volatile((kgsl_va + REG_GMU_GX_RAIL_CTRL) as *const u32) != 0 {
                    core::ptr::write_volatile(
                        (kgsl_va + REG_GMU_GX_RAIL_STATUS) as *mut u32,
                        GMU_RAIL_POWERED_ON,
                    );
                }
                // 2. Mock GMU Cortex-M3 boot & HFI ready.
                let hfi_init =
                    core::ptr::read_volatile((kgsl_va + REG_GMU_HFI_CTRL_INIT) as *const u32);
                let cm3_rst =
                    core::ptr::read_volatile((kgsl_va + REG_GMU_CM3_SYSRESET) as *const u32);
                if hfi_init != 0 && cm3_rst == 0 {
                    core::ptr::write_volatile(
                        (kgsl_va + REG_GMU_CM3_FW_INIT_RESULT) as *mut u32,
                        GMU_FW_INIT_SUCCESS,
                    );
                    core::ptr::write_volatile(
                        (kgsl_va + REG_GMU_HFI_CTRL_STATUS) as *mut u32,
                        GMU_HFI_CTRL_STATUS_READY,
                    );
                }
                // 3. Mock GMU OPP frequency request acknowledgment.
                let opp_req =
                    core::ptr::read_volatile((kgsl_va + REG_GMU_PERF_LEVEL_REQ) as *const u32);
                if opp_req != 0 {
                    core::ptr::write_volatile(
                        (kgsl_va + REG_GMU_PERF_LEVEL_ACK) as *mut u32,
                        opp_req,
                    );
                }
                // 4. Mock CP SQE ring processor: parse CP_EVENT_WRITE(CACHE_FLUSH_TS)
                //    and stamp real 64-bit fence seqno into DMA RAM!
                let wptr = core::ptr::read_volatile((kgsl_va + REG_CP_RB_WPTR) as *const u32);
                if wptr != last_wptr {
                    let rb_lo =
                        core::ptr::read_volatile((kgsl_va + REG_CP_RB_BASE) as *const u32) as u64;
                    let rb_hi =
                        core::ptr::read_volatile((kgsl_va + REG_CP_RB_BASE_HI) as *const u32)
                            as u64;
                    let rb_va = hhdm.wrapping_add((rb_hi << 32) | rb_lo) as *const u32;

                    let rptr_lo =
                        core::ptr::read_volatile((kgsl_va + REG_CP_RB_RPTR_ADDR_LO) as *const u32)
                            as u64;
                    let rptr_hi =
                        core::ptr::read_volatile((kgsl_va + REG_CP_RB_RPTR_ADDR_HI) as *const u32)
                            as u64;
                    let rptr_shadow_pa = (rptr_hi << 32) | rptr_lo;
                    // Fence DMA address is 64 bytes before rptr_shadow inside the same page.
                    let fence_dma_va =
                        hhdm.wrapping_add(rptr_shadow_pa.wrapping_sub(64)) as *mut u64;

                    let mut cur = last_wptr;
                    while cur != wptr {
                        let hdr = core::ptr::read_volatile(rb_va.add(cur as usize));
                        cur = (cur + 1) & ((PM4_RING_DWORDS as u32) - 1);
                        if let Some((op, cnt)) = decode_type7_header(hdr) {
                            if op == CP_EVENT_WRITE && cnt == 5 {
                                let seq_lo = core::ptr::read_volatile(rb_va.add(
                                    ((cur + 3) & ((PM4_RING_DWORDS as u32) - 1)) as usize,
                                )) as u64;
                                let seq_hi = core::ptr::read_volatile(rb_va.add(
                                    ((cur + 4) & ((PM4_RING_DWORDS as u32) - 1)) as usize,
                                )) as u64;
                                core::ptr::write_volatile(fence_dma_va, (seq_hi << 32) | seq_lo);
                                fence(Ordering::Release);
                            }
                            cur = (cur + cnt) & ((PM4_RING_DWORDS as u32) - 1);
                        } else if let Some((_, cnt)) = decode_type4_header(hdr) {
                            cur = (cur + cnt) & ((PM4_RING_DWORDS as u32) - 1);
                        }
                    }
                    last_wptr = wptr;
                    core::ptr::write_volatile(
                        hhdm.wrapping_add(rptr_shadow_pa) as *mut u32,
                        last_wptr,
                    );
                    core::ptr::write_volatile((kgsl_va + REG_CP_RB_RPTR) as *mut u32, last_wptr);
                }
            }
            thread::yield_now();
        }
    });

    let mut dev = new_adreno_810_engine::<DummyCoherent>(
        kgsl_va,
        kgsl_size,
        smmu_va,
        smmu_size,
        12 * 1024 * 1024 * 1024, // 12 GiB unified LPDDR5
    );
    assert_eq!(Adreno810Hw::NAME, "adreno-810");
    assert_eq!(dev.info().isa_name, "adreno_810");
    assert_eq!(dev.info().compute_units, 256);
    assert!(dev.info().unified_memory);

    // Bring up SMMU + GMU (1050 MHz OPP level 5) + HFI + CP ring.
    let report = dev
        .hw
        .init_hardware(&mut alloc, hhdm, PhysAddr::new(0x0020_0000), 5, 10_000_000)
        .expect("Adreno 810 full hardware bringup");
    assert!(report.gmu.cx_on);
    assert!(report.gmu.gx_on);
    assert_eq!(report.gmu.active_opp, ADRENO_810_OPP_TABLE[5]);
    assert_eq!(report.gmu.active_opp.freq_mhz, 1050);
    assert_eq!(dev.hw.gmu.state(), GmuState::Running);
    let hfi_hdr = dev.hw.gmu.read_hfi_header().expect("HFI header in DMA");
    assert_eq!(hfi_hdr.version, HFI_QTBL_VERSION);
    assert_eq!(hfi_hdr.num_queues, HFI_QUEUE_COUNT as u32);
    assert!(dev.hw.is_initialized());
    assert!(dev.hw.is_gpu_idle());

    // Submit an IB1 packet through AccelEngine::submit_and_wait() and confirm real DMA fence!
    let iova = dev
        .map_vmo(PhysAddr::new(0x8000_0000), 4096, true)
        .expect("map VMO");
    let fence1 = dev
        .submit_and_wait(0, iova, 64)
        .expect("submit_and_wait over real PM4 ring + DMA fence");
    assert_eq!(fence1, 1);
    assert_eq!(dev.hw.completed_fence(), 1);

    // Now dispatch a parsed `A810` compute shader and verify fence 2 completes via DMA!
    let a810_bin = build_test_a810_binary("saxpy_a810", &[0x0060_0000_0000_0000]);
    let (kdesc, fence2) = dev
        .hw
        .submit_a810_compute(&a810_bin, iova, [64, 1, 1])
        .expect("submit A810 compute shader");
    assert_eq!(kdesc.name_str(), "saxpy_a810");
    assert_eq!(fence2, 2);
    let mut spins = 0u32;
    while !dev.hw.hw_poll_fence(0, fence2) {
        thread::yield_now();
        spins += 1;
        assert!(spins < 10_000_000, "DMA fence timed out");
    }
    assert_eq!(dev.hw.completed_fence(), 2);

    stop.store(true, Ordering::Relaxed);
    hw_thread.join().expect("mock hw thread exit");
}

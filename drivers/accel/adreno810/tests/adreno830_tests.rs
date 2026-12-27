use core::sync::atomic::{Ordering, fence};
use drv_adreno810::gmu::{
    ADRENO_830_OPP_TABLE, GMU_FW_INIT_SUCCESS, GMU_HFI_CTRL_STATUS_READY, GMU_RAIL_POWERED_ON,
    GmuState, REG_CP_RB_BASE, REG_CP_RB_BASE_HI, REG_CP_RB_RPTR, REG_CP_RB_RPTR_ADDR_HI,
    REG_CP_RB_RPTR_ADDR_LO, REG_CP_RB_WPTR, REG_GMU_CM3_FW_INIT_RESULT, REG_GMU_CM3_SYSRESET,
    REG_GMU_CX_RAIL_CTRL, REG_GMU_CX_RAIL_STATUS, REG_GMU_GX_RAIL_CTRL, REG_GMU_GX_RAIL_STATUS,
    REG_GMU_HFI_CTRL_INIT, REG_GMU_HFI_CTRL_STATUS, REG_GMU_PERF_LEVEL_ACK, REG_GMU_PERF_LEVEL_REQ,
};
use drv_adreno810::pm4::{
    CP_EVENT_WRITE, PM4_RING_DWORDS, decode_type4_header, decode_type7_header,
};
use drv_adreno810::*;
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

fn build_test_a830_binary(kernel_name: &str, instructions: &[u64]) -> Vec<u8> {
    let desc_offset = A810_HEADER_SIZE;
    let text_offset = desc_offset + A810_KERNEL_DESC_SIZE;
    let code_size = instructions.len() * A810_INST_BYTES;
    let text_size = (code_size + A810_SECTION_ALIGN - 1) & !(A810_SECTION_ALIGN - 1);
    let total_size = text_offset + text_size;

    let mut buf = vec![0u8; total_size];
    buf[0..4].copy_from_slice(&A830_MAGIC);
    buf[0x04..0x06].copy_from_slice(&1u16.to_le_bytes());
    buf[0x06..0x08].copy_from_slice(&0u16.to_le_bytes());
    buf[0x08..0x0C].copy_from_slice(&A830_ARCH_ID.to_le_bytes());
    buf[0x0C..0x10].copy_from_slice(&0x1Du32.to_le_bytes()); // FP16 | VK1.3 | CL3.0 | HW_RT
    buf[0x10..0x14].copy_from_slice(&(desc_offset as u32).to_le_bytes());
    buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    buf[0x18..0x1C].copy_from_slice(&(text_offset as u32).to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&(text_size as u32).to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&(total_size as u32).to_le_bytes());
    buf[0x28..0x2A].copy_from_slice(&(A830_ALU_COUNT as u16).to_le_bytes());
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
    buf[desc_offset + 0x26..desc_offset + 0x28].copy_from_slice(&128u16.to_le_bytes());
    buf[desc_offset + 0x28] = 16;
    buf[desc_offset + 0x29] = 8;
    buf[desc_offset + 0x2A..desc_offset + 0x2C].copy_from_slice(&16u16.to_le_bytes());
    buf[desc_offset + 0x2C..desc_offset + 0x30].copy_from_slice(&8192u32.to_le_bytes());
    let sp_ctrl0 = 1u32 | (1 << 1) | (8 << 4) | (16 << 10);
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
fn adreno_8xx_descriptors_and_registry_match_810_and_830_specs() {
    assert_eq!(ADRENO_8XX_REGISTRY.len(), 2);
    assert_eq!(lookup_adreno_descriptor("adreno_810"), Some(&ADRENO_810_DESC));
    assert_eq!(lookup_adreno_descriptor("adreno-830"), Some(&ADRENO_830_DESC));
    assert_eq!(lookup_adreno_descriptor("adreno_830"), Some(&ADRENO_830_DESC));
    assert_eq!(lookup_adreno_descriptor("adreno_740"), None);

    assert_eq!(ADRENO_810_DESC.soc_name, "SM7635");
    assert_eq!(ADRENO_810_DESC.slice_count, 2);
    assert_eq!(ADRENO_810_DESC.sp_count, 4);
    assert_eq!(ADRENO_810_DESC.kgsl_phys_base, 0x03D0_0000);
    assert_eq!(ADRENO_810_DESC.sqe_firmware_path, "firmware/qcom/a810_sqe.fw");
    assert!(!ADRENO_810_DESC.hw_ray_tracing);

    assert_eq!(ADRENO_830_DESC.soc_name, "SM8750-AC");
    assert_eq!(ADRENO_830_DESC.slice_count, 3);
    assert_eq!(ADRENO_830_DESC.sp_count, 12);
    assert_eq!(ADRENO_830_DESC.max_freq_mhz, 1200);
    assert!(ADRENO_830_DESC.hw_ray_tracing);
    assert_eq!(ADRENO_830_DESC.kgsl_phys_base, 0x03D0_0000);
    assert_eq!(ADRENO_830_DESC.sqe_firmware_path, "firmware/qcom/a830_sqe.fw");
    assert_eq!(ADRENO_830_DESC.opp_table.last().unwrap().freq_mhz, 1200);
}

#[test]
fn adreno830_from_descriptor_and_offline_submit_share_gen8_engine() {
    let hw: Adreno830Hw = Adreno810Hw::from_descriptor(
        &ADRENO_830_DESC,
        0,
        0,
        0,
        0,
        12 * 1024 * 1024 * 1024,
    );
    assert_eq!(hw.descriptor(), &ADRENO_830_DESC);
    assert!(hw.supports_ray_tracing());
    assert_eq!(hw.gmu.max_opp_index(), 6);

    let mut dev = new_adreno830::<DummyCoherent>(0, 0, 0, 0, 12 * 1024 * 1024 * 1024);
    let info = dev.info();
    assert_eq!(info.isa_name, "adreno_830");
    assert_eq!(info.compute_units, A830_ALU_COUNT);
    assert!(info.unified_memory);

    let iova = dev
        .map_vmo(PhysAddr::new(0x9000_0000), 8192, true)
        .expect("map VMO on Adreno 830");
    let f1 = dev.submit_and_wait(0, iova, 128).expect("offline IB1 submit");
    assert_eq!(f1, 1);

    let a830_bin = build_test_a830_binary("raytrace_bvh_a830", &[0x0060_0000_0000_0000]);
    let (kdesc, f2) = dev
        .hw
        .submit_adreno8xx_compute(&a830_bin, iova, [32, 32, 1])
        .expect("submit A830 compute shader");
    assert_eq!(kdesc.name_str(), "raytrace_bvh_a830");
    assert_eq!(kdesc.wave_size, 128);
    assert_eq!(f2, 2);

    // Strict A810 parser must still reject A830 binaries for backwards compatibility.
    assert_eq!(parse_a810_code_object(&a830_bin).unwrap_err(), HalError::Unsupported);
}

#[test]
fn adreno830_full_mock_hardware_gmu_1200mhz_and_dma_fence() {
    let mut alloc = MockPhysAllocator::new(64);
    let hhdm = alloc.hhdm;

    let mut kgsl_mmio = vec![0u32; 0x3000].into_boxed_slice();
    let kgsl_va = kgsl_mmio.as_mut_ptr() as u64;
    let kgsl_size = kgsl_mmio.len() * 4;

    let mut smmu_mmio = vec![0u32; 0x3000].into_boxed_slice();
    let smmu_va = smmu_mmio.as_mut_ptr() as u64;
    let smmu_size = smmu_mmio.len() * 4;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    let hw_thread = thread::spawn(move || {
        let mut last_wptr = 0u32;
        while !stop_bg.load(Ordering::Relaxed) {
            unsafe {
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
                let opp_req =
                    core::ptr::read_volatile((kgsl_va + REG_GMU_PERF_LEVEL_REQ) as *const u32);
                if opp_req != 0 {
                    core::ptr::write_volatile(
                        (kgsl_va + REG_GMU_PERF_LEVEL_ACK) as *mut u32,
                        opp_req,
                    );
                }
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

    let mut dev = new_adreno830::<DummyCoherent>(
        kgsl_va,
        kgsl_size,
        smmu_va,
        smmu_size,
        12 * 1024 * 1024 * 1024,
    );
    let max_opp = dev.hw.gmu.max_opp_index();
    assert_eq!(max_opp, 6);

    let report = dev
        .hw
        .init_hardware(
            &mut alloc,
            hhdm,
            PhysAddr::new(0x0040_0000),
            max_opp,
            10_000_000,
        )
        .expect("Adreno 830 1200 MHz bringup");
    assert_eq!(report.kgsl_phys_base, PhysAddr::new(0x03D0_0000));
    assert_eq!(report.gmu.active_opp, ADRENO_830_OPP_TABLE[6]);
    assert_eq!(report.gmu.active_opp.freq_mhz, 1200);
    assert_eq!(dev.hw.gmu.state(), GmuState::Running);

    let iova = dev
        .map_vmo(PhysAddr::new(0x8800_0000), 4096, true)
        .expect("map VMO");
    let fence1 = dev
        .submit_and_wait(0, iova, 64)
        .expect("Adreno 830 PM4 submit + DMA fence");
    assert_eq!(fence1, 1);
    assert_eq!(dev.hw.completed_fence(), 1);

    let a830_bin = build_test_a830_binary("gemm_a830", &[0x0060_0000_0000_0000]);
    let (_, fence2) = dev
        .hw
        .submit_adreno8xx_compute(&a830_bin, iova, [16, 16, 1])
        .expect("Adreno 830 compute shader submit");
    assert_eq!(fence2, 2);
    let mut spins = 0u32;
    while !dev.hw.hw_poll_fence(0, fence2) {
        thread::yield_now();
        spins += 1;
        assert!(spins < 10_000_000, "Adreno 830 DMA fence timed out");
    }
    assert_eq!(dev.hw.completed_fence(), 2);

    stop.store(true, Ordering::Relaxed);
    hw_thread.join().expect("Adreno 830 mock thread exit");
}

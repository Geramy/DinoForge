use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
use drv_accel_rocjitsu::amdgcn::{
    GFX11_S_ENDPGM, build_hsaco_elf64, encode_global_load_b32, encode_global_store_b32,
    encode_s_load_b32, encode_s_load_b64, encode_v_add_nc_u32, encode_v_fma_f32,
    encode_v_lshlrev_b32, parse_hsaco_elf64,
};
use drv_accel_rocjitsu::{
    HsaAqlPacket, IVSHMEM_REG_DOORBELL, LOOM_FASTPATH_KERNEL_THRESHOLD, LOOM_OP_FILL_RGBA,
    LOOM_OP_SCALE_ADD_F32, LOOM_OP_VEC_ADD_U32, LoomKernArgs, ROCJITSU_SHM_MAGIC,
    RocjitsuPciBridge, RocjitsuShmRingHeader, new_strix_halo_engine,
};
use kernel_hal::{DmaCoherency, PhysAddr, VirtAddr};
use std::sync::Arc;
use std::thread;

struct DummyCoherent;
impl DmaCoherency for DummyCoherent {
    const COHERENT: bool = true;
    fn clean_for_device(_: VirtAddr, _: usize) {}
    fn invalidate_from_device(_: VirtAddr, _: usize) {}
}

/// Page-aligned DMA arena used by host unit tests with a non-zero synthetic HHDM offset.
#[repr(C, align(4096))]
struct TestDmaArena {
    bytes: [u8; 4096 * 8],
}

impl TestDmaArena {
    fn new() -> Self {
        Self {
            bytes: [0u8; 4096 * 8],
        }
    }

    fn base_va(&mut self) -> u64 {
        self.bytes.as_mut_ptr() as u64
    }

    /// Returns a non-zero HHDM offset and the synthetic physical address of `offset` bytes
    /// into the arena such that `hhdm_offset + phys == base_va + offset`.
    fn hhdm_and_phys(&mut self, offset: usize) -> (u64, PhysAddr) {
        let base = self.base_va();
        let hhdm = 0x1000u64;
        let phys = (base - hhdm) + (offset as u64);
        (hhdm, PhysAddr::new(phys))
    }
}

#[test]
fn aql_vec_add_u32_and_completion_signal() {
    let mut arena = TestDmaArena::new();
    let (hhdm, phys_a) = arena.hhdm_and_phys(0);
    let (_, phys_b) = arena.hhdm_and_phys(4096);
    let (_, phys_out) = arena.hhdm_and_phys(4096 * 2);
    let (_, phys_args) = arena.hhdm_and_phys(4096 * 3);
    let (_, phys_pkt) = arena.hhdm_and_phys(4096 * 4);
    let (_, phys_sig) = arena.hhdm_and_phys(4096 * 5);

    let mut engine = new_strix_halo_engine::<DummyCoherent>();
    engine.hw.set_hhdm_offset(hhdm);

    let iova_a = engine.map_vmo(phys_a, 4096, false).expect("map A");
    let iova_b = engine.map_vmo(phys_b, 4096, false).expect("map B");
    let iova_out = engine.map_vmo(phys_out, 4096, true).expect("map OUT");
    let iova_args = engine.map_vmo(phys_args, 4096, false).expect("map ARGS");
    let iova_pkt = engine.map_vmo(phys_pkt, 4096, false).expect("map PKT");
    let iova_sig = engine.map_vmo(phys_sig, 4096, true).expect("map SIG");

    assert_eq!(engine.hw.translate_iova(iova_a), Some(arena.base_va()));

    let count = 8u32;
    unsafe {
        let a = (arena.base_va()) as *mut u32;
        let b = (arena.base_va() + 4096) as *mut u32;
        for i in 0..count as usize {
            *a.add(i) = (i as u32) * 10 + 1;
            *b.add(i) = (i as u32) * 100 + 2;
        }
        *((arena.base_va() + 4096 * 3) as *mut LoomKernArgs) = LoomKernArgs {
            op: LOOM_OP_VEC_ADD_U32,
            count,
            buf_a_iova: iova_a,
            buf_b_iova: iova_b,
            buf_out_iova: iova_out,
            scalar0: 0,
            scalar1: 0,
        };
        *((arena.base_va() + 4096 * 5) as *mut u64) = 1;
        *((arena.base_va() + 4096 * 4) as *mut HsaAqlPacket) =
            HsaAqlPacket::kernel_dispatch_1d(count, 64, 0xCAFE_BABE, iova_args, iova_sig);
    }

    let fence = engine.submit_and_wait(0, iova_pkt, 64).expect("submit");
    assert_eq!(fence, 1);
    assert_eq!(engine.hw.executed_packets(), 1);

    unsafe {
        let out = (arena.base_va() + 4096 * 2) as *const u32;
        for i in 0..count as usize {
            let expected = ((i as u32) * 10 + 1).wrapping_add((i as u32) * 100 + 2);
            assert_eq!(*out.add(i), expected);
        }
        let sig = *((arena.base_va() + 4096 * 5) as *const u64);
        assert_eq!(sig, 0, "HSA completion signal must decrement to 0");
    }
}

#[test]
fn aql_fill_rgba_and_completion_signal() {
    let mut arena = TestDmaArena::new();
    let (hhdm, phys_fb) = arena.hhdm_and_phys(0);
    let (_, phys_args) = arena.hhdm_and_phys(4096);
    let (_, phys_pkt) = arena.hhdm_and_phys(4096 * 2);
    let (_, phys_sig) = arena.hhdm_and_phys(4096 * 3);

    let mut engine = new_strix_halo_engine::<DummyCoherent>();
    engine.hw.set_hhdm_offset(hhdm);

    let iova_fb = engine.map_vmo(phys_fb, 4096, true).expect("map FB");
    let iova_args = engine.map_vmo(phys_args, 4096, false).expect("map ARGS");
    let iova_pkt = engine.map_vmo(phys_pkt, 4096, false).expect("map PKT");
    let iova_sig = engine.map_vmo(phys_sig, 4096, true).expect("map SIG");

    let pixel_rgba: u32 = 0xFF22_88EE;
    let count = 64u32;
    unsafe {
        *((arena.base_va() + 4096) as *mut LoomKernArgs) = LoomKernArgs {
            op: LOOM_OP_FILL_RGBA,
            count,
            buf_a_iova: 0,
            buf_b_iova: 0,
            buf_out_iova: iova_fb,
            scalar0: pixel_rgba,
            scalar1: 0,
        };
        *((arena.base_va() + 4096 * 3) as *mut u64) = 2;
        *((arena.base_va() + 4096 * 2) as *mut HsaAqlPacket) =
            HsaAqlPacket::kernel_dispatch_1d(count, 64, 0xFACE_FEED, iova_args, iova_sig);
    }

    let fence = engine.submit_and_wait(0, iova_pkt, 64).expect("submit");
    assert_eq!(fence, 1);

    unsafe {
        let fb = arena.base_va() as *const u32;
        for i in 0..count as usize {
            assert_eq!(*fb.add(i), pixel_rgba);
        }
        let sig = *((arena.base_va() + 4096 * 3) as *const u64);
        assert_eq!(sig, 1, "HSA completion signal must decrement by 1");
    }
}

#[test]
fn aql_scale_add_f32_saxpy_and_completion_signal() {
    let mut arena = TestDmaArena::new();
    let (hhdm, phys_a) = arena.hhdm_and_phys(0);
    let (_, phys_b) = arena.hhdm_and_phys(4096);
    let (_, phys_out) = arena.hhdm_and_phys(4096 * 2);
    let (_, phys_args) = arena.hhdm_and_phys(4096 * 3);
    let (_, phys_pkt) = arena.hhdm_and_phys(4096 * 4);
    let (_, phys_sig) = arena.hhdm_and_phys(4096 * 5);

    let mut engine = new_strix_halo_engine::<DummyCoherent>();
    engine.hw.set_hhdm_offset(hhdm);

    let iova_a = engine.map_vmo(phys_a, 4096, false).expect("map A");
    let iova_b = engine.map_vmo(phys_b, 4096, false).expect("map B");
    let iova_out = engine.map_vmo(phys_out, 4096, true).expect("map OUT");
    let iova_args = engine.map_vmo(phys_args, 4096, false).expect("map ARGS");
    let iova_pkt = engine.map_vmo(phys_pkt, 4096, false).expect("map PKT");
    let iova_sig = engine.map_vmo(phys_sig, 4096, true).expect("map SIG");

    let scale = 2.5f32;
    let a_vals: [f32; 4] = [1.0, 2.0, -4.0, 8.5];
    let b_vals: [f32; 4] = [0.5, -1.0, 3.0, 0.25];

    unsafe {
        let a = arena.base_va() as *mut f32;
        let b = (arena.base_va() + 4096) as *mut f32;
        for i in 0..4 {
            *a.add(i) = a_vals[i];
            *b.add(i) = b_vals[i];
        }
        *((arena.base_va() + 4096 * 3) as *mut LoomKernArgs) = LoomKernArgs {
            op: LOOM_OP_SCALE_ADD_F32,
            count: 4,
            buf_a_iova: iova_a,
            buf_b_iova: iova_b,
            buf_out_iova: iova_out,
            scalar0: scale.to_bits(),
            scalar1: 0,
        };
        *((arena.base_va() + 4096 * 5) as *mut u64) = 1;
        *((arena.base_va() + 4096 * 4) as *mut HsaAqlPacket) =
            HsaAqlPacket::kernel_dispatch_1d(4, 64, 0x5A79_0001, iova_args, iova_sig);
    }

    let fence = engine.submit_and_wait(0, iova_pkt, 64).expect("submit");
    assert_eq!(fence, 1);

    unsafe {
        let out = (arena.base_va() + 4096 * 2) as *const f32;
        for i in 0..4 {
            let expected = a_vals[i] * scale + b_vals[i];
            assert_eq!((*out.add(i)).to_bits(), expected.to_bits());
        }
        let sig = *((arena.base_va() + 4096 * 5) as *const u64);
        assert_eq!(sig, 0);
    }
}

#[test]
fn real_amdgcn_hsaco_elf64_vec_add_and_fma_f32_interpreter() {
    let mut arena = TestDmaArena::new();
    let (hhdm, phys_a) = arena.hhdm_and_phys(0);
    let (_, phys_b) = arena.hhdm_and_phys(4096);
    let (_, phys_out) = arena.hhdm_and_phys(4096 * 2);
    let (_, phys_args) = arena.hhdm_and_phys(4096 * 3);
    let (_, phys_pkt) = arena.hhdm_and_phys(4096 * 4);
    let (_, phys_sig) = arena.hhdm_and_phys(4096 * 5);
    let (_, phys_code) = arena.hhdm_and_phys(4096 * 6);

    let mut engine = new_strix_halo_engine::<DummyCoherent>();
    engine.hw.set_hhdm_offset(hhdm);

    let iova_a = engine.map_vmo(phys_a, 4096, false).expect("map A");
    let iova_b = engine.map_vmo(phys_b, 4096, false).expect("map B");
    let iova_out = engine.map_vmo(phys_out, 4096, true).expect("map OUT");
    let iova_args = engine.map_vmo(phys_args, 4096, false).expect("map ARGS");
    let iova_pkt = engine.map_vmo(phys_pkt, 4096, false).expect("map PKT");
    let iova_sig = engine.map_vmo(phys_sig, 4096, true).expect("map SIG");
    let iova_code = engine.map_vmo(phys_code, 4096, false).expect("map HSACO");
    assert!(iova_code >= LOOM_FASTPATH_KERNEL_THRESHOLD);

    // --- Test 1: Real GFX11 AMDGCN ELF64 `.hsaco` u32 vector add ---
    // Kernarg layout: [0..8] ptr_a, [8..16] ptr_b, [16..24] ptr_out
    let s_load_a = encode_s_load_b64(4, 0, 0);
    let s_load_b = encode_s_load_b64(6, 0, 8);
    let s_load_out = encode_s_load_b64(8, 0, 16);
    let v_shl = encode_v_lshlrev_b32(1, 128 + 2, 0); // v1 = v0 << 2 (tid * 4)
    let g_load_a = encode_global_load_b32(2, 1, 4, 0); // v2 = a[tid]
    let g_load_b = encode_global_load_b32(3, 1, 6, 0); // v3 = b[tid]
    let v_add = encode_v_add_nc_u32(4, 256 + 2, 3); // v4 = v2 + v3
    let g_store = encode_global_store_b32(1, 4, 8, 0); // out[tid] = v4
    let vec_add_isa = [
        s_load_a[0],
        s_load_a[1],
        s_load_b[0],
        s_load_b[1],
        s_load_out[0],
        s_load_out[1],
        v_shl,
        g_load_a[0],
        g_load_a[1],
        g_load_b[0],
        g_load_b[1],
        v_add,
        g_store[0],
        g_store[1],
        GFX11_S_ENDPGM,
    ];

    let mut hsaco_buf = [0u8; 4096];
    let hsaco_len = build_hsaco_elf64(&vec_add_isa, 24, 0x0044, &mut hsaco_buf)
        .expect("build vec_add .hsaco ELF64");
    let parsed = parse_hsaco_elf64(&hsaco_buf[..hsaco_len]).expect("parse .hsaco");
    assert!(parsed.has_amdgpu_note);
    assert_eq!(parsed.kernel_desc.unwrap().kernarg_size, 24);

    unsafe {
        core::ptr::copy_nonoverlapping(
            hsaco_buf.as_ptr(),
            (arena.base_va() + 4096 * 6) as *mut u8,
            hsaco_len,
        );
        let a = arena.base_va() as *mut u32;
        let b = (arena.base_va() + 4096) as *mut u32;
        for i in 0..8usize {
            *a.add(i) = 100 + i as u32;
            *b.add(i) = 2000 + (i as u32) * 7;
        }
        let args_u64 = (arena.base_va() + 4096 * 3) as *mut u64;
        *args_u64.add(0) = iova_a;
        *args_u64.add(1) = iova_b;
        *args_u64.add(2) = iova_out;
        *((arena.base_va() + 4096 * 5) as *mut u64) = 1;
        *((arena.base_va() + 4096 * 4) as *mut HsaAqlPacket) =
            HsaAqlPacket::kernel_dispatch_1d(8, 32, iova_code, iova_args, iova_sig);
    }

    engine
        .submit_and_wait(0, iova_pkt, 64)
        .expect("submit vec_add hsaco");
    assert!(engine.hw.last_amdgcn_stats().hit_endpgm);
    assert_eq!(engine.hw.last_amdgcn_stats().workitems_executed, 8);
    unsafe {
        let out = (arena.base_va() + 4096 * 2) as *const u32;
        for i in 0..8usize {
            assert_eq!(*out.add(i), (100 + i as u32) + (2000 + (i as u32) * 7));
        }
        assert_eq!(*((arena.base_va() + 4096 * 5) as *const u64), 0);
    }

    // --- Test 2: Real GFX11 AMDGCN ELF64 `.hsaco` f32 FMA (`v_fma_f32`: out[i] = a[i] * alpha + b[i]) ---
    let s_load_alpha = encode_s_load_b32(10, 0, 24);
    let v_fma = encode_v_fma_f32(4, 256 + 2, 10, 256 + 3); // v4 = v2 * s10 + v3
    let fma_isa = [
        s_load_a[0],
        s_load_a[1],
        s_load_b[0],
        s_load_b[1],
        s_load_out[0],
        s_load_out[1],
        s_load_alpha[0],
        s_load_alpha[1],
        v_shl,
        g_load_a[0],
        g_load_a[1],
        g_load_b[0],
        g_load_b[1],
        v_fma[0],
        v_fma[1],
        g_store[0],
        g_store[1],
        GFX11_S_ENDPGM,
    ];
    let fma_len =
        build_hsaco_elf64(&fma_isa, 28, 0x0044, &mut hsaco_buf).expect("build fma .hsaco ELF64");

    let alpha = 3.0f32;
    unsafe {
        core::ptr::copy_nonoverlapping(
            hsaco_buf.as_ptr(),
            (arena.base_va() + 4096 * 6) as *mut u8,
            fma_len,
        );
        let a = arena.base_va() as *mut f32;
        let b = (arena.base_va() + 4096) as *mut f32;
        for i in 0..4usize {
            *a.add(i) = (i as f32) + 1.5;
            *b.add(i) = -2.0 * (i as f32);
        }
        let args_u64 = (arena.base_va() + 4096 * 3) as *mut u64;
        *args_u64.add(0) = iova_a;
        *args_u64.add(1) = iova_b;
        *args_u64.add(2) = iova_out;
        *((arena.base_va() + 4096 * 3 + 24) as *mut u32) = alpha.to_bits();
        *((arena.base_va() + 4096 * 5) as *mut u64) = 1;
        *((arena.base_va() + 4096 * 4) as *mut HsaAqlPacket) =
            HsaAqlPacket::kernel_dispatch_1d(4, 32, iova_code, iova_args, iova_sig);
    }

    engine
        .submit_and_wait(0, iova_pkt, 64)
        .expect("submit fma hsaco");
    assert!(engine.hw.last_amdgcn_stats().hit_endpgm);
    assert_eq!(engine.hw.last_amdgcn_stats().workitems_executed, 4);
    unsafe {
        let out = (arena.base_va() + 4096 * 2) as *const f32;
        for i in 0..4usize {
            let expected = ((i as f32) + 1.5) * alpha + (-2.0 * (i as f32));
            assert_eq!((*out.add(i)).to_bits(), expected.to_bits());
        }
    }
}

#[test]
fn legacy_unmapped_cmd_iova_graceful_fallback() {
    let mut engine = new_strix_halo_engine::<DummyCoherent>();
    let fence = engine
        .submit_and_wait(0, 0x2000_0000, 64)
        .expect("legacy dummy submit must succeed");
    assert_eq!(fence, 1);
    assert_eq!(engine.hw.executed_packets(), 0);
}

#[test]
fn ivshmem_pci_bridge_doorbell_and_shared_ring() {
    assert!(RocjitsuPciBridge::matches_pci_id(0x1AF4, 0x1110));
    assert!(!RocjitsuPciBridge::matches_pci_id(0x1002, 0x744C));

    #[repr(C, align(64))]
    struct FakeBar0([u32; 16]);
    #[repr(C, align(64))]
    struct FakeBar2([u8; 512]);
    let mut bar0 = FakeBar0([0; 16]);
    bar0.0[2] = 7; // IVPOSITION = 7
    let mut bar2 = FakeBar2([0u8; 512]);

    let mut bridge = RocjitsuPciBridge::new(
        Some(bar0.0.as_mut_ptr() as u64),
        bar2.0.as_mut_ptr() as u64,
        bar2.0.len(),
        3,
    );
    assert_eq!(bridge.iv_position(), 7);
    unsafe {
        bridge.init_shared_ring(4).expect("init shared ring");
    }
    let hdr = unsafe { core::ptr::read_volatile(bar2.0.as_ptr() as *const RocjitsuShmRingHeader) };
    assert_eq!(hdr.magic, ROCJITSU_SHM_MAGIC);
    assert_eq!(hdr.queue_depth, 4);

    let word = bridge.ring_doorbell(2);
    assert_eq!(word, (3u32 << 16) | 2);
    assert_eq!(bar0.0[3], word);
    assert_eq!(bridge.doorbell_count(), 1);
}

#[test]
fn ivshmem_bridge_full_aql_ring_roundtrip_with_doorbell_and_cons_idx_poll() {
    let mut bar0 = vec![0u32; 16].into_boxed_slice();
    let mut bar2 = vec![0u8; 4096].into_boxed_slice();
    // Ensure 64-byte alignment inside bar2
    let bar2_raw = bar2.as_mut_ptr() as u64;
    let bar2_aligned = (bar2_raw + 63) & !63;
    let bar2_len = 4096 - ((bar2_aligned - bar2_raw) as usize);
    let bar0_va = bar0.as_mut_ptr() as u64;

    let bridge = RocjitsuPciBridge::new(Some(bar0_va), bar2_aligned, bar2_len, 5)
        .with_poll_timeout(500_000);
    unsafe {
        bridge.init_shared_ring(8).expect("init shared ring");
    }

    // Background host `rocjitsu` co-sim responder thread watching BAR0 doorbell & BAR2 prod_idx!
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let observed_kernel_obj = Arc::new(AtomicU64::new(0));
    let observed_ko_bg = observed_kernel_obj.clone();

    let host_sim = thread::spawn(move || {
        let hdr_ptr = bar2_aligned as *mut RocjitsuShmRingHeader;
        let db_ptr = (bar0_va + IVSHMEM_REG_DOORBELL) as *const u32;
        while !stop_bg.load(Ordering::Relaxed) {
            let db = unsafe { core::ptr::read_volatile(db_ptr) };
            if db != 0 {
                fence(Ordering::Acquire);
                let prod =
                    unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*hdr_ptr).prod_idx)) };
                let cons =
                    unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*hdr_ptr).cons_idx)) };
                if prod > cons {
                    let slot = (cons as usize) % 8;
                    let pkt_va = bar2_aligned + 64 + (slot as u64) * 64;
                    let pkt = unsafe { core::ptr::read_volatile(pkt_va as *const HsaAqlPacket) };
                    observed_ko_bg.store(pkt.kernel_object, Ordering::Relaxed);
                    fence(Ordering::Release);
                    unsafe {
                        core::ptr::write_volatile(
                            core::ptr::addr_of_mut!((*hdr_ptr).cons_idx),
                            prod,
                        );
                    }
                }
            }
            thread::yield_now();
        }
    });

    let mut arena = TestDmaArena::new();
    let (hhdm, phys_pkt) = arena.hhdm_and_phys(0);
    let mut engine = new_strix_halo_engine::<DummyCoherent>();
    engine.hw.set_hhdm_offset(hhdm);
    engine.hw.attach_pci_bridge(bridge);

    let iova_pkt = engine.map_vmo(phys_pkt, 4096, false).expect("map pkt");
    unsafe {
        *(arena.base_va() as *mut HsaAqlPacket) =
            HsaAqlPacket::kernel_dispatch_1d(128, 64, 0x0000_BEEF_1234, 0x0001_0000_4000, 0);
    }

    let fence_val = engine
        .submit_and_wait(1, iova_pkt, 64)
        .expect("ivshmem submit_and_wait must succeed");
    assert_eq!(fence_val, 1);
    assert_eq!(
        observed_kernel_obj.load(Ordering::Relaxed),
        0x0000_BEEF_1234
    );
    assert_eq!(engine.hw.pci_bridge().unwrap().read_cons_idx(), Some(1));
    assert_eq!(bar0[3], (5u32 << 16) | 1);

    stop.store(true, Ordering::Relaxed);
    host_sim.join().expect("host sim exit");
}

#[test]
fn rejects_lbin_and_non_elf_kernel_blobs_without_lockup_and_signals_completion() {
    let mut arena = TestDmaArena::new();
    let (hhdm, phys_code) = arena.hhdm_and_phys(0);
    let (_, phys_out) = arena.hhdm_and_phys(4096);
    let (_, phys_args) = arena.hhdm_and_phys(4096 * 2);
    let (_, phys_pkt) = arena.hhdm_and_phys(4096 * 3);
    let (_, phys_sig) = arena.hhdm_and_phys(4096 * 4);
    let (_, phys_bad_elf) = arena.hhdm_and_phys(4096 * 5);

    let mut engine = new_strix_halo_engine::<DummyCoherent>();
    engine.hw.set_hhdm_offset(hhdm);

    let iova_code = engine.map_vmo(phys_code, 4096, false).expect("map LBIN");
    let iova_out = engine.map_vmo(phys_out, 4096, true).expect("map OUT");
    let iova_args = engine.map_vmo(phys_args, 4096, false).expect("map ARGS");
    let iova_pkt = engine.map_vmo(phys_pkt, 4096, false).expect("map PKT");
    let iova_sig = engine.map_vmo(phys_sig, 4096, true).expect("map SIG");
    let iova_bad_elf = engine.map_vmo(phys_bad_elf, 4096, false).expect("map bad ELF");
    assert!(iova_code >= LOOM_FASTPATH_KERNEL_THRESHOLD);

    unsafe {
        // Fill code VMO with an LBIN container (such as Firefox WebRender-on-Loom shader IR).
        let lbin = core::slice::from_raw_parts_mut(arena.base_va() as *mut u8, 256);
        lbin[0..4].copy_from_slice(b"LBIN");
        lbin[4..8].copy_from_slice(&1u32.to_le_bytes());

        // Seed out buffer with sentinel and uniform buffer that coincidentally looks like FILL_RGBA.
        let out_ptr = (arena.base_va() + 4096) as *mut u32;
        *out_ptr = 0xCAFE_BABE;
        *((arena.base_va() + 4096 * 2) as *mut LoomKernArgs) = LoomKernArgs {
            op: LOOM_OP_FILL_RGBA,
            count: 64,
            buf_a_iova: 0,
            buf_b_iova: 0,
            buf_out_iova: iova_out,
            scalar0: 0xDEAD_BEEF,
            scalar1: 0,
        };
        *((arena.base_va() + 4096 * 4) as *mut u64) = 1;
        *((arena.base_va() + 4096 * 3) as *mut HsaAqlPacket) =
            HsaAqlPacket::kernel_dispatch_1d(672_000, 64, iova_code, iova_args, iova_sig);
    }

    let fence1 = engine.submit_and_wait(0, iova_pkt, 64).expect("submit LBIN");
    assert_eq!(fence1, 1);
    let stats1 = engine.hw.last_amdgcn_stats();
    assert_eq!(stats1.instructions_executed, 0);
    assert_eq!(stats1.workitems_executed, 0);
    assert!(!stats1.hit_endpgm);
    unsafe {
        // Must neither execute AMDGCN on LBIN header nor fall through into Loom fill on uniforms.
        assert_eq!(*((arena.base_va() + 4096) as *const u32), 0xCAFE_BABE);
        assert_eq!(*((arena.base_va() + 4096 * 4) as *const u64), 0);
    }

    // Truncated / non-AMDGPU `\x7fELF` blob must also be rejected cleanly without executing header bytes.
    unsafe {
        let bad_elf = core::slice::from_raw_parts_mut((arena.base_va() + 4096 * 5) as *mut u8, 64);
        bad_elf[0..4].copy_from_slice(b"\x7fELF");
        *((arena.base_va() + 4096 * 4) as *mut u64) = 1;
        *((arena.base_va() + 4096 * 3) as *mut HsaAqlPacket) =
            HsaAqlPacket::kernel_dispatch_1d(672_000, 64, iova_bad_elf, iova_args, iova_sig);
    }
    let fence2 = engine.submit_and_wait(0, iova_pkt, 64).expect("submit bad ELF");
    assert_eq!(fence2, 2);
    let stats2 = engine.hw.last_amdgcn_stats();
    assert_eq!(stats2.instructions_executed, 0);
    assert_eq!(stats2.workitems_executed, 0);
    unsafe {
        assert_eq!(*((arena.base_va() + 4096 * 4) as *const u64), 0);
    }
}

#[test]
fn caps_adversarial_hsaco_grid_and_wave_iterations_defensively() {
    let mut arena = TestDmaArena::new();
    let (hhdm, phys_code) = arena.hhdm_and_phys(0);
    let (_, phys_args) = arena.hhdm_and_phys(4096);
    let (_, phys_pkt) = arena.hhdm_and_phys(4096 * 2);
    let (_, phys_sig) = arena.hhdm_and_phys(4096 * 3);

    let mut engine = new_strix_halo_engine::<DummyCoherent>();
    engine.hw.set_hhdm_offset(hhdm);

    let iova_code = engine.map_vmo(phys_code, 4096, false).expect("map HSACO");
    let iova_args = engine.map_vmo(phys_args, 4096, false).expect("map ARGS");
    let iova_pkt = engine.map_vmo(phys_pkt, 4096, false).expect("map PKT");
    let iova_sig = engine.map_vmo(phys_sig, 4096, true).expect("map SIG");

    // `s_branch -1` infinite self-loop SOPP instruction (rel = -1 => 0xFFFF): must terminate cleanly under cap.
    let inf_loop_isa = [0xBF82_FFFFu32, GFX11_S_ENDPGM];
    let mut hsaco_buf = [0u8; 4096];
    let hsaco_len =
        build_hsaco_elf64(&inf_loop_isa, 8, 0x0020, &mut hsaco_buf).expect("build loop .hsaco");

    unsafe {
        core::ptr::copy_nonoverlapping(
            hsaco_buf.as_ptr(),
            arena.base_va() as *mut u8,
            hsaco_len,
        );
        *((arena.base_va() + 4096 * 3) as *mut u64) = 1;
        *((arena.base_va() + 4096 * 2) as *mut HsaAqlPacket) =
            HsaAqlPacket::kernel_dispatch_1d(672_000, 64, iova_code, iova_args, iova_sig);
    }

    let fence = engine.submit_and_wait(0, iova_pkt, 64).expect("submit capped loop");
    assert_eq!(fence, 1);
    let stats = engine.hw.last_amdgcn_stats();
    assert!(stats.instructions_executed <= 65_536);
    assert!(stats.workitems_executed <= 4096);
    assert!(!stats.hit_endpgm);
    unsafe {
        assert_eq!(*((arena.base_va() + 4096 * 3) as *const u64), 0);
    }
}

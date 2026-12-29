use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
use drv_apple_m5_gpu::isa::{CDM_OP_COMPUTE_LAUNCH, CDM_OP_STREAM_TERMINATE, M5_SIMDGROUP_WIDTH};
use drv_apple_m5_gpu::rtkit::{
    self, AGX_INIT_DATA_MAGIC, MBOX_A2I_SEND0, MBOX_A2I_SEND1, MBOX_I2A_CONTROL, MBOX_I2A_EMPTY,
    MBOX_I2A_RECV0, MBOX_I2A_RECV1, RTKIT_EP_AGX_WORK, RTKIT_EP_CRASHLOG, RTKIT_EP_IOREPORT,
    RTKIT_EP_OSLOG, RTKIT_EP_SYSLOG, RTKIT_PROTOCOL_V12, RTKIT_PWR_ON, RtkitMsg,
};
use drv_apple_m5_gpu::uat::{self, AgxUatContext};
use drv_apple_m5_gpu::{
    AGX_RTKIT_ENDPOINTS, AgxWorkQueueKind, AppleGpuSkuDescriptor, RtkitEndpoint, RtkitMgmtMsg,
    RtkitState, new_m5_max_32core_engine, new_m5_max_40core_engine, new_m5_max_engine,
};
use kernel_driver_kit::accel_crtp::AccelHw;
use kernel_driver_kit::rtkit_crtp;
use kernel_hal::{DmaCoherency, FrameAllocator, PhysAddr, VirtAddr};
use std::sync::Arc;
use std::thread;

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
        let mem = vec![0u8; (frames + 8) * 4096].into_boxed_slice();
        let raw = mem.as_ptr() as u64;
        let aligned = (raw + 16383) & !16383;
        let hhdm = 0x4000u64;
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

#[test]
fn uat_maps_and_translates_16k_pages() {
    let mut ctx = AgxUatContext::new(1, 0x1000_0000, 0x1000_4000);
    let pte = ctx
        .map_range(
            0x0010_0000_0000,
            PhysAddr::new(0x8_0000_0000),
            32768,
            true,
            true,
        )
        .expect("16 KiB GPUVM mapping must succeed");
    assert_ne!(pte & uat::UAT_PTE_VALID, 0);
    assert_ne!(pte & uat::UAT_PTE_GPU_CACHED, 0);
    assert_eq!(pte & uat::UAT_PTE_UXN, 0);
    assert_eq!(
        ctx.translate(0x0010_0000_4123),
        Some(PhysAddr::new(0x8_0000_4123))
    );
}

#[test]
fn uat_physical_2level_and_3level_page_tables_in_dma_ram() {
    let mut alloc = MockPhysAllocator::new(64);
    let hhdm = alloc.hhdm;
    let mut ctx = AgxUatContext::new(0, 0, 0);

    let ttbat = ctx
        .bind_physical_tables(&mut alloc, hhdm)
        .expect("allocate real TTB0/TTB1");
    assert!(ctx.is_physical_backed());
    assert_ne!(ttbat.ttb0 & uat::UAT_ADDR_MASK, 0x1_0000_0000);
    assert_ne!(ttbat.ttb1 & uat::UAT_ADDR_MASK, 0x1_0000_4000);
    assert_eq!(ctx.ttb0_phys().as_u64() & 0x3FFF, 0);
    assert_eq!(ctx.ttb1_phys().as_u64() & 0x3FFF, 0);

    // 3-level 16 KiB leaf mapping in TTB0 (64 KiB = 4 x 16 KiB pages)
    let first_pte = ctx
        .map_range_phys(
            0x0002_0000_0000,
            PhysAddr::new(0x0008_4000_0000),
            65536,
            true,
            true,
            false,
            &mut alloc,
        )
        .expect("3-level UAT map_range_phys");
    assert_ne!(first_pte & uat::UAT_PTE_VALID, 0);
    assert_ne!(first_pte & uat::UAT_PTE_TABLE_OR_PAGE, 0);

    let (walked_pte, walked_pa) = ctx
        .walk_physical(0x0002_0000_C345, false)
        .expect("3-level walk must succeed");
    assert_eq!(walked_pa, PhysAddr::new(0x0008_4000_C345));
    assert_ne!(walked_pte & uat::UAT_PTE_GPU_CACHED, 0);
    assert_eq!(
        ctx.translate(0x0002_0000_C345),
        Some(PhysAddr::new(0x0008_4000_C345))
    );
    assert_eq!(ctx.walk_physical(0x0002_0001_0000, false), None);

    // 2-level 32 MiB block mapping in TTB1
    let block_pte =
        AgxUatContext::encode_l1_block_pte(PhysAddr::new(0x000A_0200_0000), true, false, false);
    assert_eq!(block_pte & uat::UAT_PTE_TABLE_OR_PAGE, 0);
    ctx.write_l1_block_pte(0x0010_0200_0000, block_pte, true, &mut alloc)
        .expect("2-level 32 MiB L1 block mapping");
    let (b_pte, b_pa) = ctx
        .walk_physical(0x0010_03AB_CDEF, true)
        .expect("2-level block walk");
    assert_eq!(b_pte, block_pte);
    assert_eq!(b_pa, PhysAddr::new(0x000A_03AB_CDEF));
}

#[test]
fn mock_asc_full_bidirectional_rtkit_v12_boot_and_poll_stamp_no_deadlock() {
    let mut alloc = MockPhysAllocator::new(64);
    let hhdm = alloc.hhdm;

    // 4 KiB mock ASC MMIO mailbox register space
    let mut mbox_mem = vec![0u32; 1024].into_boxed_slice();
    let mbox_va = mbox_mem.as_mut_ptr() as u64;
    // Start with I2A FIFO marked empty
    mbox_mem[(MBOX_I2A_CONTROL as usize) / 4] = MBOX_I2A_EMPTY;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let observed_init_phys = Arc::new(AtomicU64::new(0));
    let observed_init_bg = observed_init_phys.clone();
    let observed_doorbells = Arc::new(AtomicU64::new(0));
    let observed_db_bg = observed_doorbells.clone();

    // Spawn mock Apple Silicon ASC firmware processor thread responding over real A2I/I2A MMIO!
    let asc_thread = thread::spawn(move || {
        let send_i2a = |msg: RtkitMsg| unsafe {
            // Mark FIFO busy/empty while updating the 128-bit RECV0/RECV1 registers
            core::ptr::write_volatile((mbox_va + MBOX_I2A_CONTROL) as *mut u32, MBOX_I2A_EMPTY);
            fence(Ordering::SeqCst);
            core::ptr::write_volatile((mbox_va + MBOX_I2A_RECV0) as *mut u32, msg.msg0 as u32);
            core::ptr::write_volatile(
                (mbox_va + MBOX_I2A_RECV0 + 4) as *mut u32,
                (msg.msg0 >> 32) as u32,
            );
            core::ptr::write_volatile((mbox_va + MBOX_I2A_RECV1) as *mut u32, msg.msg1 as u32);
            core::ptr::write_volatile(
                (mbox_va + MBOX_I2A_RECV1 + 4) as *mut u32,
                (msg.msg1 >> 32) as u32,
            );
            fence(Ordering::Release);
            // Clear MBOX_I2A_EMPTY bit so AP sees the complete 128-bit message
            core::ptr::write_volatile((mbox_va + MBOX_I2A_CONTROL) as *mut u32, 0u32);
        };

        let read_a2i = || unsafe {
            let s0 = (core::ptr::read_volatile((mbox_va + MBOX_A2I_SEND0) as *const u32) as u64)
                | ((core::ptr::read_volatile((mbox_va + MBOX_A2I_SEND0 + 4) as *const u32) as u64)
                    << 32);
            let s1 = (core::ptr::read_volatile((mbox_va + MBOX_A2I_SEND1) as *const u32) as u64)
                | ((core::ptr::read_volatile((mbox_va + MBOX_A2I_SEND1 + 4) as *const u32) as u64)
                    << 32);
            (s0, s1)
        };

        let mut last_s0 = 0u64;
        let mut last_s1 = u64::MAX;
        let mut next_completion_stamp = 1u64;

        while !stop_bg.load(Ordering::Relaxed) {
            // Read-only A2I observation (ASC never writes A2I registers -> zero concurrent writers).
            let (s0, s1) = read_a2i();
            fence(Ordering::Acquire);
            let (s0_chk, s1_chk) = read_a2i();
            if s0 != 0 && s0 == s0_chk && s1 == s1_chk && (s0 != last_s0 || s1 != last_s1) {
                last_s0 = s0;
                last_s1 = s1;
                let msg = RtkitMsg { msg0: s0, msg1: s1 };
                match msg.endpoint() {
                    0x00 => match msg.mgmt_opcode() {
                        Some(RtkitMgmtMsg::Hello) => {
                            send_i2a(RtkitMsg::mgmt_hello_ack(11, RTKIT_PROTOCOL_V12));
                            thread::sleep(std::time::Duration::from_millis(5));
                            let bm = (1u32 << RTKIT_EP_CRASHLOG)
                                | (1u32 << RTKIT_EP_SYSLOG)
                                | (1u32 << RTKIT_EP_IOREPORT)
                                | (1u32 << RTKIT_EP_OSLOG);
                            send_i2a(RtkitMsg::mgmt_epmap(0, bm, true));
                        }
                        Some(RtkitMgmtMsg::StartEp) => {
                            let ep = ((msg.msg0 >> 32) & 0xFF) as u8;
                            if let Some(rtep) = RtkitEndpoint::from_u8(ep) {
                                if matches!(
                                    rtep,
                                    RtkitEndpoint::Crashlog
                                        | RtkitEndpoint::Syslog
                                        | RtkitEndpoint::IoReporter
                                        | RtkitEndpoint::OsLog
                                ) {
                                    send_i2a(RtkitMsg::sys_buffer_request(rtep, 1));
                                } else {
                                    send_i2a(RtkitMsg::mgmt_start_ep_ack(ep));
                                }
                            }
                        }
                        Some(RtkitMgmtMsg::PowerState) => {
                            send_i2a(RtkitMsg::mgmt_power_state_ack(RTKIT_PWR_ON));
                        }
                        _ => {}
                    },
                    ep if matches!(
                        ep,
                        RTKIT_EP_CRASHLOG
                            | RTKIT_EP_SYSLOG
                            | RTKIT_EP_IOREPORT
                            | RTKIT_EP_OSLOG
                    ) =>
                    {
                        send_i2a(RtkitMsg::mgmt_start_ep_ack(ep));
                    }
                    ep if ep == RTKIT_EP_AGX_WORK => {
                        let op = (msg.msg0 >> 56) & 0xFF;
                        if op == rtkit::AGX_MSG_INIT_DATA {
                            observed_init_bg
                                .store(msg.msg0 & 0x00FF_FFFF_FFFF_FFFF, Ordering::Release);
                        } else {
                            observed_db_bg.fetch_add(1, Ordering::Relaxed);
                            let st = next_completion_stamp;
                            next_completion_stamp += 1;
                            send_i2a(RtkitMsg::agx_stamp_complete(st));
                        }
                    }
                    _ => {}
                }
            }
            thread::yield_now();
        }
    });

    let mut gpu = new_m5_max_engine::<DummyCoherent>(Some(mbox_va));
    let init = gpu
        .hw
        .init_hardware(&mut alloc, hhdm, 10_000_000)
        .expect("full bidirectional RTKit v12 boot must succeed");

    assert_eq!(init.magic, AGX_INIT_DATA_MAGIC);
    assert_eq!(init.version, RTKIT_PROTOCOL_V12 as u32);
    assert_eq!(init.ttbat_phys, gpu.hw.ttbat_phys().as_u64());
    assert_ne!(init.work_ring_phys, 0);
    assert_ne!(init.stamp_base_phys, 0);
    assert_ne!(init.crashlog_phys, 0);
    assert_ne!(init.syslog_phys, 0);
    assert_ne!(init.ioreport_phys, 0);
    assert_eq!(gpu.hw.asc.state(), RtkitState::Ready);
    for _ in 0..10_000 {
        if observed_init_phys.load(Ordering::Acquire) != 0 {
            break;
        }
        thread::yield_now();
    }
    assert_ne!(observed_init_phys.load(Ordering::Acquire), 0);

    // Simulate real ASC hardware FIFO pop after `init_hardware()` consumed the final
    // `IOP_PWR_ACK` message so `poll_stamp()` waits for the new `agx_stamp_complete`
    // rather than racing a stale `I2A_CONTROL == 0` against `send_i2a` writes.
    unsafe {
        core::ptr::write_volatile((mbox_va + MBOX_I2A_CONTROL) as *mut u32, MBOX_I2A_EMPTY);
    }
    fence(Ordering::SeqCst);

    // Now submit a real CDM compute dispatch and verify `poll_stamp()` genuinely completes
    // via incoming `MBOX_I2A_RECV0`/`MBOX_I2A_CONTROL` (zero deadlock!) and stamps DMA memory!
    let pkt = gpu
        .hw
        .submit_compute_cdm(
            1,
            0x0010_0004_0000,
            0x0010_0008_0000,
            [512, 1, 1],
            [32, 1, 1],
            2048,
            48,
        )
        .expect("live ASC CDM dispatch must complete without deadlock");
    assert_eq!(pkt.stamp_value, 1);
    assert_eq!(gpu.hw.asc.completed_stamp(), 1);
    assert_eq!(observed_doorbells.load(Ordering::Relaxed), 1);

    // Verify DMA stamp memory was stamped with `1`!
    let dma_stamp =
        unsafe { core::ptr::read_volatile(hhdm.wrapping_add(init.stamp_base_phys) as *const u64) };
    assert_eq!(dma_stamp, 1);

    // Verify hardware 128-byte CDM command stream was encoded cleanly!
    let stream = gpu.hw.last_cdm_stream().expect("CDM stream recorded");
    assert!(stream.is_valid());
    assert_eq!(stream.header.block_type, CDM_OP_COMPUTE_LAUNCH);
    assert_eq!(stream.terminator_op, CDM_OP_STREAM_TERMINATE);
    assert_eq!(stream.usc.usc_shader_addr, 0x0010_0004_0000);

    stop.store(true, Ordering::Relaxed);
    asc_thread.join().expect("mock ASC thread exit");
}

#[test]
fn m5_engine_submits_rtkit_work_and_completes_stamp() {
    let mut gpu = new_m5_max_engine::<DummyCoherent>(None);
    let iova = gpu
        .map_vmo(PhysAddr::new(0x9_0000_0000), 65536, true)
        .expect("vmo map");
    let fence = gpu.submit_and_wait(0, iova, 64).expect("rtkit submit");
    assert_eq!(fence, 1);
    let entry = gpu.hw.asc.last_entry().expect("work entry recorded");
    assert_eq!(entry.cmd_gpuva, iova);
    assert_eq!(entry.stamp_value, 1);
}

#[test]
fn rtkit_v12_handshake_starts_agx_firmware_endpoint() {
    let mut gpu = new_m5_max_engine::<DummyCoherent>(None);
    assert_eq!(gpu.hw.asc.state(), RtkitState::Reset);
    let ver = gpu
        .hw
        .boot_rtkit_handshake()
        .expect("RTKit v12 handshake must succeed");
    assert_eq!(ver, rtkit::RTKIT_PROTOCOL_V12);
    assert_eq!(gpu.hw.asc.state(), RtkitState::Ready);
    assert!(gpu.hw.asc.is_endpoint_started(RtkitEndpoint::AgxFirmware));
    assert!(gpu.hw.asc.is_endpoint_started(RtkitEndpoint::Crashlog));
    assert!(gpu.hw.asc.is_endpoint_started(RtkitEndpoint::Syslog));
    assert!(gpu.hw.asc.is_endpoint_started(RtkitEndpoint::IoReporter));
    assert!(gpu.hw.asc.is_endpoint_started(RtkitEndpoint::OsLog));

    let hist = gpu.hw.asc.tx_history();
    assert_eq!(hist[0].mgmt_opcode(), Some(RtkitMgmtMsg::Hello));
    assert_eq!(
        hist[hist.len() - 1].mgmt_opcode(),
        Some(RtkitMgmtMsg::PowerState)
    );
}

#[test]
fn cdm_compute_dispatch_builds_packet_submits_ring_and_completes_stamp() {
    let mut gpu = new_m5_max_engine::<DummyCoherent>(None);
    let shader_iova = gpu
        .map_vmo(PhysAddr::new(0xA_0000_0000), 16384, false)
        .expect("map shader");
    let uniform_iova = gpu
        .map_vmo(PhysAddr::new(0xA_0010_0000), 16384, true)
        .expect("map uniform");

    let pkt = gpu
        .hw
        .submit_compute_cdm(
            2,
            shader_iova,
            uniform_iova,
            [1024, 1, 1],
            [32, 1, 1],
            4096,
            64,
        )
        .expect("CDM compute dispatch must succeed");

    assert_eq!(gpu.hw.asc.protocol_version(), rtkit::RTKIT_PROTOCOL_V12);
    assert_eq!(pkt.usc_shader_iova, shader_iova);
    assert_eq!(pkt.uniform_buf_iova, uniform_iova);
    assert_eq!(pkt.grid_dim, [1024, 1, 1]);
    assert_eq!(pkt.threadgroup_dim, [32, 1, 1]);
    assert_eq!(pkt.simdgroup_size, M5_SIMDGROUP_WIDTH);
    assert_eq!(pkt.flags, AgxWorkQueueKind::ComputeCdm.as_u16());
    assert_eq!(pkt.stamp_value, 1);
    assert!(gpu.hw.asc.poll_stamp(pkt.stamp_value));
    assert_eq!(gpu.hw.last_cdm_packet(), Some(&pkt));
    assert!(gpu.hw.last_cdm_stream().unwrap().is_valid());

    let entry = gpu.hw.asc.last_entry().expect("AGX ring entry recorded");
    assert_eq!(entry.queue_id, 2);
    assert_eq!(entry.flags, AgxWorkQueueKind::ComputeCdm.as_u16());
    assert_eq!(entry.cmd_gpuva, shader_iova);
    assert_eq!(entry.cmd_len, 64);
    assert_eq!(entry.stamp_gpuva, pkt.stamp_iova);
    assert_eq!(entry.stamp_value, pkt.stamp_value);
}

#[test]
fn apple_gpu_sku_descriptors_32core_and_40core_m5_max_and_rtkit_crtp_parity() {
    let sku32 = AppleGpuSkuDescriptor::M5_MAX_32CORE;
    let sku40 = AppleGpuSkuDescriptor::M5_MAX_40CORE;

    assert!(sku32.is_valid());
    assert_eq!(sku32.gpu_cores, 32);
    assert_eq!(sku32.neural_accelerators, 32);
    assert!(sku32.per_core_neural_accelerators);
    assert_eq!(sku32.memory_bandwidth_gbps, 460);
    assert_eq!(sku32.memory_bus_width_bits, 384);
    assert!(sku32.fusion_architecture);
    assert_eq!(sku32.die_count, 2);
    assert_eq!(sku32.cores_per_die, 16);
    assert!(sku32.inter_die_coherent);
    assert!(sku32.hw_ray_tracing);
    assert!(sku32.dynamic_caching_gen2);
    assert_eq!(sku32.total_simd_lanes(), 32 * 32);

    assert!(sku40.is_valid());
    assert_eq!(sku40.gpu_cores, 40);
    assert_eq!(sku40.neural_accelerators, 40);
    assert!(sku40.per_core_neural_accelerators);
    assert_eq!(sku40.memory_bandwidth_gbps, 614);
    assert_eq!(sku40.memory_bus_width_bits, 512);
    assert!(sku40.fusion_architecture);
    assert_eq!(sku40.die_count, 2);
    assert_eq!(sku40.cores_per_die, 20);
    assert!(sku40.inter_die_coherent);
    assert!(sku40.hw_ray_tracing);
    assert!(sku40.dynamic_caching_gen2);
    assert_eq!(sku40.total_simd_lanes(), 40 * 32);

    assert_eq!(AppleGpuSkuDescriptor::from_gpu_cores(32), Some(sku32));
    assert_eq!(AppleGpuSkuDescriptor::from_gpu_cores(40), Some(sku40));
    assert_eq!(AppleGpuSkuDescriptor::from_gpu_cores(10), None);

    let gpu32 = new_m5_max_32core_engine::<DummyCoherent>(None, 64 * 1024 * 1024 * 1024);
    assert_eq!(gpu32.hw.sku(), sku32);
    assert_eq!(gpu32.hw.hw_info().compute_units, 32);

    let gpu40 = new_m5_max_40core_engine::<DummyCoherent>(None, 128 * 1024 * 1024 * 1024);
    assert_eq!(gpu40.hw.sku(), sku40);
    assert_eq!(gpu40.hw.hw_info().compute_units, 40);

    // Verify exact constant and framing reuse from shared kernel_driver_kit::rtkit_crtp
    assert_eq!(rtkit::MBOX_A2I_CONTROL, rtkit_crtp::A2I_CONTROL);
    assert_eq!(rtkit::MBOX_I2A_CONTROL, rtkit_crtp::I2A_CONTROL);
    assert_eq!(rtkit::MBOX_A2I_SEND0, rtkit_crtp::A2I_SEND0);
    assert_eq!(rtkit::MBOX_A2I_SEND1, rtkit_crtp::A2I_SEND1);
    assert_eq!(rtkit::MBOX_I2A_RECV0, rtkit_crtp::I2A_RECV0);
    assert_eq!(rtkit::MBOX_I2A_RECV1, rtkit_crtp::I2A_RECV1);
    assert_eq!(rtkit::MBOX_I2A_EMPTY, rtkit_crtp::CTRL_EMPTY);
    assert_eq!(
        RtkitMsg::mgmt_hello(11, 12).to_core(),
        rtkit_crtp::RtkitMsg::hello(11, 12)
    );
    assert_eq!(
        RtkitMsg::mgmt_start_ep(RTKIT_EP_AGX_WORK).to_core(),
        rtkit_crtp::RtkitMsg::start_ep(RTKIT_EP_AGX_WORK, true)
    );
    assert_eq!(
        RtkitMsg::mgmt_power_state(RTKIT_PWR_ON).to_core(),
        rtkit_crtp::RtkitMsg::iop_pwr_state(rtkit_crtp::RTKIT_PWR_STATE_ON)
    );
    assert!(AGX_RTKIT_ENDPOINTS.iter().any(|e| e.id == RTKIT_EP_AGX_WORK));
}

use drv_nvme::{
    NVME_ADMIN_IDENTIFY, NVME_ADMIN_SET_FEATURES, NVME_CSTS_CFS, NVME_CSTS_RDY,
    NVME_FEAT_NUMBER_OF_QUEUES, NVME_NVM_FLUSH, NVME_NVM_READ, NVME_PAGE_SIZE, NVME_REG_CSTS,
    NvmeCmd, NvmeCqe, NvmeQueue, encode_prp_pair,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

#[test]
fn nvme_sqe_and_cqe_encoding_matches_spec() {
    let id_ctrl = NvmeCmd::identify_controller(0x10_0000).with_cid(1);
    assert_eq!(id_ctrl.opcode(), NVME_ADMIN_IDENTIFY);
    assert_eq!(id_ctrl.cid(), 1);
    assert_eq!(id_ctrl.nsid, 0);
    assert_eq!(id_ctrl.cdw10, 1);

    let set_feat = NvmeCmd::set_features_num_queues(4, 4).with_cid(2);
    assert_eq!(set_feat.opcode(), NVME_ADMIN_SET_FEATURES);
    assert_eq!(set_feat.cdw10, NVME_FEAT_NUMBER_OF_QUEUES as u32);
    assert_eq!(set_feat.cdw11, (3 << 16) | 3);

    let flush = NvmeCmd::nvm_flush(1).with_cid(42);
    assert_eq!(flush.opcode(), NVME_NVM_FLUSH);
    assert_eq!(flush.nsid, 1);
    assert_eq!(flush.cid(), 42);

    let rw =
        NvmeCmd::nvm_rw(NVME_NVM_READ, 1, 0x0000_0001_0000_0010, 8, 0x20_0000, 0).with_cid(99);
    assert_eq!(rw.opcode(), NVME_NVM_READ);
    assert_eq!(rw.cdw10, 0x10);
    assert_eq!(rw.cdw11, 0x1);
    assert_eq!(rw.cdw12, 7); // 8 sectors => NLB = 7

    let cqe_ok = NvmeCqe {
        dw0: 0,
        dw1: 0,
        sq_head_id: 1,
        cid_status: (1 << 16) | 99,
    };
    assert_eq!(cqe_ok.cid(), 99);
    assert_eq!(cqe_ok.phase(), 1);
    assert!(cqe_ok.is_ok());

    let cqe_err = NvmeCqe {
        dw0: 0,
        dw1: 0,
        sq_head_id: 2,
        cid_status: (0x0002 << 17) | (1 << 16) | 99,
    };
    assert!(!cqe_err.is_ok());
    assert_eq!(cqe_err.status(), 2);
}

#[test]
fn prp_pair_math_handles_aligned_and_cross_page_transfers() {
    // Single 512B sector at page start -> PRP2 = 0
    assert_eq!(encode_prp_pair(0x0010_0000, 512), Ok((0x0010_0000, 0)));
    // Full 4 KiB (8 sectors) aligned -> PRP2 = 0
    assert_eq!(encode_prp_pair(0x0010_0000, 4096), Ok((0x0010_0000, 0)));
    // 4 KiB starting at page offset 0x800 -> crosses into 0x0010_1000 via PRP2
    assert_eq!(
        encode_prp_pair(0x0010_0800, 4096),
        Ok((0x0010_0800, 0x0010_1000))
    );
    // 8 KiB aligned -> spans 2 full pages via PRP1 + PRP2
    assert_eq!(
        encode_prp_pair(0x0010_0000, 8192),
        Ok((0x0010_0000, 0x0010_1000))
    );
    // Crossing 3 pages or unaligned 4-byte boundary -> rejected
    assert_eq!(
        encode_prp_pair(0x0010_0800, 8192),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        encode_prp_pair(0x0010_0002, 512),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        encode_prp_pair(0x0010_0000, 0),
        Err(HalError::InvalidAlignment)
    );
}

#[test]
fn cqe_cid_mismatch_and_cfs_fault_are_rejected() {
    let mut regs_buf = vec![0u8; 0x2000];
    let mut sq_buf = vec![0u8; NVME_PAGE_SIZE];
    let mut cq_buf = vec![0u8; NVME_PAGE_SIZE];
    let regs = MmioRegion::new(regs_buf.as_mut_ptr() as u64);

    // Pre-populate CQ[0] with phase=1, status=0, WRONG CID=999
    let bad_cqe = NvmeCqe {
        dw0: 0,
        dw1: 0,
        sq_head_id: 1,
        cid_status: (1 << 16) | 999,
    };
    unsafe {
        core::ptr::write_volatile(cq_buf.as_mut_ptr() as *mut NvmeCqe, bad_cqe);
    }

    let mut q = NvmeQueue::from_virt(sq_buf.as_mut_ptr() as u64, cq_buf.as_mut_ptr() as u64, 1, 7);
    assert_eq!(
        q.submit_and_wait(&regs, 4, NvmeCmd::nvm_flush(1)),
        Err(HalError::Unsupported)
    );

    // Valid CID=8 succeeds
    let good_cqe = NvmeCqe {
        dw0: 0,
        dw1: 0,
        sq_head_id: 2,
        cid_status: (1 << 16) | 8,
    };
    unsafe {
        core::ptr::write_volatile((cq_buf.as_mut_ptr() as *mut NvmeCqe).add(1), good_cqe);
    }
    assert!(q.submit_and_wait(&regs, 4, NvmeCmd::nvm_flush(1)).is_ok());

    // CSTS.CFS fault bit set -> immediate rejection
    regs.write32(NVME_REG_CSTS, NVME_CSTS_RDY | NVME_CSTS_CFS);
    assert_eq!(
        q.submit_and_wait(&regs, 4, NvmeCmd::nvm_flush(1)),
        Err(HalError::Unsupported)
    );
}

#[test]
fn nvme_queue_full_ring_wrap_and_phase_flip_keeps_cid_in_sync() {
    use drv_nvme::{NVME_NVM_WRITE, QUEUE_DEPTH};

    let mut regs_buf = vec![0u8; 0x2000];
    let mut sq_buf = vec![0u8; NVME_PAGE_SIZE];
    let mut cq_buf = vec![0u8; NVME_PAGE_SIZE];
    let regs = MmioRegion::new(regs_buf.as_mut_ptr() as u64);

    let mut q = NvmeQueue::from_virt(sq_buf.as_mut_ptr() as u64, cq_buf.as_mut_ptr() as u64, 1, 100);
    let cq_slice = unsafe {
        core::slice::from_raw_parts_mut(cq_buf.as_mut_ptr() as *mut NvmeCqe, QUEUE_DEPTH)
    };

    // Simulate >2 full wraps across phase 1 -> 0 -> 1 cleanly without stale-CID desync.
    for step in 0..(QUEUE_DEPTH * 2 + 4) {
        let slot = step % QUEUE_DEPTH;
        let expected_phase = if ((step / QUEUE_DEPTH) % 2) == 0 { 1u32 } else { 0u32 };
        let cid = (100 + step) as u32;
        cq_slice[slot] = NvmeCqe {
            dw0: 0,
            dw1: 0,
            sq_head_id: ((slot + 1) % QUEUE_DEPTH) as u32,
            cid_status: (expected_phase << 16) | cid,
        };
        let cqe = q
            .submit_and_wait(
                &regs,
                4,
                NvmeCmd::nvm_rw(NVME_NVM_WRITE, 1, 2048 + (step as u64) * 8, 8, 0x4100_0000, 0),
            )
            .expect("wrapped write completion matches CID & phase");
        assert_eq!(cqe.cid(), cid as u16);
        assert!(cqe.is_ok());
    }
}

#[test]
fn nvme_prp_64k_single_command_encodes_list_and_executes_detached_io() {
    use drv_nvme::{
        NVME_NVM_WRITE, NvmeHw, NvmePrpList, QUEUE_DEPTH, encode_prp_64k,
    };
    use kernel_hal::{DmaCoherency, VirtAddr};

    struct TestDma;
    impl DmaCoherency for TestDma {
        const COHERENT: bool = true;
        fn clean_for_device(_: VirtAddr, _: usize) {}
        fn invalidate_from_device(_: VirtAddr, _: usize) {}
    }

    let mut prp_list = NvmePrpList::zeroed();
    let mut page_pas = [0u64; 16];
    for (i, slot) in page_pas.iter_mut().enumerate() {
        // Non-contiguous physical pages to prove PRP list scatters across all 16 entries.
        *slot = 0x2000_0000 + ((15 - i) as u64) * 0x2000;
    }
    let prp_list_phys = 0x1000_8000u64;
    let (prp1, prp2) = encode_prp_64k(&page_pas, prp_list_phys, &mut prp_list).unwrap();
    assert_eq!(prp1, page_pas[0]);
    assert_eq!(prp2, prp_list_phys);
    assert_eq!(&prp_list.entries[..15], &page_pas[1..16]);
    assert_eq!(prp_list.entries[15], 0);

    let mut bad = page_pas;
    bad[7] |= 0x200;
    assert_eq!(
        encode_prp_64k(&bad, prp_list_phys, &mut prp_list),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        encode_prp_64k(&page_pas, 0x1000_8004, &mut prp_list),
        Err(HalError::InvalidAlignment)
    );

    let mut regs_buf = vec![0u8; 0x2000];
    let mut sq_buf = vec![0u8; NVME_PAGE_SIZE];
    let mut cq_buf = vec![0u8; NVME_PAGE_SIZE];
    let regs = MmioRegion::new(regs_buf.as_mut_ptr() as u64);
    let admin_q = NvmeQueue::from_virt(0, 0, 0, 1);
    let io_q = NvmeQueue::from_virt(sq_buf.as_mut_ptr() as u64, cq_buf.as_mut_ptr() as u64, 1, 50);

    let cq_slice = unsafe {
        core::slice::from_raw_parts_mut(cq_buf.as_mut_ptr() as *mut NvmeCqe, QUEUE_DEPTH)
    };
    let sq_slice = unsafe {
        core::slice::from_raw_parts(sq_buf.as_ptr() as *const NvmeCmd, QUEUE_DEPTH)
    };
    cq_slice[0] = NvmeCqe {
        dw0: 0,
        dw1: 0,
        sq_head_id: 1,
        cid_status: (1 << 16) | 50,
    };
    cq_slice[1] = NvmeCqe {
        dw0: 0,
        dw1: 0,
        sq_head_id: 2,
        cid_status: (1 << 16) | 51,
    };

    let mut hw = NvmeHw::with_detached_io(
        regs,
        4,
        admin_q,
        io_q,
        (&raw mut prp_list) as usize as u64,
        prp_list_phys,
        512,
        8192,
    );
    hw.write_64k_prp::<TestDma>(2048, &page_pas, 0x8000_0000).unwrap();
    let w_cmd = sq_slice[0];
    assert_eq!(w_cmd.opcode(), NVME_NVM_WRITE);
    assert_eq!(w_cmd.prp1, page_pas[0]);
    assert_eq!(w_cmd.prp2, prp_list_phys);
    assert_eq!(w_cmd.cdw10, 2048);
    assert_eq!(w_cmd.cdw12, 127); // 128 * 512B = 64 KiB -> NLB = 127

    hw.read_64k_prp::<TestDma>(2048, &page_pas, 0x8000_0000).unwrap();
    let r_cmd = sq_slice[1];
    assert_eq!(r_cmd.opcode(), NVME_NVM_READ);
    assert_eq!(r_cmd.prp1, page_pas[0]);
    assert_eq!(r_cmd.prp2, prp_list_phys);
    assert_eq!(r_cmd.cdw10, 2048);
    assert_eq!(r_cmd.cdw12, 127);

    // Out-of-bounds LBA or unaligned buffer VA rejects cleanly.
    assert_eq!(
        hw.read_64k_prp::<TestDma>(8100, &page_pas, 0x8000_0000),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        hw.write_64k_prp::<TestDma>(2048, &page_pas, 0x8000_0800),
        Err(HalError::InvalidAlignment)
    );
}

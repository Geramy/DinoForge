use core::mem::{size_of, size_of_val};
use core::sync::atomic::Ordering;
use drv_amdgpu::firmware::{
    AmdFwKind, CommonFirmwareHeader, ExtendedFirmwareHeader, PSP_C2P_RESP_READY,
    PSP_C2PMSG_35_REL_OFF, PSP_CMD_LOAD_IP_FW, PSP_CMD_LOAD_TOC, PSP_CMD_SETUP_TMR,
    PspBootSequence, build_synthetic_firmware, crc32_ieee, parse_gfx_v2_0, parse_linux_firmware,
    parse_mes_v1_0, parse_psp_v2_0, parse_rlc_v2_2,
};
use drv_amdgpu::gpuvm::{
    GpuVmSpace, MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_HI32_OFF,
    MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32_OFF, MM_GCVM_INVALIDATE_ENG17_ACK_OFF,
    MM_GCVM_INVALIDATE_ENG17_REQ_OFF, PTE_EXECUTABLE, PTE_MTYPE_CC, PTE_MTYPE_NC, PTE_READABLE,
    PTE_SNOOPED, PTE_SYSTEM, PTE_VALID, PTE_WRITEABLE, VM_CONTEXT_CNTL_DEPTH_4LEVEL,
    VM_CONTEXT_CNTL_ENABLE, VM_INV_L1_PTES, VM_INV_L2_PDE2, VM_INV_L2_PTES,
};
use drv_amdgpu::ip_discovery::{
    self, HW_ID_DCN, HW_ID_GC, HW_ID_IH, HW_ID_MES, HW_ID_PSP, HW_ID_SDMA0, IP_DISCOVERY_SIG,
    IpRecord, MAX_DISCOVERED_IPS, build_synthetic_discovery, discovery_checksum, parse_ip_discovery,
    read_discovery_from_vram,
};
use drv_amdgpu::queues::{
    self, CP_HQD_AQL_CONTROL_EN, CP_HQD_DOORBELL_EN, Gfx9ComputeMqd,
    HSA_PACKET_TYPE_KERNEL_DISPATCH, HsaAqlDispatchPacket, IV_CLIENTID_GRBM_CP, IV_CLIENTID_SDMA0,
    IV_SRCID_GFX_EOP, IV_SRCID_SDMA_TRAP, IhIvEntry, MES_API_FRAME_BYTES, MES_API_FRAME_DWORDS,
    MES_API_TYPE_SCH, MES_QUEUE_TYPE_COMPUTE, MES_SCH_API_ADD_QUEUE, MQD_HEADER_MAGIC,
    MesAddQueuePacket, SDMA_OP_CONST_FILL, SDMA_OP_COPY, SDMA_OP_FENCE, V11ComputeMqd,
    encode_sdma_const_fill, encode_sdma_copy_linear, encode_sdma_fence,
};
use drv_amdgpu::*;
use drv_pci::PciDevice;
use kernel_driver_kit::accel_crtp::{AccelEngine, AccelHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::{DmaCoherency, FrameAllocator, HalError, PhysAddr, VirtAddr};
use std::boxed::Box;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::vec;

struct DummyCoherent;
impl DmaCoherency for DummyCoherent {
    const COHERENT: bool = true;
    fn clean_for_device(_: VirtAddr, _: usize) {}
    fn invalidate_from_device(_: VirtAddr, _: usize) {}
}

/// Mock physical RAM + bump FrameAllocator backed by heap-allocated 4 KiB-aligned pages.
struct MockPhysAllocator {
    _mem: Box<[u8]>,
    base_va: u64,
    hhdm: u64,
    next_frame: usize,
    total_frames: usize,
}

impl MockPhysAllocator {
    fn new(frames: usize) -> Self {
        let total_bytes = (frames + 2) * 4096;
        let mem = vec![0u8; total_bytes].into_boxed_slice();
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

    fn hhdm_offset(&self) -> u64 {
        self.hhdm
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
fn ip_discovery_parses_gfx1151_offset10_checksum_128_ips_and_vram_read() {
    assert_eq!(MAX_DISCOVERED_IPS, 128);
    let strix_ips = [
        IpRecord::new(HW_ID_GC, 0, 0, 11, 5, 1, &[0x0000_1260, 0x0000_A000]),
        IpRecord::new(HW_ID_SDMA0, 0, 0, 6, 1, 1, &[0x0000_4980]),
        IpRecord::new(HW_ID_IH, 0, 0, 6, 1, 0, &[0x0000_4280]),
        IpRecord::new(HW_ID_DCN, 0, 0, 3, 5, 1, &[0x0000_00C0]),
        IpRecord::new(HW_ID_PSP, 0, 0, 14, 0, 1, &[0x0001_6000]),
        IpRecord::new(HW_ID_MES, 0, 0, 11, 0, 3, &[0x0000_9800]),
    ];

    let mut blob = [0u8; 512];
    let written = build_synthetic_discovery(2, 0, &strix_ips, &mut blob)
        .expect("synthetic IP discovery build must succeed");

    assert_eq!(
        u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]),
        IP_DISCOVERY_SIG
    );
    // Verify checksum explicitly covers offset 10..written (including binary_size field at 10..12).
    let stored_cksum = u16::from_le_bytes([blob[8], blob[9]]);
    assert_eq!(stored_cksum, discovery_checksum(&blob[10..written]));

    let table = parse_ip_discovery(&blob[..written]).expect("valid table must parse");
    assert_eq!(table.len(), 6);
    assert_eq!(table.gc_version(), Some((11, 5, 1)));
    assert_eq!(table.mmio_base_bytes(HW_ID_GC, 0, 0), Some(0x1260 * 4));
    assert_eq!(table.mmio_base_bytes(HW_ID_GC, 0, 1), Some(0xA000 * 4));
    assert_eq!(table.mmio_base_bytes(HW_ID_SDMA0, 0, 0), Some(0x4980 * 4));
    assert_eq!(table.mmio_base_bytes(HW_ID_PSP, 0, 0), Some(0x1_6000 * 4));
    assert_eq!(table.mmio_base_bytes(HW_ID_IH, 0, 0), Some(0x4280 * 4));
    assert_eq!(table.mmio_base_bytes(HW_ID_DCN, 0, 0), Some(0x00C0 * 4));
    assert_eq!(table.mmio_base_bytes(HW_ID_MES, 0, 0), Some(0x9800 * 4));

    // Corrupt a payload byte and verify checksum rejection.
    let mut corrupt = blob;
    corrupt[written - 1] ^= 0xFF;
    assert!(parse_ip_discovery(&corrupt[..written]).is_none());

    // Corrupt signature and verify rejection.
    let mut bad_sig = blob;
    bad_sig[0] = 0xAA;
    assert!(parse_ip_discovery(&bad_sig[..written]).is_none());

    // Test read_discovery_from_vram() at vram_size - 64 KiB!
    let mut fake_vram = vec![0u8; 128 * 1024];
    let tmr_off = fake_vram.len() - 64 * 1024;
    fake_vram[tmr_off..tmr_off + written].copy_from_slice(&blob[..written]);
    let vram_mmio = MmioRegion::new(fake_vram.as_ptr() as u64);
    let vram_table = read_discovery_from_vram(vram_mmio, fake_vram.len() as u64)
        .expect("VRAM IP discovery read must succeed");
    assert_eq!(vram_table.gc_version(), Some((11, 5, 1)));
    assert_eq!(vram_table.len(), 6);

    // Verify >32 IPs (e.g., 64 IPs for multi-XCD CDNA4) parse cleanly up to 128.
    let mut many_ips = [IpRecord::EMPTY; 64];
    for (i, rec) in many_ips.iter_mut().enumerate() {
        *rec = IpRecord::new(HW_ID_GC, 0, i as u8, 9, 5, 0, &[0x2000 + i as u32]);
    }
    let mut big_blob = vec![0u8; 4096];
    let big_len =
        build_synthetic_discovery(2, 0, &many_ips, &mut big_blob).expect("64-IP discovery build");
    let big_table = parse_ip_discovery(&big_blob[..big_len]).expect("64-IP parse");
    assert_eq!(big_table.len(), 64);
    assert_eq!(
        big_table.mmio_base_bytes(HW_ID_GC, 63, 0),
        Some((0x2000 + 63) * 4)
    );
}

#[test]
fn linux_firmware_ieee_crc32_extended_headers_and_psp_boot_sequence() {
    assert_eq!(size_of::<CommonFirmwareHeader>(), 32);

    // Standard IEEE 802.3 CRC32 check vector: crc32_ieee(b"123456789") == 0xCBF43926
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    let payload = [0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x51, 0xCA, 0xFE];
    let mut fw_buf = [0u8; 256];
    let fw_len = build_synthetic_firmware(11, 5, 0x0001_0042, &payload, &mut fw_buf)
        .expect("synthetic firmware build");

    let parsed = parse_linux_firmware(&fw_buf[..fw_len]).expect("firmware parse");
    assert_eq!(parsed.ip_version_major, 11);
    assert_eq!(parsed.ip_version_minor, 5);
    assert_eq!(parsed.ucode_version, 0x0001_0042);
    assert_eq!(parsed.ucode, &payload);
    assert_eq!(parsed.header.crc32, crc32_ieee(&payload));
    assert!(parsed.verify_dword_checksum());
    assert!(parsed.verify_crc32());

    // Extended gfx_firmware_header_v2_0
    let gfx_ext = parse_gfx_v2_0(&fw_buf[..fw_len]).expect("gfx v2_0 parse");
    assert_eq!(gfx_ext.ucode_feature_version, 0x28);
    assert_eq!(gfx_ext.ucode_offset_bytes, 64);
    assert_eq!(gfx_ext.ucode_size_bytes, payload.len() as u32);
    assert!(matches!(
        parsed.parse_extended_header(AmdFwKind::GcMec).unwrap(),
        ExtendedFirmwareHeader::GfxV2_0(_)
    ));

    // Extended mes_firmware_header_v1_0
    let mut mes_buf = [0u8; 128];
    mes_buf[0..4].copy_from_slice(&128u32.to_le_bytes());
    mes_buf[4..8].copy_from_slice(&64u32.to_le_bytes());
    mes_buf[8..10].copy_from_slice(&1u16.to_le_bytes());
    mes_buf[10..12].copy_from_slice(&0u16.to_le_bytes());
    mes_buf[20..24].copy_from_slice(&64u32.to_le_bytes());
    mes_buf[24..28].copy_from_slice(&64u32.to_le_bytes());
    mes_buf[32..36].copy_from_slice(&0x0011_0003u32.to_le_bytes()); // mes_ucode_version
    mes_buf[56..60].copy_from_slice(&0xDEAD_0000u32.to_le_bytes()); // mes_uc_start_addr_lo
    let mes_ext = parse_mes_v1_0(&mes_buf).expect("mes v1_0");
    assert_eq!(mes_ext.mes_ucode_version, 0x0011_0003);
    assert_eq!(mes_ext.mes_uc_start_addr_lo, 0xDEAD_0000);

    // Extended rlc_firmware_header_v2_2
    let mut rlc_buf = [0u8; 256];
    rlc_buf[0..4].copy_from_slice(&256u32.to_le_bytes());
    rlc_buf[4..8].copy_from_slice(&148u32.to_le_bytes());
    rlc_buf[8..10].copy_from_slice(&2u16.to_le_bytes());
    rlc_buf[10..12].copy_from_slice(&2u16.to_le_bytes());
    rlc_buf[132..136].copy_from_slice(&4096u32.to_le_bytes()); // rlc_iram_ucode_size_bytes
    rlc_buf[140..144].copy_from_slice(&8192u32.to_le_bytes()); // rlc_dram_ucode_size_bytes
    let rlc_ext = parse_rlc_v2_2(&rlc_buf).expect("rlc v2_2");
    assert_eq!(rlc_ext.rlc_iram_ucode_size_bytes, 4096);
    assert_eq!(rlc_ext.rlc_dram_ucode_size_bytes, 8192);

    // Extended psp_firmware_header_v2_0
    let mut psp_buf = [0u8; 128];
    psp_buf[0..4].copy_from_slice(&128u32.to_le_bytes());
    psp_buf[4..8].copy_from_slice(&68u32.to_le_bytes()); // 36 + 2*16
    psp_buf[8..10].copy_from_slice(&2u16.to_le_bytes());
    psp_buf[10..12].copy_from_slice(&0u16.to_le_bytes());
    psp_buf[32..36].copy_from_slice(&2u32.to_le_bytes()); // 2 bin descs
    psp_buf[36..40].copy_from_slice(&6u32.to_le_bytes()); // fw_type=MEC
    psp_buf[40..44].copy_from_slice(&0x55u32.to_le_bytes()); // fw_version
    psp_buf[52..56].copy_from_slice(&68u32.to_le_bytes()); // fw_type=MES
    let psp_ext = parse_psp_v2_0(&psp_buf).expect("psp v2_0");
    assert_eq!(psp_ext.bin_descriptors().len(), 2);
    assert_eq!(psp_ext.bin_descriptors()[0].fw_type, 6);
    assert_eq!(psp_ext.bin_descriptors()[1].fw_type, 68);

    // Truncated blob must be rejected.
    assert!(parse_linux_firmware(&fw_buf[..fw_len - 2]).is_err());
    assert!(parse_linux_firmware(&fw_buf[..16]).is_err());

    // Build full PSP boot sequence for gc_11_5_1.
    let seq = PspBootSequence::build_gfx_boot(
        PhysAddr::new(0x0002_0000),
        4096,
        PhysAddr::new(0x0100_0000), // 1 MiB aligned TMR
        16 * 1024 * 1024,
        &[
            (AmdFwKind::GcPfp, PhysAddr::new(0x0200_0000), 65536),
            (AmdFwKind::GcMe, PhysAddr::new(0x0201_0000), 65536),
            (AmdFwKind::GcMec, PhysAddr::new(0x0202_0000), 131072),
            (AmdFwKind::GcRlc, PhysAddr::new(0x0204_0000), 65536),
            (AmdFwKind::GcMes, PhysAddr::new(0x0205_0000), 131072),
            (AmdFwKind::Sdma, PhysAddr::new(0x0207_0000), 32768),
        ],
    )
    .expect("PSP boot sequence");

    assert_eq!(seq.len(), 8);
    assert_eq!(seq.commands()[0].cmd_id, PSP_CMD_LOAD_TOC);
    assert_eq!(seq.commands()[1].cmd_id, PSP_CMD_SETUP_TMR);
    assert_eq!(seq.commands()[2].cmd_id, PSP_CMD_LOAD_IP_FW);
    assert_eq!(seq.commands()[2].fw_type, AmdFwKind::GcPfp.psp_fw_type());
    assert_eq!(seq.commands()[6].fw_type, AmdFwKind::GcMes.psp_fw_type());
    assert_eq!(seq.commands()[7].fw_type, AmdFwKind::Sdma.psp_fw_type());

    let ring_entry = seq
        .build_ring_entry(2, PhysAddr::new(0x0003_0000), PhysAddr::new(0x0003_1000))
        .expect("ring entry");
    assert_eq!(ring_entry.cmd_buf_addr_lo, 0x0003_0000);
    assert_eq!(ring_entry.fence_value, 3);
    assert_eq!(ring_entry.fence_addr_lo, 0x0003_1000);

    // Unaligned TMR must fail.
    let mut bad_seq = PspBootSequence::new();
    assert_eq!(
        bad_seq.push_setup_tmr(PhysAddr::new(0x0100_1000), 4096),
        Err(HalError::InvalidAlignment)
    );
}

#[test]
fn gpuvm_4level_maps_translates_and_builds_vm_context_regs() {
    // Coherent unified-memory space (Strix Halo style)
    let mut vm = GpuVmSpace::new(0x0004_0000_0000, true);
    let first_pte = vm
        .map_4k_range(
            0x0001_0020_0000,
            PhysAddr::new(0x0008_1000_0000),
            16 * 1024, // 4 pages
            true,
            true,
        )
        .expect("4-level map_4k_range");

    assert_ne!(first_pte & PTE_VALID, 0);
    assert_ne!(first_pte & PTE_SYSTEM, 0);
    assert_ne!(first_pte & PTE_SNOOPED, 0);
    assert_ne!(first_pte & PTE_READABLE, 0);
    assert_ne!(first_pte & PTE_WRITEABLE, 0);
    assert_ne!(first_pte & PTE_EXECUTABLE, 0);
    assert_eq!(first_pte & (3u64 << 57), PTE_MTYPE_CC);

    // Verify exact 4-level translation across all 4 mapped pages including sub-page offsets.
    assert_eq!(
        vm.translate(0x0001_0020_0123),
        Some(PhysAddr::new(0x0008_1000_0123))
    );
    assert_eq!(
        vm.translate(0x0001_0020_3ABC),
        Some(PhysAddr::new(0x0008_1000_3ABC))
    );
    assert_eq!(vm.translate(0x0001_0020_4000), None);
    assert_eq!(vm.mapped_pages(), 4);
    assert_eq!(vm.allocated_tables(), 4); // PDB2 + PDB1 + PDB0 + PTB

    // Verify hardware 4 KiB table export contains valid PDB2 -> PDB1 PDE.
    let mut root_page = [0u64; 512];
    let root_pa = vm
        .export_table_page(0, &mut root_page)
        .expect("export root");
    assert_eq!(root_pa, PhysAddr::new(0x0004_0000_0000));
    let (pdb2_idx, _, _, _) = GpuVmSpace::split_indices(0x0001_0020_0000);
    assert_ne!(root_page[pdb2_idx as usize] & PTE_VALID, 0);

    // Verify non-coherent VRAM mapping uses MTYPE_NC and read-only clears PTE_WRITEABLE.
    let mut dgpu_vm = GpuVmSpace::new(0x0000_1000_0000, false);
    let ro_pte = dgpu_vm
        .map_4k_range(
            0x0000_0040_0000,
            PhysAddr::new(0x0000_2000_0000),
            4096,
            false,
            false,
        )
        .expect("dGPU map");
    assert_eq!(ro_pte & PTE_WRITEABLE, 0);
    assert_eq!(ro_pte & PTE_EXECUTABLE, 0);
    assert_eq!(ro_pte & PTE_SYSTEM, 0);
    assert_eq!(ro_pte & (3u64 << 57), PTE_MTYPE_NC);

    // Verify VM context registers & TLB invalidate values for VMID 3.
    let regs = vm.build_vm_context_regs(3);
    let expected_pfn = 0x0004_0000_0000u64 >> 12;
    assert_eq!(regs.vmid, 3);
    assert_eq!(regs.page_table_base_addr_lo, expected_pfn as u32);
    assert_eq!(regs.page_table_base_addr_hi, (expected_pfn >> 32) as u32);
    assert_ne!(regs.context_cntl & VM_CONTEXT_CNTL_ENABLE, 0);
    assert_ne!(regs.context_cntl & VM_CONTEXT_CNTL_DEPTH_4LEVEL, 0);
    assert_eq!(regs.vm_invalidate_eng_ack_mask, 1 << 3);
    assert_ne!(regs.vm_invalidate_eng_req & (1 << 3), 0);
    assert_ne!(regs.vm_invalidate_eng_req & VM_INV_L1_PTES, 0);
    assert_ne!(regs.vm_invalidate_eng_req & VM_INV_L2_PTES, 0);
    assert_ne!(regs.vm_invalidate_eng_req & VM_INV_L2_PDE2, 0);
}

#[test]
fn gpuvm_physical_ram_tables_support_multi_mib_and_poll_ack() {
    let mut alloc = MockPhysAllocator::new(32);
    let hhdm = alloc.hhdm_offset();

    let mut vm = GpuVmSpace::new(0, true);
    let root_pa = vm
        .bind_physical_tables(&mut alloc, hhdm)
        .expect("bind physical 4-level tables");
    assert!(vm.is_physical_backed());
    assert_eq!(vm.root_phys(), root_pa);

    // Map a 4 MiB contiguous range (1024 x 4 KiB pages, crossing 2 MiB PDB0 boundary!)
    // Far exceeding the old 256-entry cap!
    let four_mib = 4 * 1024 * 1024;
    vm.map_4k_range_phys(
        0x0000_1000_0000,
        PhysAddr::new(0x0002_0000_0000),
        four_mib,
        true,
        true,
        &mut alloc,
    )
    .expect("4 MiB physical GPUVM mapping must succeed");

    assert_eq!(vm.mapped_pages(), 1024);
    assert_eq!(vm.allocated_tables(), 5); // PDB2 + PDB1 + PDB0 + 2 PTBs

    // Verify real hardware table walks in physical DMA RAM at start, middle, and end!
    assert_eq!(
        vm.translate(0x0000_1000_0123),
        Some(PhysAddr::new(0x0002_0000_0123))
    );
    assert_eq!(
        vm.translate(0x0000_1020_0456),
        Some(PhysAddr::new(0x0002_0020_0456))
    );
    assert_eq!(
        vm.translate(0x0000_103F_FABC),
        Some(PhysAddr::new(0x0002_003F_FABC))
    );
    assert_eq!(vm.translate(0x0000_1040_0000), None);

    // Verify MMIO register programming + VM_INVALIDATE_ENG17_ACK polling
    let mmio_len = (MM_GCVM_INVALIDATE_ENG17_ACK_OFF as usize) + 64;
    let mut mmio_mem = vec![0u32; mmio_len / 4];
    // Pre-set VMID 0 ACK bit in mock MMIO
    mmio_mem[(MM_GCVM_INVALIDATE_ENG17_ACK_OFF as usize) / 4] = 1 << 0;
    let mmio = MmioRegion::new(mmio_mem.as_mut_ptr() as u64);
    let regs = vm
        .program_and_invalidate_mmio(mmio, mmio_len, 0, 100)
        .expect("GCVM program + ACK poll");
    assert_eq!(
        mmio_mem[(MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_LO32_OFF as usize) / 4],
        regs.page_table_base_addr_lo
    );
    assert_eq!(
        mmio_mem[(MM_GCVM_CONTEXT0_PAGE_TABLE_BASE_ADDR_HI32_OFF as usize) / 4],
        regs.page_table_base_addr_hi
    );
    assert_eq!(
        mmio_mem[(MM_GCVM_INVALIDATE_ENG17_REQ_OFF as usize) / 4],
        regs.vm_invalidate_eng_req
    );
}

#[test]
fn aql_mes_256b_mqd_sdma_and_ih_packet_codecs() {
    // 1. 64-byte HSA AQL kernel dispatch packet
    assert_eq!(size_of::<HsaAqlDispatchPacket>(), 64);
    let aql = HsaAqlDispatchPacket::new_dispatch(
        3,
        [64, 4, 1],
        [1024, 64, 1],
        256,
        4096,
        0x0001_0000_2000,
        0x0001_0000_4000,
        0x0001_0000_8000,
        true,
    );
    assert_eq!(aql.packet_type(), HSA_PACKET_TYPE_KERNEL_DISPATCH);
    assert_eq!(aql.dimensions(), 3);
    assert_eq!(aql.workgroup_size_x, 64);
    assert_eq!(aql.grid_size_x, 1024);
    assert_eq!(aql.kernel_object, 0x0001_0000_2000);
    assert_eq!(aql.completion_signal, 0x0001_0000_8000);

    // 2. Real 256-byte (64-dword) MES ADD_QUEUE packet with MES_API_STATUS at offset 128
    assert_eq!(size_of::<MesAddQueuePacket>(), MES_API_FRAME_BYTES);
    let mes = MesAddQueuePacket::new_compute_aql(
        42,
        0x0004_0000_0000,
        0x100,
        0x0005_0000_0000,
        0x0005_0000_1000,
        2,
        0x0005_0000_2000,
        0x55AA_1234,
    );
    assert_eq!(mes.header.api_type(), MES_API_TYPE_SCH);
    assert_eq!(mes.header.opcode(), MES_SCH_API_ADD_QUEUE);
    assert_eq!(mes.header.dwsize(), MES_API_FRAME_DWORDS as u32);
    assert_eq!(mes.queue_type, MES_QUEUE_TYPE_COMPUTE);
    assert_eq!(mes.doorbell_offset, 0x100);
    assert_eq!(mes.mqd_addr, 0x0005_0000_0000);
    assert_eq!(mes.wptr_addr, 0x0005_0000_1000);
    assert_eq!(mes.paging_vmid, 2);
    assert_eq!(mes.api_status.api_completion_fence_addr, 0x0005_0000_2000);
    assert_eq!(mes.api_status.api_completion_fence_value, 0x55AA_1234);
    let mes_dwords = mes.to_dwords();
    assert_eq!(mes_dwords.len(), 64);
    assert_eq!(mes_dwords[0], mes.header.raw);
    assert_eq!(mes_dwords[18], 0x100);
    assert_eq!(mes_dwords[19], MES_QUEUE_TYPE_COMPUTE);
    assert_eq!(mes_dwords[32], 0x0000_2000);
    assert_eq!(mes_dwords[33], 0x0000_0005);
    assert_eq!(mes_dwords[34], 0x55AA_1234);

    // 2b. Real V11ComputeMqd & Gfx9ComputeMqd initializers
    let v11_mqd = V11ComputeMqd::init_aql_compute(
        0x0008_0000_0000,
        4096,
        0x0008_0001_0000,
        0x0008_0001_0008,
        0x0008_0002_0000,
        0x40,
        3,
    );
    assert_eq!(v11_mqd.header, MQD_HEADER_MAGIC);
    assert_eq!(v11_mqd.cp_hqd_vmid, 3);
    assert_eq!(v11_mqd.cp_hqd_aql_control, CP_HQD_AQL_CONTROL_EN);
    assert_ne!(v11_mqd.cp_hqd_pq_doorbell_control & CP_HQD_DOORBELL_EN, 0);
    assert_eq!(v11_mqd.cp_hqd_pq_base_lo, (0x0008_0000_0000u64 >> 8) as u32);

    let gfx9_mqd = Gfx9ComputeMqd::init_aql_compute(
        0x0009_0000_0000,
        4096,
        0x0009_0001_0000,
        0x0009_0001_0008,
        0x0009_0002_0000,
        0x20,
        1,
    );
    assert_eq!(gfx9_mqd.header, MQD_HEADER_MAGIC);
    assert_eq!(gfx9_mqd.cp_hqd_aql_control, CP_HQD_AQL_CONTROL_EN);
    assert_eq!(gfx9_mqd.cp_hqd_vmid, 1);

    // 3. SDMA v6/v7 COPY_LINEAR, FENCE, CONST_FILL
    let copy =
        encode_sdma_copy_linear(0x1_0000_0000, 0x2_0000_0000, 4096).expect("sdma copy linear");
    assert_eq!(copy[0] & 0xFF, SDMA_OP_COPY);
    assert_eq!(copy[1], 4095);
    assert_eq!(copy[3], 0x0000_0000);
    assert_eq!(copy[4], 0x0000_0001);
    assert_eq!(copy[5], 0x0000_0000);
    assert_eq!(copy[6], 0x0000_0002);
    assert!(encode_sdma_copy_linear(0, 0, 0).is_err());

    let fence = encode_sdma_fence(0x3_0000_1234, 0x99, true);
    assert_eq!(fence[0] & 0xFF, SDMA_OP_FENCE);
    assert_ne!(fence[0] & (3 << 20), 0);
    assert_eq!(fence[1], 0x0000_1234);
    assert_eq!(fence[2], 0x0000_0003);
    assert_eq!(fence[3], 0x99);

    let fill =
        encode_sdma_const_fill(0x4_0000_0000, 0xAABB_CCDD, 1024).expect("sdma const fill");
    assert_eq!(fill[0] & 0xFF, SDMA_OP_CONST_FILL);
    assert_eq!(fill[0] >> 30, 2);
    assert_eq!(fill[3], 0xAABB_CCDD);
    assert_eq!(fill[4], 1023);
    assert!(encode_sdma_const_fill(0, 0, 3).is_err());

    // 4. IH 32-byte IV entry decoding (GFX_EOP = 181 & SDMA_TRAP = 224)
    let eop_src = IhIvEntry {
        client_id: IV_CLIENTID_GRBM_CP,
        src_id: IV_SRCID_GFX_EOP,
        ring_id: 2,
        vmid: 5,
        vmid_src: true,
        timestamp: 0x0000_1234_5678_9ABC,
        timestamp_src: false,
        pasid: 0x0420,
        node_id: 0,
        src_data: [0x1111, 0x2222, 0x3333, 0x4444],
    };
    let eop_decoded = IhIvEntry::decode(&eop_src.encode());
    assert_eq!(eop_decoded, eop_src);
    assert!(eop_decoded.is_gfx_eop());
    assert!(!eop_decoded.is_sdma_trap());

    let trap_src = IhIvEntry {
        client_id: IV_CLIENTID_SDMA0,
        src_id: IV_SRCID_SDMA_TRAP,
        ring_id: 0,
        vmid: 1,
        vmid_src: false,
        timestamp: 0x0000_00AB_CDEF_0123,
        timestamp_src: true,
        pasid: 7,
        node_id: 0,
        src_data: [0xCAFE_BABE, 0, 0, 0],
    };
    let mut trap_bytes = [0u8; 32];
    for (i, dw) in trap_src.encode().iter().enumerate() {
        trap_bytes[i * 4..(i + 1) * 4].copy_from_slice(&dw.to_le_bytes());
    }
    let trap_decoded = IhIvEntry::decode_bytes(&trap_bytes);
    assert_eq!(trap_decoded, trap_src);
    assert!(trap_decoded.is_sdma_trap());
    assert!(!trap_decoded.is_gfx_eop());
}

#[test]
fn full_staged_hardware_pipeline_and_real_dma_fence_readback() {
    let mut alloc = MockPhysAllocator::new(64);
    let hhdm = alloc.hhdm_offset();

    // Compact BAR5 MMIO backing buffer (160 KiB covers GCVM at 0x4981*4 = 0x12604 + custom IP bases)
    let mmio_size = 160 * 1024;
    let mut mmio_mem = vec![0u32; mmio_size / 4].into_boxed_slice();
    let mmio_base = mmio_mem.as_mut_ptr() as u64;

    // BAR2 Doorbell backing buffer (64 slots x 8 bytes = 512 bytes)
    let mut doorbell_mem = vec![0u32; 128].into_boxed_slice();
    let db_base = doorbell_mem.as_mut_ptr() as u64;

    // Place IP Discovery at top of synthetic 128 KiB VRAM with PSP/IH/SDMA/MES bases inside our MMIO buffer
    let ips = [
        IpRecord::new(HW_ID_GC, 0, 0, 11, 5, 1, &[0x1260]),
        IpRecord::new(HW_ID_IH, 0, 0, 6, 1, 0, &[0x4280]),
        IpRecord::new(HW_ID_SDMA0, 0, 0, 6, 1, 1, &[0x4A00]),
        IpRecord::new(HW_ID_PSP, 0, 0, 14, 0, 1, &[0x5000]),
        IpRecord::new(HW_ID_MES, 0, 0, 11, 0, 3, &[0x5200]),
    ];
    let mut vram = vec![0u8; 128 * 1024];
    let disc_off = vram.len() - 64 * 1024;
    let _disc_len =
        build_synthetic_discovery(2, 0, &ips, &mut vram[disc_off..]).expect("build VRAM discovery");

    let mut pfp_fw = [0u8; 128];
    let pfp_len =
        build_synthetic_firmware(11, 5, 1, &[0x11, 0x22, 0x33, 0x44], &mut pfp_fw).unwrap();
    let mut mes_fw = [0u8; 128];
    let mes_len =
        build_synthetic_firmware(11, 0, 2, &[0x55, 0x66, 0x77, 0x88], &mut mes_fw).unwrap();

    // Spawn a mock GPU hardware thread simulating PSP C2P responses, GCVM TLB ACK,
    // MES ADD_QUEUE completion fence write, and AQL doorbell -> DMA fence completion!
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let psp35_va = mmio_base + (0x5000 * 4) + PSP_C2PMSG_35_REL_OFF;
    let gcvm_req_va = mmio_base + MM_GCVM_INVALIDATE_ENG17_REQ_OFF;
    let gcvm_ack_va = mmio_base + MM_GCVM_INVALIDATE_ENG17_ACK_OFF;
    let mes_db_va = db_base + (MES_DOORBELL_SLOT as u64) * 8;
    let q0_db_va = db_base;
    let alloc_base_va = alloc.base_va;
    let alloc_bytes = (alloc.total_frames * 4096) as u64;

    let hw_thread = thread::spawn(move || {
        let mut mes_handled = false;
        while !stop_bg.load(Ordering::Relaxed) {
            unsafe {
                // 1. PSP C2P responder
                let c2p = core::ptr::read_volatile(psp35_va as *const u32);
                if c2p != 0 && (c2p & PSP_C2P_RESP_READY) == 0 {
                    core::ptr::write_volatile(psp35_va as *mut u32, PSP_C2P_RESP_READY);
                }
                // 2. GCVM TLB Invalidate ACK responder
                let inv_req = core::ptr::read_volatile(gcvm_req_va as *const u32);
                if inv_req != 0 {
                    core::ptr::write_volatile(gcvm_ack_va as *mut u32, inv_req & 0xFFFF);
                }
                // 3. MES ADD_QUEUE doorbell responder: scan allocated pages for MES_API_STATUS
                let mes_db = core::ptr::read_volatile(mes_db_va as *const u32);
                if mes_db != 0 && !mes_handled {
                    // Scan 4 KiB pages for MES_SCH_API_ADD_QUEUE header (api_type=1, op=2, dwsize=64)
                    let expected_hdr = queues::MesApiHeader::new(
                        MES_API_TYPE_SCH,
                        MES_SCH_API_ADD_QUEUE,
                        MES_API_FRAME_DWORDS as u32,
                    )
                    .raw;
                    let pages = (alloc_bytes / 4096) as usize;
                    for p in 0..pages {
                        let page_ptr = (alloc_base_va + (p as u64) * 4096) as *const u32;
                        if core::ptr::read_volatile(page_ptr) == expected_hdr {
                            let lo = core::ptr::read_volatile(page_ptr.add(32)) as u64;
                            let hi = core::ptr::read_volatile(page_ptr.add(33)) as u64;
                            let val_lo = core::ptr::read_volatile(page_ptr.add(34)) as u64;
                            let val_hi = core::ptr::read_volatile(page_ptr.add(35)) as u64;
                            let status_phys = (hi << 32) | lo;
                            let status_val = (val_hi << 32) | val_lo;
                            let status_va = hhdm.wrapping_add(status_phys) as *mut u64;
                            core::ptr::write_volatile(status_va, status_val);
                            mes_handled = true;
                            break;
                        }
                    }
                }
            }
            thread::yield_now();
        }
    });

    let hw = AmdGpuHw::from_mapped_bars(
        0x1586,
        0x0010_0000_0000,
        vram.len() as u64,
        db_base,
        doorbell_mem.len() * 4,
        mmio_base,
        mmio_size,
    );
    let mut gpu: AmdGpuDevice<DummyCoherent> = AccelEngine::new(hw);

    let fw_list = [
        (AmdFwKind::GcPfp, &pfp_fw[..pfp_len]),
        (AmdFwKind::GcMes, &mes_fw[..mes_len]),
    ];
    let cfg = HwPipelineConfig {
        vram_mmio: Some(MmioRegion::new(vram.as_ptr() as u64)),
        discovery_blob: None,
        hhdm_offset: hhdm,
        tmr_phys: PhysAddr::new(0x0100_0000),
        tmr_size: 4 * 1024 * 1024,
        firmware_blobs: &fw_list,
        poll_limit: 500_000,
    };

    let report = gpu
        .hw
        .init_hardware_pipeline(&cfg, &mut alloc)
        .expect("full staged hardware pipeline must complete");
    assert_eq!(report.ip_count, 5);
    assert_eq!(report.psp_cmds_executed, 4); // TOC + TMR + PFP + MES
    assert!(report.mes_queue_added);
    assert!(gpu.hw.is_pipeline_ready());
    assert!(gpu.hw.gpuvm.is_physical_backed());

    // Submit an AQL packet via hw_submit_packet and verify fence is NOT faked!
    gpu.hw
        .hw_submit_packet(0, 0x0001_0000_0000, 64, 1)
        .expect("AQL submit");
    assert_eq!(gpu.hw.aql_wptr(), 1);
    assert_eq!(
        unsafe { core::ptr::read_volatile(q0_db_va as *const u32) },
        1
    );
    // Before DMA completion fence is written by GPU, hw_poll_fence MUST return false!
    assert!(!gpu.hw.hw_poll_fence(0, 1));

    // Now simulate GPU writing real completion fence value into DMA completion memory!
    let fence_va = hhdm.wrapping_add(report.fence_phys.as_u64()) as *mut u64;
    unsafe { core::ptr::write_volatile(fence_va, 1u64) };
    assert!(gpu.hw.hw_poll_fence(0, 1));
    assert!(!gpu.hw.hw_poll_fence(0, 2));

    stop.store(true, Ordering::Relaxed);
    hw_thread.join().expect("mock GPU thread exit");
}

#[test]
fn amdgpu_engine_end_to_end_firmware_gpuvm_and_doorbell() {
    let mut doorbell_mem = [0u32; 64];
    let doorbell_ptr = doorbell_mem.as_mut_ptr() as u64;

    // Bind a synthetic Strix Halo (0x1586) device into AccelEngine.
    let hw = AmdGpuHw::from_mapped_bars(
        0x1586,
        0x0010_0000_0000,
        64 * 1024 * 1024 * 1024,
        doorbell_ptr,
        size_of_val(&doorbell_mem),
        0, // no BAR5 MMIO backing buffer in this host test
        0,
    );
    let mut gpu: AmdGpuDevice<DummyCoherent> = AccelEngine::new(hw);
    assert_eq!(gpu.info().isa_name, "gfx1151");
    assert!(gpu.info().unified_memory);

    // Load synthetic GC PFP + MES firmware blobs.
    let mut fw_buf = [0u8; 128];
    let pfp_len = build_synthetic_firmware(11, 5, 1, &[1, 2, 3, 4], &mut fw_buf).unwrap();
    let parsed_pfp = gpu
        .hw
        .load_firmware_blob(AmdFwKind::GcPfp, &fw_buf[..pfp_len])
        .expect("load pfp");
    assert_eq!(parsed_pfp.ip_version_major, 11);

    let mes_len = build_synthetic_firmware(11, 0, 2, &[5, 6, 7, 8], &mut fw_buf).unwrap();
    gpu.hw
        .load_firmware_blob(AmdFwKind::GcMes, &fw_buf[..mes_len])
        .expect("load mes");
    assert_eq!(
        gpu.hw.fw_loaded_mask,
        AmdFwKind::GcPfp.bit_mask() | AmdFwKind::GcMes.bit_mask()
    );

    // Map a 16 KiB VMO through AccelEngine -> hw_map_vmo -> 4-level GpuVmSpace.
    let iova = gpu
        .map_vmo(PhysAddr::new(0x0002_0000_0000), 16384, true)
        .expect("vmo map");
    assert_eq!(
        gpu.hw.gpuvm.translate(iova + 0x2345),
        Some(PhysAddr::new(0x0002_0000_2345))
    );

    // Submit packet on queue 3 and verify the exact BAR2 doorbell 64-bit write!
    let fence = gpu.submit_and_wait(3, iova, 64).expect("submit");
    assert_eq!(fence, 1);
    assert_eq!(doorbell_mem[6], 1); // queue 3 * 2 dwords = index 6 (lo32)
    assert_eq!(doorbell_mem[7], 0); // hi32
    assert_eq!(gpu.hw.last_submission(), (3, iova, 64, 1));

    // Verify GenericIpDiscovery upgrades to Rdna4Gfx1201 via IP Discovery table.
    let mut generic_hw =
        AmdGpuHw::from_mapped_bars(0x9999, 0x1000_0000, 0x1000_0000, 0, 0, 0, 0);
    assert_eq!(generic_hw.family, AmdGpuFamily::GenericIpDiscovery);
    let rdna4_ips = [IpRecord::new(HW_ID_GC, 0, 0, 12, 0, 1, &[0x1260])];
    let mut disc_buf = [0u8; 256];
    let disc_len = build_synthetic_discovery(2, 0, &rdna4_ips, &mut disc_buf).unwrap();
    generic_hw
        .load_discovery_table(&disc_buf[..disc_len])
        .expect("load discovery");
    assert_eq!(generic_hw.family, AmdGpuFamily::Rdna4Gfx1201);
    assert_eq!(generic_hw.info.isa_name, "gfx1201");
}

#[test]
fn gpuvm_crosses_2mib_pdb0_boundary_and_rejects_invalid_args() {
    let mut vm = GpuVmSpace::new(0x0002_0000_0000, true);
    // Span across the 2 MiB boundary (0x1F_F000 -> 0x20_0000), requiring 2 PTB nodes.
    vm.map_4k_range(
        0x0000_001F_F000,
        PhysAddr::new(0x0005_0000_0000),
        8192,
        true,
        false,
    )
    .expect("cross-2MiB mapping");

    assert_eq!(vm.mapped_pages(), 2);
    assert_eq!(vm.allocated_tables(), 5); // PDB2(0), PDB1(1), PDB0(2), PTB_a(3), PTB_b(4)
    assert_eq!(vm.table_level(0), Some(0));
    assert_eq!(vm.table_level(1), Some(1));
    assert_eq!(vm.table_level(2), Some(2));
    assert_eq!(vm.table_level(3), Some(3));
    assert_eq!(vm.table_level(4), Some(3));
    assert_eq!(
        vm.translate(0x0000_001F_F777),
        Some(PhysAddr::new(0x0005_0000_0777))
    );
    assert_eq!(
        vm.translate(0x0000_0020_0888),
        Some(PhysAddr::new(0x0005_0000_1888))
    );

    // Error paths: unaligned VA, unaligned PA, zero length, non-canonical >48-bit VA.
    assert_eq!(
        vm.map_4k_range(0x1001, PhysAddr::new(0x1000), 4096, true, false),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        vm.map_4k_range(0x1000, PhysAddr::new(0x1001), 4096, true, false),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        vm.map_4k_range(0x1000, PhysAddr::new(0x1000), 0, true, false),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        vm.map_4k_range(1u64 << 48, PhysAddr::new(0x1000), 4096, true, false),
        Err(HalError::InvalidAlignment)
    );
}

#[test]
fn pci_matching_classification_and_stack_footprint() {
    let mut dev = PciDevice {
        bdf: drv_pci::PciBdf {
            segment: 0,
            bus: 0,
            device: 3,
            function: 0,
        },
        vendor_id: AMD_VENDOR_ID,
        device_id: 0x7550,
        class_code: 0x03,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0x00,
        bars: [None; 6],
        has_msi: true,
        has_msix: true,
        rebar_caps: [None; 6],
        rebar_count: 0,
    };
    assert!(AmdGpuHw::matches_pci(&dev));

    dev.class_code = 0x02;
    assert!(!AmdGpuHw::matches_pci(&dev));

    dev.class_code = 0x03;
    dev.vendor_id = 0x10DE;
    assert!(!AmdGpuHw::matches_pci(&dev));

    let (fam_1151, info_1151) = AmdGpuHw::classify_device(0x1586);
    assert_eq!(fam_1151, AmdGpuFamily::StrixHaloGfx1151);
    assert_eq!(info_1151.isa_name, "gfx1151");
    assert!(info_1151.unified_memory);

    let (fam_1201, info_1201) = AmdGpuHw::classify_device(0x7550);
    assert_eq!(fam_1201, AmdGpuFamily::Rdna4Gfx1201);
    assert_eq!(info_1201.isa_name, "gfx1201");
    assert!(!info_1201.unified_memory);

    assert_eq!(
        AmdFwKind::GcPfp.linux_filename_gfx1151(),
        "amdgpu/gc_11_5_1_pfp.bin"
    );
    assert_eq!(
        AmdFwKind::GcMes.linux_filename_gfx1201(),
        "amdgpu/gc_12_0_1_mes_2.bin"
    );

    // Keep AmdGpuHw compact enough for 64 KiB bare-metal kernel boot stacks.
    assert!(size_of::<AmdGpuHw>() <= 8192);
}

#[test]
fn supports_all_cdna_and_rdna_families_and_headless_accelerators() {
    // Headless CDNA Instinct MI300X advertises PCI class 0x12 (Processing Accelerator)!
    let mi300x_dev = PciDevice {
        bdf: drv_pci::PciBdf {
            segment: 0,
            bus: 1,
            device: 0,
            function: 0,
        },
        vendor_id: AMD_VENDOR_ID,
        device_id: 0x74A1,
        class_code: PCI_CLASS_ACCELERATOR,
        subclass: 0x00,
        prog_if: 0x00,
        header_type: 0x00,
        bars: [None; 6],
        has_msi: true,
        has_msix: true,
        rebar_caps: [None; 6],
        rebar_count: 0,
    };
    assert!(AmdGpuHw::matches_pci(&mi300x_dev));

    let (f_mi100, i_mi100) = AmdGpuHw::classify_device(0x738C);
    assert_eq!(
        (f_mi100, i_mi100.isa_name),
        (AmdGpuFamily::Cdna1Gfx908, "gfx908")
    );
    assert!(f_mi100.arch_caps().has_mfma && f_mi100.arch_caps().wave_size == 64);

    let (f_mi250x, i_mi250x) = AmdGpuHw::classify_device(0x7408);
    assert_eq!(
        (f_mi250x, i_mi250x.isa_name),
        (AmdGpuFamily::Cdna2Gfx90a, "gfx90a")
    );
    assert_eq!(f_mi250x.arch_caps().xcd_count, 2);

    let (f_mi300a, i_mi300a) = AmdGpuHw::classify_device(0x74A0);
    assert_eq!(
        (f_mi300a, i_mi300a.isa_name),
        (AmdGpuFamily::Cdna3Gfx942, "gfx942")
    );
    assert!(i_mi300a.unified_memory);
    assert_eq!(f_mi300a.arch_caps().xcd_count, 8);

    let (f_mi350x, i_mi350x) = AmdGpuHw::classify_device(0x75A0);
    assert_eq!(
        (f_mi350x, i_mi350x.isa_name),
        (AmdGpuFamily::Cdna4Gfx950, "gfx950")
    );
    assert_eq!(f_mi350x.arch_caps().lineage, AmdLineage::Cdna);
    assert!(!f_mi350x.arch_caps().has_display_dcn);

    // RDNA 1 / 2 / 3 / 3.5 / 4 classification
    assert_eq!(
        AmdGpuHw::classify_device(0x731F).0,
        AmdGpuFamily::Rdna1Gfx1010
    );
    assert_eq!(
        AmdGpuHw::classify_device(0x73BF).0,
        AmdGpuFamily::Rdna2Gfx1030
    );
    assert_eq!(
        AmdGpuHw::classify_device(0x744C).0,
        AmdGpuFamily::Rdna3Gfx1100
    );
    assert_eq!(
        AmdGpuHw::classify_device(0x150E).0,
        AmdGpuFamily::Rdna35Gfx1150
    );
    assert_eq!(
        AmdGpuHw::classify_device(0x1586).0,
        AmdGpuFamily::StrixHaloGfx1151
    );
    assert_eq!(
        AmdGpuHw::classify_device(0x7550).0,
        AmdGpuFamily::Rdna4Gfx1201
    );

    // Unknown PCI ID auto-classified as CDNA 4 (gfx950) purely via hardware IP Discovery!
    let mut blob = [0u8; 512];
    let rec = ip_discovery::IpRecord::new(ip_discovery::HW_ID_GC, 0, 0, 9, 5, 0, &[0x2000]);
    let len = ip_discovery::build_synthetic_discovery(2, 0, &[rec], &mut blob).unwrap();
    let mut gpu = AmdGpuHw::from_mapped_bars(0x9999, 0x1000_0000, 0x1000_0000, 0, 0, 0, 0);
    gpu.load_discovery_table(&blob[..len]).unwrap();
    assert_eq!(gpu.family, AmdGpuFamily::Cdna4Gfx950);
    assert_eq!(gpu.info.isa_name, "gfx950");
    assert_eq!(
        AmdFwKind::GcMec.linux_filename_for_family(AmdGpuFamily::Cdna3Gfx942),
        "amdgpu/gc_9_4_3_mec.bin"
    );
    assert_eq!(
        AmdFwKind::GcMec.linux_filename_for_family(AmdGpuFamily::Cdna4Gfx950),
        "amdgpu/gc_9_5_0_mec.bin"
    );
}

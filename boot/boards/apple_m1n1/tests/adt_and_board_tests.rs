use boot_board_apple_m1n1::{
    AdtError, AicEarlyController, AppleBootArgs, AppleBootVideo, AppleM1n1Board, BootStageConfig,
    BootStageCore, BootStageOutcome, DartEarlyController, MmioRegion, MockMmioBank,
    PlatformBootBoard, apple_tcr_el1, parse_adt,
};
use boot_stage_core::{BootStorageConfig, BootStorageKind, DEFAULT_HHDM_OFFSET};
use runtime_abi::{BOOT_INFO_MAGIC, FirmwareTableKind, PixelFormat};

struct AdtBuilder {
    buf: Vec<u8>,
}

impl AdtBuilder {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn begin_node(&mut self, n_props: u32, n_children: u32) {
        self.buf.extend_from_slice(&n_props.to_le_bytes());
        self.buf.extend_from_slice(&n_children.to_le_bytes());
    }

    fn prop(&mut self, name: &str, val: &[u8]) {
        let mut key = [0u8; 32];
        let b = name.as_bytes();
        key[..b.len().min(31)].copy_from_slice(&b[..b.len().min(31)]);
        self.buf.extend_from_slice(&key);
        self.buf.extend_from_slice(&(val.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(val);
        while (self.buf.len() & 3) != 0 {
            self.buf.push(0);
        }
    }

    fn prop_str(&mut self, name: &str, val: &str) {
        let mut v = val.as_bytes().to_vec();
        v.push(0);
        self.prop(name, &v);
    }

    fn prop_u32(&mut self, name: &str, v: u32) {
        self.prop(name, &v.to_le_bytes());
    }

    fn prop_u64(&mut self, name: &str, v: u64) {
        self.prop(name, &v.to_le_bytes());
    }

    fn prop_reg(&mut self, base: u64, size: u64) {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&base.to_le_bytes());
        buf[8..16].copy_from_slice(&size.to_le_bytes());
        self.prop("reg", &buf);
    }
}

fn build_apple_m5_max_synthetic_adt() -> Vec<u8> {
    let mut b = AdtBuilder::new();
    b.begin_node(3, 3);
    b.prop_str("name", "device-tree");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);

    b.begin_node(6, 0);
    b.prop_str("name", "chosen");
    b.prop_str("boot-args", "console=uart0 dinoforge.profile=apple-m5-max");
    b.prop_u64("dram-base", 0x1_0000_0000);
    b.prop_u64("dram-size", 4 * 1024 * 1024 * 1024);
    b.prop_u64("linux,initrd-start", 0x1_0400_0000);
    b.prop_u64("linux,initrd-size", 0x0020_0000);

    b.begin_node(1, 2);
    b.prop_str("name", "cpus");
    b.begin_node(2, 0);
    b.prop_str("name", "cpu0");
    b.prop_str("device_type", "cpu");
    b.begin_node(2, 0);
    b.prop_str("name", "cpu1");
    b.prop_str("device_type", "cpu");

    b.begin_node(3, 4);
    b.prop_str("name", "arm-io");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);

    b.begin_node(3, 0);
    b.prop_str("name", "aic");
    b.prop_str("compatible", "apple,aic2");
    b.prop_reg(0x023B_1000, 0x8000);

    b.begin_node(3, 0);
    b.prop_str("name", "dart-disp0");
    b.prop_str("compatible", "apple,t8110-dart");
    b.prop_reg(0x0231_3040, 0x4000);

    b.begin_node(6, 0);
    b.prop_str("name", "dcp");
    b.prop_str("compatible", "apple,dcp");
    b.prop_reg(0x0231_C000, 0x4000);
    b.prop_u32("width", 3456);
    b.prop_u32("height", 2234);
    b.prop_u32("depth", 30);

    b.begin_node(3, 0);
    b.prop_str("name", "uart0");
    b.prop_str("compatible", "apple,s5l-uart");
    b.prop_reg(0x0235_2000, 0x4000);

    b.buf
}

fn make_minimal_aarch64_kernel_elf() -> Vec<u8> {
    let mut elf = vec![0u8; 0x2000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0xffff_ffff_8000_1000u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[ph + 4..ph + 8].copy_from_slice(&(1u32 | 4u32).to_le_bytes());
    elf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[ph + 16..ph + 24].copy_from_slice(&0xffff_ffff_8000_1000u64.to_le_bytes());
    elf[ph + 24..ph + 32].copy_from_slice(&0xffff_ffff_8000_1000u64.to_le_bytes());
    elf[ph + 32..ph + 40].copy_from_slice(&0x100u64.to_le_bytes());
    elf[ph + 40..ph + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[ph + 48..ph + 56].copy_from_slice(&4096u64.to_le_bytes());
    elf[0x1000..0x1004].copy_from_slice(&0xD65F_03C0u32.to_le_bytes());
    elf
}

static APPLE_M5_CFG: BootStageConfig = BootStageConfig {
    profile_id: "apple-m5-max",
    storage: BootStorageConfig {
        kind: BootStorageKind::Nvme,
        bus_width: 0,
        max_khz: 0,
        partition_index: 0,
        esp_subdir: "EFI/DINOFORGE",
    },
    ..BootStageConfig::empty()
};

#[test]
fn parses_synthetic_apple_adt_and_aic_dart_dcp_descriptors() {
    let adt_bytes = build_apple_m5_max_synthetic_adt();
    let parsed = parse_adt(&adt_bytes).expect("synthetic ADT must parse");

    assert_eq!(parsed.cpu_count, 2);
    assert_eq!(
        parsed.boot_args_str(),
        "console=uart0 dinoforge.profile=apple-m5-max"
    );
    assert_eq!(parsed.darts_slice().len(), 1);
    assert_eq!(parsed.darts_slice()[0].node_name(), "dart-disp0");
    assert!(parsed.darts_slice()[0].is_t8110_or_newer);

    let aic = parsed.aic.expect("AIC must be extracted");
    assert_eq!(aic.version, 2);
    assert_eq!(aic.mmio.base, Some(0x023B_1000));

    let fb = parsed.simple_fb.expect("DCP simplefb must be extracted");
    assert_eq!(fb.width, 3456);
    assert_eq!(fb.height, 2234);
    assert_eq!(fb.depth_bits, 30);

    assert_eq!(parsed.uart0, Some(MmioRegion::live(0x0235_2000, 0x4000)));
}

#[test]
fn apple_m1n1_board_runs_boot_stage_core_with_mock_aic_dart_and_dcp() {
    let adt_bytes = build_apple_m5_max_synthetic_adt();
    let boot_args = AppleBootArgs {
        revision: 2,
        version: 2,
        virt_base: 0xffff_fe00_0000_0000,
        phys_base: 0x1_0000_0000,
        mem_size: 4 * 1024 * 1024 * 1024,
        top_of_kernel_data: 0x1_0800_0000,
        video: AppleBootVideo {
            v_base: 0x1_8000_0000,
            v_display: 1,
            v_row_bytes: 3456 * 4,
            v_width: 3456,
            v_height: 2234,
            v_depth: 32,
        },
        machine_type: 0,
        _pad: 0,
        device_tree_ptr: 0x1_0200_0000,
        device_tree_size: adt_bytes.len() as u32,
        cmdline: [0; 608],
        boot_flags: 0,
        mem_size_actual: 4 * 1024 * 1024 * 1024,
    };

    let kernel_elf = make_minimal_aarch64_kernel_elf();
    let mut arena = vec![0u8; 8 * 1024 * 1024];
    let board = AppleM1n1Board::from_host_test(
        &APPLE_M5_CFG,
        Some(&boot_args),
        &adt_bytes,
        0x1_0200_0000,
        &mut arena,
        0x1_1000_0000,
    )
    .expect("board init must succeed")
    .with_kernel(&kernel_elf, None);

    assert_eq!(board.board_config().profile_id, "apple-m5-max");
    assert!(board.board_config().ram_profiles.is_empty());

    let mut core = BootStageCore::new(board);
    let outcome = core.boot().expect("BootStageCore must succeed on AppleM1n1Board");
    let BootStageOutcome::JumpedToKernel(summary) = outcome else {
        panic!("expected JumpedToKernel");
    };

    assert_eq!(summary.boot_info.magic, BOOT_INFO_MAGIC);
    assert_eq!(summary.boot_info.validate(), Ok(()));
    assert_eq!(summary.boot_info.hhdm_offset, DEFAULT_HHDM_OFFSET);
    assert_eq!(summary.boot_info.firmware_table_kind, FirmwareTableKind::DeviceTree);
    assert_eq!(summary.boot_info.has_framebuffer, 1);
    assert_eq!(summary.boot_info.framebuffer.phys_base, 0x1_8000_0000);
    assert_eq!(summary.boot_info.framebuffer.pixel_format, PixelFormat::Bgr888);
    assert_eq!(summary.jump_args.entry_virt, 0xffff_ffff_8000_1000);
    assert_ne!(apple_tcr_el1(true), apple_tcr_el1(false));

    assert_eq!(core.board().darts_probed, 1);
    assert_eq!(
        core.board().mock_aic.as_ref().unwrap().read32(AicEarlyController::AIC_CFG_OFF) & 1,
        1
    );
    assert_eq!(
        core.board().mock_dart.as_ref().unwrap().read32(DartEarlyController::DART_TLB_OP_OFF),
        DartEarlyController::DART_TLB_OP_FLUSH_ALL
    );

    let mut mock_uart = MockMmioBank::new();
    core.board().uart.write_str("m1n1 OK\n", Some(&mut mock_uart));
    assert_eq!(mock_uart.written_bytes(), b"m1n1 OK\r\n");
}

#[test]
fn rejects_truncated_adt_cleanly() {
    let err = parse_adt(&[0x01, 0x00, 0x00, 0x00]).unwrap_err();
    assert_eq!(err, AdtError::Truncated);
}

use boot_board_android_abl::{
    ARM64_BRANCH_OVER_HEADER, ARM64_DEFAULT_FLAGS, ARM64_DEFAULT_TEXT_OFFSET,
    ARM64_IMAGE_HEADER_SIZE, ARM64_IMAGE_MAGIC, AndroidAblBoard, AndroidStubConfig,
    BUILTIN_STUB_PAYLOAD_OFFSET, BootStageConfig, BootStageCore, BootStageOutcome, FDT_MAGIC,
    PlatformBootBoard, StubBuildError, StubPayloadInputs, build_android_arm64_image_stub,
    parse_android_arm64_image_stub,
};
use boot_stage_core::{BootStorageConfig, BootStorageKind, DEFAULT_HHDM_OFFSET};
use runtime_abi::{BootVerifyStatus, FirmwareTableKind, PixelFormat};

struct FdtTestBuilder {
    struct_buf: [u8; 4096],
    struct_len: usize,
    strings_buf: [u8; 1024],
    strings_len: usize,
}

impl FdtTestBuilder {
    const fn new() -> Self {
        Self {
            struct_buf: [0; 4096],
            struct_len: 0,
            strings_buf: [0; 1024],
            strings_len: 0,
        }
    }

    fn push_u32(&mut self, v: u32) {
        self.struct_buf[self.struct_len..self.struct_len + 4].copy_from_slice(&v.to_be_bytes());
        self.struct_len += 4;
    }

    fn push_padded(&mut self, bytes: &[u8]) {
        self.struct_buf[self.struct_len..self.struct_len + bytes.len()].copy_from_slice(bytes);
        self.struct_len += bytes.len();
        while (self.struct_len & 3) != 0 {
            self.struct_buf[self.struct_len] = 0;
            self.struct_len += 1;
        }
    }

    fn intern(&mut self, name: &str) -> u32 {
        let off = self.strings_len as u32;
        let b = name.as_bytes();
        self.strings_buf[self.strings_len..self.strings_len + b.len()].copy_from_slice(b);
        self.strings_len += b.len();
        self.strings_buf[self.strings_len] = 0;
        self.strings_len += 1;
        off
    }

    fn begin(&mut self, name: &str) {
        self.push_u32(1);
        let mut tmp = [0u8; 128];
        let b = name.as_bytes();
        tmp[..b.len()].copy_from_slice(b);
        self.push_padded(&tmp[..b.len() + 1]);
    }

    fn end(&mut self) {
        self.push_u32(2);
    }

    fn prop(&mut self, name: &str, val: &[u8]) {
        let off = self.intern(name);
        self.push_u32(3);
        self.push_u32(val.len() as u32);
        self.push_u32(off);
        self.push_padded(val);
    }

    fn prop_u32(&mut self, name: &str, val: u32) {
        self.prop(name, &val.to_be_bytes());
    }

    fn prop_u64(&mut self, name: &str, val: u64) {
        self.prop(name, &val.to_be_bytes());
    }

    fn prop_str(&mut self, name: &str, val: &str) {
        let mut tmp = [0u8; 256];
        let b = val.as_bytes();
        tmp[..b.len()].copy_from_slice(b);
        self.prop(name, &tmp[..b.len() + 1]);
    }

    fn prop_reg64(&mut self, base: u64, size: u64) {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&base.to_be_bytes());
        buf[8..16].copy_from_slice(&size.to_be_bytes());
        self.prop("reg", &buf);
    }

    fn finish(&mut self, out: &mut [u8; 8192]) -> usize {
        self.push_u32(9);
        let off_rsv = 48u32;
        let off_struct = off_rsv + 16;
        let off_strings = off_struct + self.struct_len as u32;
        let totalsize = off_strings + self.strings_len as u32;
        out[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        out[4..8].copy_from_slice(&totalsize.to_be_bytes());
        out[8..12].copy_from_slice(&off_struct.to_be_bytes());
        out[12..16].copy_from_slice(&off_strings.to_be_bytes());
        out[16..20].copy_from_slice(&off_rsv.to_be_bytes());
        out[20..24].copy_from_slice(&17u32.to_be_bytes());
        out[24..28].copy_from_slice(&16u32.to_be_bytes());
        out[32..36].copy_from_slice(&(self.strings_len as u32).to_be_bytes());
        out[36..40].copy_from_slice(&(self.struct_len as u32).to_be_bytes());
        out[off_struct as usize..off_struct as usize + self.struct_len]
            .copy_from_slice(&self.struct_buf[..self.struct_len]);
        out[off_strings as usize..off_strings as usize + self.strings_len]
            .copy_from_slice(&self.strings_buf[..self.strings_len]);
        totalsize as usize
    }
}

fn make_s25_ultra_dtb(out: &mut [u8; 8192]) -> usize {
    let mut b = FdtTestBuilder::new();
    b.begin("");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);

    b.begin("chosen");
    b.prop_str("bootargs", "console=tty0 dinoforge.profile=samsung-s25-ultra-sm-s938w");
    b.prop_u64("linux,initrd-start", 0xA000_0000);
    b.prop_u64("linux,initrd-end", 0xA010_0000);
    b.prop_str("stdout-path", "/soc@0/serial@a84000");
    b.end();

    b.begin("memory@80000000");
    b.prop_str("device_type", "memory");
    b.prop_reg64(0x8000_0000, 12 * 1024 * 1024 * 1024);
    b.end();

    b.begin("reserved-memory");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);
    b.begin("tz-region@85800000");
    b.prop_reg64(0x8580_0000, 0x0200_0000);
    b.end();
    b.end();

    b.begin("framebuffer@e1000000");
    b.prop_str("compatible", "simple-framebuffer");
    b.prop_reg64(0xE100_0000, 1440 * 3120 * 4);
    b.prop_u32("width", 1440);
    b.prop_u32("height", 3120);
    b.prop_u32("stride", 1440 * 4);
    b.prop_str("format", "a8r8g8b8");
    b.end();

    b.begin("soc@0");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);
    b.begin("serial@a84000");
    b.prop_str("compatible", "qcom,geni-debug-uart");
    b.prop_reg64(0x00A8_4000, 0x4000);
    b.end();
    b.end();

    b.end();
    b.finish(out)
}

fn make_minimal_aarch64_kernel_elf() -> Vec<u8> {
    let mut elf = vec![0u8; 0x2000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0xffff_ffff_8000_1000u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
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

static S25_PROFILE_CFG: BootStageConfig = BootStageConfig {
    profile_id: "samsung-s25-ultra-sm-s938w",
    storage: BootStorageConfig {
        kind: BootStorageKind::Ramdisk,
        bus_width: 0,
        max_khz: 0,
        partition_index: 0,
        esp_subdir: "EFI/DINOFORGE",
    },
    ..BootStageConfig::empty()
};

#[test]
fn builds_valid_armd_image_stub_never_elf_at_entry() {
    let kernel_elf = make_minimal_aarch64_kernel_elf();
    let binfs = b"BINFSPACK_DEMO";
    let stub = build_android_arm64_image_stub(
        &AndroidStubConfig::default(),
        &StubPayloadInputs {
            kernel_elf: &kernel_elf,
            kernel_sig: None,
            init_elf: None,
            binfs_pack: Some(binfs),
            sysconfig: None,
            boot_policy: None,
        },
    )
    .expect("stub build must succeed");

    assert!(stub.len() > BUILTIN_STUB_PAYLOAD_OFFSET + kernel_elf.len());
    assert_eq!(&stub[0..4], &ARM64_BRANCH_OVER_HEADER.to_le_bytes());
    assert_ne!(&stub[0..4], b"\x7fELF");
    assert_eq!(
        u64::from_le_bytes(stub[8..16].try_into().unwrap()),
        ARM64_DEFAULT_TEXT_OFFSET
    );
    assert_eq!(
        u64::from_le_bytes(stub[24..32].try_into().unwrap()),
        ARM64_DEFAULT_FLAGS
    );
    assert_eq!(
        u32::from_le_bytes(stub[56..60].try_into().unwrap()),
        ARM64_IMAGE_MAGIC
    );
    assert_ne!(&stub[64..68], b"\x7fELF");
    assert_ne!(&stub[64..66], b"MZ");
    assert_ne!(&stub[64..68], &[0, 0, 0, 0]);

    let parsed = parse_android_arm64_image_stub(&stub).expect("must parse embedded payload");
    assert_eq!(parsed.kernel_elf, kernel_elf.as_slice());
    assert_eq!(parsed.binfs_pack, Some(binfs.as_slice()));
}

#[test]
fn rejects_raw_elf_as_prebuilt_stub_and_detects_tampering() {
    let kernel_elf = make_minimal_aarch64_kernel_elf();
    let err = build_android_arm64_image_stub(
        &AndroidStubConfig {
            prebuilt_stub_bin: Some(&kernel_elf),
            ..Default::default()
        },
        &StubPayloadInputs {
            kernel_elf: &kernel_elf,
            kernel_sig: None,
            init_elf: None,
            binfs_pack: None,
            sysconfig: None,
            boot_policy: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, StubBuildError::InvalidPrebuiltStub(_)));

    let mut stub = build_android_arm64_image_stub(
        &AndroidStubConfig::default(),
        &StubPayloadInputs {
            kernel_elf: &kernel_elf,
            kernel_sig: None,
            init_elf: None,
            binfs_pack: None,
            sysconfig: None,
            boot_policy: None,
        },
    )
    .unwrap();
    let last = stub.len() - 1;
    stub[last] ^= 0xFF;
    assert!(parse_android_arm64_image_stub(&stub).is_err());
}

#[test]
fn boot_stage_core_runs_end_to_end_with_android_abl_board() {
    let mut dtb_buf = [0u8; 8192];
    let dtb_len = make_s25_ultra_dtb(&mut dtb_buf);

    let kernel_elf = make_minimal_aarch64_kernel_elf();
    let stub = build_android_arm64_image_stub(
        &AndroidStubConfig::default(),
        &StubPayloadInputs {
            kernel_elf: &kernel_elf,
            kernel_sig: None,
            init_elf: None,
            binfs_pack: Some(b"BINFS_ANDROID"),
            sysconfig: None,
            boot_policy: None,
        },
    )
    .unwrap();
    let payload = parse_android_arm64_image_stub(&stub).unwrap();

    // 8 MiB host-emulated physical arena
    let mut arena = vec![0u8; 8 * 1024 * 1024];
    let board = AndroidAblBoard::from_host_test(
        &dtb_buf[..dtb_len],
        0x8800_0000,
        &S25_PROFILE_CFG,
        Some(payload),
        &mut arena,
        0x9000_0000,
    )
    .expect("board init must succeed");
    assert_eq!(board.board_config().profile_id, "samsung-s25-ultra-sm-s938w");
    assert!(board.board_config().ram_profiles.is_empty());

    let mut core = BootStageCore::new(board);
    let outcome = core.boot().expect("BootStageCore pipeline must succeed");
    let BootStageOutcome::JumpedToKernel(summary) = outcome else {
        panic!("expected JumpedToKernel outcome");
    };

    assert_eq!(summary.boot_info.validate(), Ok(()));
    assert_eq!(summary.boot_info.hhdm_offset, DEFAULT_HHDM_OFFSET);
    assert_eq!(summary.boot_info.firmware_table_kind, FirmwareTableKind::DeviceTree);
    assert_eq!(summary.boot_info.firmware_table_phys, 0x8800_0000);
    assert_eq!(summary.boot_info.has_framebuffer, 1);
    assert_eq!(summary.boot_info.framebuffer.width, 1440);
    assert_eq!(summary.boot_info.framebuffer.height, 3120);
    assert_eq!(summary.boot_info.framebuffer.pixel_format, PixelFormat::Bgr888);
    assert_eq!(summary.boot_info._pad0[0], BootVerifyStatus::UnlockedDev as u8);
    assert_eq!(summary.jump_args.entry_virt, 0xffff_ffff_8000_1000);
    assert!(summary.jump_args.high_root_phys != 0);

    let log_bytes = core.board().mock_uart.as_ref().unwrap().written_bytes();
    let log_str = core::str::from_utf8(log_bytes).unwrap();
    assert!(log_str.contains("samsung-s25-ultra-sm-s938w"));
    assert_eq!(ARM64_IMAGE_HEADER_SIZE, 64);
}

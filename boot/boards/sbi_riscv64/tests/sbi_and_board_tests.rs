use boot_board_sbi_riscv64::{
    BootStageConfig, BootStageCore, BootStageOutcome, FDT_MAGIC, HartStatus, MockSbiState,
    PlatformBootBoard, SATP_MODE_SV48, SBI_EXT_DBCN, SBI_EXT_HSM, SbiRiscv64Board,
    sbi_console_write_str, sbi_hart_start, sbi_hart_status, sbi_probe_extension, sbi_set_timer,
    sbi_spec_version, sv48_satp,
};
use boot_stage_core::{BootStorageConfig, BootStorageKind, DEFAULT_HHDM_OFFSET};
use runtime_abi::{BOOT_INFO_MAGIC, FirmwareTableKind};

struct FdtBuilder {
    struct_buf: [u8; 4096],
    struct_len: usize,
    strings_buf: [u8; 1024],
    strings_len: usize,
}

impl FdtBuilder {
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

fn build_qemu_riscv64_dtb(out: &mut [u8; 8192]) -> usize {
    let mut b = FdtBuilder::new();
    b.begin("");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);

    b.begin("chosen");
    b.prop_str("bootargs", "console=ttyS0 dinoforge.profile=qemu-riscv64");
    b.prop_u64("linux,initrd-start", 0x8400_0000);
    b.prop_u64("linux,initrd-end", 0x8420_0000);
    b.end();

    b.begin("cpus");
    b.prop_u32("timebase-frequency", 10_000_000);
    for i in 0..4 {
        b.begin(&format!("cpu@{i}"));
        b.prop_str("device_type", "cpu");
        b.end();
    }
    b.end();

    b.begin("memory@80000000");
    b.prop_str("device_type", "memory");
    b.prop_reg64(0x8000_0000, 2 * 1024 * 1024 * 1024);
    b.end();

    b.begin("soc");
    b.prop_u32("#address-cells", 2);
    b.prop_u32("#size-cells", 2);
    b.begin("serial@10000000");
    b.prop_str("compatible", "ns16550a");
    b.prop_reg64(0x1000_0000, 0x100);
    b.end();
    b.begin("plic@c000000");
    b.prop_str("compatible", "riscv,plic0");
    b.prop_reg64(0x0C00_0000, 0x0060_0000);
    b.end();
    b.end();

    b.end();
    b.finish(out)
}

fn make_minimal_riscv64_kernel_elf() -> Vec<u8> {
    let mut elf = vec![0u8; 0x2000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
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
    elf[0x1000..0x1004].copy_from_slice(&0x0000_8067u32.to_le_bytes()); // ret
    elf
}

static QEMU_RISCV64_CFG: BootStageConfig = BootStageConfig {
    profile_id: "qemu-riscv64",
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
fn sbi_mock_console_hsm_and_timer_behave_cleanly() {
    let mut sbi = MockSbiState::new();
    assert_eq!(sbi_spec_version(Some(&mut sbi)), Ok(0x0200_0000));
    assert!(sbi_probe_extension(SBI_EXT_DBCN, Some(&mut sbi)));
    assert!(sbi_probe_extension(SBI_EXT_HSM, Some(&mut sbi)));

    sbi_console_write_str("OpenSBI OK\n", Some(&mut sbi));
    assert_eq!(sbi.console_bytes(), b"OpenSBI OK\r\n");

    assert_eq!(sbi_hart_status(0, Some(&mut sbi)), Ok(HartStatus::Started));
    assert_eq!(sbi_hart_status(1, Some(&mut sbi)), Ok(HartStatus::Stopped));
    sbi_hart_start(1, 0x8020_0000, 0xDEAD_BEEF, Some(&mut sbi)).expect("hart 1 must start");
    assert_eq!(sbi_hart_status(1, Some(&mut sbi)), Ok(HartStatus::Started));
    sbi_set_timer(123_456, Some(&mut sbi)).unwrap();
    assert_eq!(sbi.last_timer_deadline, 123_456);
}

#[test]
fn sbi_riscv64_board_runs_boot_stage_core_sv48_end_to_end() {
    let mut dtb = [0u8; 8192];
    let len = build_qemu_riscv64_dtb(&mut dtb);
    let kernel_elf = make_minimal_riscv64_kernel_elf();
    let mut arena = vec![0u8; 8 * 1024 * 1024];

    let mut board = SbiRiscv64Board::from_host_test(
        &QEMU_RISCV64_CFG,
        0,
        &dtb[..len],
        0x8200_0000,
        &mut arena,
        0x8300_0000,
    )
    .expect("FDT must parse")
    .with_kernel(&kernel_elf, None);

    assert_eq!(board.board_config().profile_id, "qemu-riscv64");
    assert_eq!(board.fdt.cpu_count, 4);
    assert_eq!(board.fdt.timebase_hz, 10_000_000);
    assert_eq!(board.wake_secondary_harts(0x8020_0000, 0), 3);

    let mut core = BootStageCore::new(board);
    let outcome = core.boot().expect("BootStageCore must succeed on SbiRiscv64Board");
    let BootStageOutcome::JumpedToKernel(summary) = outcome else {
        panic!("expected JumpedToKernel");
    };

    assert_eq!(summary.boot_info.magic, BOOT_INFO_MAGIC);
    assert_eq!(summary.boot_info.validate(), Ok(()));
    assert_eq!(summary.boot_info.hhdm_offset, DEFAULT_HHDM_OFFSET);
    assert_eq!(summary.boot_info.firmware_table_kind, FirmwareTableKind::DeviceTree);
    assert_eq!(summary.boot_info.early_uart_base, 0x1000_0000);
    assert_eq!(summary.jump_args.high_root_phys, 0);
    assert_ne!(
        sv48_satp(summary.jump_args.root_phys) & SATP_MODE_SV48,
        0
    );

    let sbi_log = core::str::from_utf8(core.board().mock_sbi.as_ref().unwrap().console_bytes()).unwrap();
    assert!(sbi_log.contains("qemu-riscv64"));
    let uart_log = core::str::from_utf8(core.board().mock_uart.as_ref().unwrap().written_bytes()).unwrap();
    assert!(uart_log.contains("qemu-riscv64"));
}

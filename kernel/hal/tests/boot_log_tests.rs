use core::fmt::Write;
use kernel_hal::boot_log;
use kernel_hal::{BlockDevice, NullBlockDevice, PlatformConsole, PlatformDevices, PlatformInfo};
use runtime_abi::{
    BOOT_INFO_FLAG_BOOT_LOG, BOOT_LOG_DATA_CAPACITY, BOOT_LOG_HANDOFF_BYTES, BOOT_LOG_MAGIC,
    BootInfo, EarlyUartKind, FingerprintMode, FirmwareTableKind, FramebufferInfo,
    append_raw_boot_log_ring, init_raw_boot_log_ring, read_raw_boot_log_ring,
};

struct DummyInfo;
impl PlatformInfo for DummyInfo {
    const MACHINE_ID: &'static str = "test-boot-log";
    const TARGET_CPU: &'static str = "generic";
    const NUM_CORES: usize = 1;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Off;
    const KERNEL_CORES_MASK: u64 = 1;
    const USER_CORES_MASK: u64 = 0;
    const ALLOW_EXCLUSIVE_PINNING: bool = false;
    const REBAR_SPARSE_APERTURE: bool = false;
    const VIRTUAL_MMIO_BRIDGE: bool = false;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct DummyDevices {
    uart: Vec<u8>,
}

impl PlatformDevices for DummyDevices {
    type Info = DummyInfo;
    type BootBlock = NullBlockDevice;

    fn init(_boot_info: &BootInfo) -> Self {
        Self { uart: Vec::new() }
    }

    fn write_console(&mut self, s: &str) {
        self.uart.extend_from_slice(s.as_bytes());
    }
}

#[test]
fn raw_boot_log_ring_roundtrip_and_truncation() {
    let mut mem = vec![0xAAu8; BOOT_LOG_HANDOFF_BYTES];
    unsafe {
        assert!(read_raw_boot_log_ring(mem.as_ptr()).is_none());
        init_raw_boot_log_ring(mem.as_mut_ptr());
        assert_eq!(&mem[0..8], &BOOT_LOG_MAGIC);
        append_raw_boot_log_ring(mem.as_mut_ptr(), b"[DINOBOOT-BPMP] ok\n", false);
        append_raw_boot_log_ring(mem.as_mut_ptr(), b"[DINOBOOT-STAGE1] ok\n", false);
        let (slice, dropped) = read_raw_boot_log_ring(mem.as_ptr()).expect("valid ring");
        assert_eq!(slice, b"[DINOBOOT-BPMP] ok\n[DINOBOOT-STAGE1] ok\n");
        assert_eq!(dropped, 0);

        let big = vec![b'X'; BOOT_LOG_DATA_CAPACITY];
        append_raw_boot_log_ring(mem.as_mut_ptr(), &big, false);
        let (full, dropped_after) = read_raw_boot_log_ring(mem.as_ptr()).expect("full ring");
        assert_eq!(full.len(), BOOT_LOG_DATA_CAPACITY);
        assert_eq!(dropped_after as usize, slice.len());
    }
}

#[test]
fn platform_console_tees_into_hal_boot_log_and_preserves_early_prefix() {
    boot_log::reset_for_test();
    let mut dev = DummyDevices { uart: Vec::new() };
    {
        let mut con = PlatformConsole(&mut dev);
        writeln!(con, "[kernel] early line").unwrap();
    }
    boot_log::import_early(b"[DINOBOOT-BPMP] stage0\n[DINOBOOT-STAGE1] stage1\n", 0);
    {
        let mut con = PlatformConsole(&mut dev);
        writeln!(con, "[dinofs] mounted").unwrap();
    }

    let mut out = vec![0u8; 4096];
    let (n, stats) = boot_log::snapshot(&mut out);
    let text = core::str::from_utf8(&out[..n]).unwrap();
    assert_eq!(
        text,
        "[DINOBOOT-BPMP] stage0\n[DINOBOOT-STAGE1] stage1\n[kernel] early line\n[dinofs] mounted\n"
    );
    assert!(stats.early_bytes > 0);
    assert!(stats.kernel_bytes > 0);
    assert_eq!(stats.total_bytes, n);
    assert_eq!(
        core::str::from_utf8(&dev.uart).unwrap(),
        "[kernel] early line\n[dinofs] mounted\n"
    );

    let mut bi = BootInfo {
        magic: runtime_abi::BOOT_INFO_MAGIC,
        abi_version: runtime_abi::BOOT_INFO_ABI_VERSION,
        struct_size: core::mem::size_of::<BootInfo>() as u32,
        hw_fingerprint: [0; 32],
        fingerprint_mode: FingerprintMode::Off,
        fingerprint_matched: 1,
        _pad0: [0; 3],
        page_size: 4096,
        hhdm_offset: 0xffff_8000_0000_0000,
        kernel_phys_base: 0,
        kernel_virt_base: 0,
        kernel_size: 0,
        memory_map: runtime_abi::AbiSlice::from_raw(0, 0),
        firmware_table_kind: FirmwareTableKind::None,
        _pad1: 0,
        firmware_table_phys: 0,
        has_framebuffer: 0,
        _pad2: [0; 7],
        framebuffer: FramebufferInfo::empty(),
        boot_volume_guid: [0; 16],
        initrd_phys_base: 0,
        initrd_size: 0,
        binpack_phys_base: 0,
        binpack_size: 0,
        early_uart_base: 0,
        early_uart_kind: EarlyUartKind::None,
        _pad3: 0,
    };
    assert!(!bi.has_boot_log_handoff());
    bi.set_boot_log_handoff();
    assert!(bi.has_boot_log_handoff());
    assert_eq!(bi._pad3, BOOT_INFO_FLAG_BOOT_LOG);
    assert!(bi.validate().is_ok());

    let mut null_blk = NullBlockDevice;
    assert!(!null_blk.write_boot_log_mirror(b"test"));
}

use kernel_hal::{
    BlockDevice, CpuId, HalError, MemoryType, MonotonicClock, NullBlockDevice, PageFlags, PhysAddr,
    VirtAddr, crc32c_sw,
};

struct FixedClock {
    ticks: u64,
    freq: u64,
}

impl MonotonicClock for FixedClock {
    fn now_ticks(&self) -> u64 {
        self.ticks
    }

    fn ticks_per_sec(&self) -> u64 {
        self.freq
    }
}

#[test]
fn phys_addr_alignment_helpers() {
    let p = PhysAddr::new(0x1234_5678);
    assert_eq!(p.as_u64(), 0x1234_5678);
    assert_eq!(p.align_down(4096), PhysAddr::new(0x1234_5000));
    assert_eq!(p.align_up(4096), PhysAddr::new(0x1234_6000));

    let aligned = PhysAddr::new(0x4000);
    assert_eq!(aligned.align_down(4096), aligned);
    assert_eq!(aligned.align_up(4096), aligned);
    assert_eq!(aligned.align_down(16384), aligned);
    assert_eq!(aligned.align_up(16384), aligned);
}

#[test]
fn virt_addr_and_cpu_id_basics() {
    let va = VirtAddr::new(0xffff_8000_0010_0000);
    assert_eq!(va.as_u64(), 0xffff_8000_0010_0000);
    assert_eq!(va.as_ptr::<u8>() as u64, 0xffff_8000_0010_0000);
    assert_eq!(va.as_mut_ptr::<u64>() as u64, 0xffff_8000_0010_0000);
    assert_eq!(CpuId(3).0, 3);
}

#[test]
fn page_flags_presets_and_encryption() {
    assert!(PageFlags::KERNEL_RO.readable && !PageFlags::KERNEL_RO.writable);
    assert!(PageFlags::KERNEL_RW.readable && PageFlags::KERNEL_RW.writable);
    assert!(PageFlags::KERNEL_RX.executable && !PageFlags::KERNEL_RX.writable);
    assert_eq!(PageFlags::KERNEL_MMIO.mem_type, MemoryType::DeviceMmio);
    assert_eq!(PageFlags::KERNEL_WC.mem_type, MemoryType::WriteCombining);
    assert!(!PageFlags::KERNEL_RW.is_encrypted());
    assert!(PageFlags::KERNEL_RW_ENCRYPTED.is_encrypted());
}

#[test]
fn crc32c_sw_rfc3720_standard_vector() {
    assert_eq!(crc32c_sw(b""), 0);
    assert_eq!(crc32c_sw(b"123456789"), 0xE306_9283);
}

#[test]
fn monotonic_clock_now_ns_and_zero_freq_guard() {
    let clk = FixedClock {
        ticks: 25_000_000,
        freq: 100_000_000,
    };
    assert_eq!(clk.now_ns(), 250_000_000);

    let uninit = FixedClock { ticks: 42, freq: 0 };
    assert_eq!(uninit.now_ns(), 0);
}

#[test]
fn null_block_device_reports_empty_and_unsupported() {
    let mut dev = NullBlockDevice;
    assert_eq!(dev.sector_size(), 0);
    assert_eq!(dev.sector_count(), 0);
    let mut buf = [0u8; 512];
    assert_eq!(dev.read_sector(0, &mut buf), Err(HalError::Unsupported));
    assert_eq!(dev.write_sector(0, &buf), Err(HalError::Unsupported));
    assert_eq!(dev.flush(), Ok(()));
}

use drv_serial_uart::{MmioBus32Stride4, new_mmio32_preinit};
use kernel_hal::{ConsoleWriter, RegBus8};

#[repr(C, align(64))]
struct MockUartRegs([u32; 16]);

#[test]
fn mmio32_stride4_uses_four_byte_register_offsets() {
    let mut regs = MockUartRegs([0u32; 16]);
    let base = regs.0.as_mut_ptr() as u64;
    let bus = MmioBus32Stride4::new(base);
    assert_eq!(bus.base(), base);

    // Reg 0 -> THR/RBR at offset +0x00 (word index 0)
    bus.write8(0, b'A');
    assert_eq!(regs.0[0], b'A' as u32);
    assert_eq!(bus.read8(0), b'A');

    // Reg 3 -> LCR at offset +0x0C (word index 3)
    bus.write8(3, 0x03);
    assert_eq!(regs.0[3], 0x03);
    assert_eq!(bus.read8(3), 0x03);

    // Reg 5 -> LSR at offset +0x14 (word index 5)
    unsafe { core::ptr::write_volatile(&mut regs.0[5], 0x61) };
    assert_eq!(bus.read8(5), 0x61);
}

#[test]
fn new_mmio32_preinit_preserves_bootloader_baud_and_writes_tx_with_bounded_spin() {
    let mut regs = MockUartRegs([0u32; 16]);
    let base = regs.0.as_mut_ptr() as u64;
    unsafe {
        core::ptr::write_volatile(&mut regs.0[1], 0x00); // IER
        core::ptr::write_volatile(&mut regs.0[3], 0x03); // LCR (8N1, DLAB=0)
        core::ptr::write_volatile(&mut regs.0[5], 0x20); // LSR (THRE ready)
    }

    let mut uart = new_mmio32_preinit(base);
    // Construction must not clobber LCR/IER/DLL/DLH.
    assert_eq!(unsafe { core::ptr::read_volatile(&regs.0[3]) }, 0x03);
    assert_eq!(unsafe { core::ptr::read_volatile(&regs.0[1]) }, 0x00);

    // Transmit a byte through THR (+0x00) while LSR (+0x14) reports THRE=1.
    uart.write_str("X");
    assert_eq!(unsafe { core::ptr::read_volatile(&regs.0[0]) }, b'X' as u32);

    // Receive path checks LSR bit 0 (+0x14) and reads RBR (+0x00).
    assert_eq!(uart.hw.try_read_byte(), None);
    unsafe {
        core::ptr::write_volatile(&mut regs.0[0], b'Z' as u32);
        core::ptr::write_volatile(&mut regs.0[5], 0x21); // THRE | DR
    }
    assert_eq!(uart.hw.try_read_byte(), Some(b'Z'));

    // Bounded spin timeout prevents deadlock even if LSR.THRE never sets.
    unsafe { core::ptr::write_volatile(&mut regs.0[5], 0x00) };
    uart.write_str("!");
    assert_eq!(unsafe { core::ptr::read_volatile(&regs.0[0]) }, b'!' as u32);
}

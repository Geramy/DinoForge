use drv_serial_uart::devices::tegra210::attach_mmio;
use kernel_hal::ConsoleWriter;

#[test]
fn tegra_uarta_attaches_without_retuning_and_uses_word_spaced_registers() {
    let mut regs = [0u32; 8];
    regs[0] = 0xDD;
    regs[1] = 0x5A;
    regs[3] = 0x03;
    regs[5] = 0x20;
    let before = regs;

    let mut uart = attach_mmio(regs.as_mut_ptr() as u64);
    assert_eq!(
        regs, before,
        "attach changed the bootloader's UART settings"
    );

    uart.write_str("A");
    assert_eq!(regs[0], u32::from(b'A'));
    assert_eq!(regs[1], before[1]);
    assert_eq!(regs[3], before[3]);
    assert_eq!(regs[5], before[5]);
}

//! Profile-driven Tegra210 GPIO direction and output setup during BPMP boot.

use crate::bringup::{mmio_read32, mmio_write32};

pub(crate) fn gpio_apply(
    gpio_base: u32,
    bank_off: u32,
    port_off: u32,
    bit: u8,
    output: bool,
    high: bool,
) {
    if gpio_base == 0 || bit >= 8 {
        return;
    }
    let mask = 1u32 << bit;
    let cnf = gpio_base + bank_off + port_off;
    let oe = cnf + 0x10;
    let out = cnf + 0x20;
    if !output {
        mmio_write32(oe, mmio_read32(oe) & !mask);
        mmio_write32(cnf, mmio_read32(cnf) | mask);
        return;
    }
    mmio_write32(cnf, mmio_read32(cnf) | mask);
    let cur_out = mmio_read32(out);
    mmio_write32(out, if high { cur_out | mask } else { cur_out & !mask });
    let cur_oe = mmio_read32(oe);
    mmio_write32(oe, cur_oe | mask);
}

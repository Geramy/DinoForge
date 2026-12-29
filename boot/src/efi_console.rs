#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use core::arch::asm;

#[cfg(target_arch = "x86_64")]
pub(crate) fn serial_init() {
    outb(0x3f9, 0x00);
    outb(0x3fb, 0x80);
    outb(0x3f8, 0x01);
    outb(0x3f9, 0x00);
    outb(0x3fb, 0x03);
    outb(0x3fa, 0xC7);
    outb(0x3fc, 0x0B);
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub(crate) fn serial_init() {}

#[cfg(target_arch = "x86_64")]
fn serial_byte(b: u8) {
    while (inb(0x3fd) & 0x20) == 0 {
        core::hint::spin_loop();
    }
    outb(0x3f8, b);
}

#[cfg(target_arch = "aarch64")]
fn serial_byte(b: u8) {
    const PL011_BASE: usize = 0x0900_0000;
    const PL011_FR: usize = PL011_BASE + 0x18;
    unsafe {
        loop {
            let fr: u32;
            asm!(
                "ldr {val:w}, [{addr}]",
                val = out(reg) fr,
                addr = in(reg) PL011_FR,
                options(nostack, preserves_flags)
            );
            if (fr & (1 << 5)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let val = b as u32;
        asm!(
            "str {val:w}, [{addr}]",
            val = in(reg) val,
            addr = in(reg) PL011_BASE,
            options(nostack, preserves_flags)
        );
    }
}

#[cfg(target_arch = "riscv64")]
fn serial_byte(b: u8) {
    const NS16550_BASE: usize = 0x1000_0000;
    unsafe {
        while (core::ptr::read_volatile((NS16550_BASE + 5) as *const u8) & 0x20) == 0 {
            core::hint::spin_loop();
        }
        core::ptr::write_volatile(NS16550_BASE as *mut u8, b);
    }
}

pub(crate) fn serial_str(s: &str) {
    for b in s.bytes() {
        if b == b'\n' {
            serial_byte(b'\r');
        }
        serial_byte(b);
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn outb(port: u16, val: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn inb(port: u16) -> u8 {
    let val: u8;
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

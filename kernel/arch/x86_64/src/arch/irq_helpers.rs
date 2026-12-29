#[cfg(target_arch = "x86_64")]
use core::arch::asm;

#[inline(always)]
pub(super) fn disable_irqs() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("cli", options(nomem, nostack, preserves_flags));
    }
}

#[inline(always)]
pub(super) fn enable_irqs() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

#[inline(always)]
pub(super) fn save_and_disable_irqs() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        let rflags: u64;
        asm!("pushfq; pop {}; cli", out(reg) rflags, options(preserves_flags));
        rflags
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        0
    }
}

#[inline(always)]
pub(super) fn restore_irqs(state: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        if (state & 0x200) != 0 {
            asm!("sti", options(nomem, nostack, preserves_flags));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    let _ = state;
}

#[inline(always)]
pub(super) fn halt_once() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let rflags: u64;
        asm!("pushfq; pop {}", out(reg) rflags, options(nomem, preserves_flags));
        if (rflags & 0x200) == 0 {
            asm!("sti; hlt; cli", options(nomem, nostack, preserves_flags));
        } else {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}

pub(super) fn halt_loop() -> ! {
    loop {
        disable_irqs();
        #[cfg(target_arch = "x86_64")]
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}

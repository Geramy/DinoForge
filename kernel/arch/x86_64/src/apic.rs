use crate::idt::{VECTOR_SPURIOUS, VECTOR_TIMER};
#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_hal::{CpuId, MsiConfig, TimerInfo};

const IA32_APIC_BASE_MSR: u32 = 0x1B;
const X2APIC_EOI_MSR: u32 = 0x80B;
const X2APIC_SVR_MSR: u32 = 0x80F;
const X2APIC_LVT_TIMER_MSR: u32 = 0x832;
const X2APIC_TIMER_INIT_MSR: u32 = 0x838;
const X2APIC_TIMER_CURR_MSR: u32 = 0x839;
const X2APIC_TIMER_DIV_MSR: u32 = 0x83E;

const LAPIC_EOI_OFF: u64 = 0x0B0;
const LAPIC_SVR_OFF: u64 = 0x0F0;
const LAPIC_ICR_LOW_OFF: u64 = 0x300;
const LAPIC_ICR_HIGH_OFF: u64 = 0x310;
const LAPIC_LVT_TIMER_OFF: u64 = 0x320;
const LAPIC_TIMER_INIT_OFF: u64 = 0x380;
const LAPIC_TIMER_CURR_OFF: u64 = 0x390;
const LAPIC_TIMER_DIV_OFF: u64 = 0x3E0;
const X2APIC_ICR_MSR: u32 = 0x830;
const LAPIC_ICR_DELIVERY_PENDING: u32 = 1 << 12;

const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;

static USE_X2APIC: AtomicBool = AtomicBool::new(false);
static XAPIC_VIRT_BASE: AtomicU64 = AtomicU64::new(0);

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn rdmsr(_msr: u32) -> u64 {
    0
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") val as u32,
            in("edx") (val >> 32) as u32,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn wrmsr(_msr: u32, _val: u64) {}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn outb(port: u16, val: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn outb(_port: u16, _val: u8) {}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
unsafe fn inb(_port: u16) -> u8 {
    0x20
}

fn mask_legacy_pic() {
    unsafe {
        // Mask all IRQs on master and slave 8259 PICs (we use x2APIC/MSI-X exclusively)
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);
    }
}

fn cpu_supports_x2apic() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let ecx: u32;
        unsafe {
            asm!(
                "push rbx",
                "cpuid",
                "pop rbx",
                inout("eax") 1u32 => _,
                out("ecx") ecx,
                out("edx") _,
                options(nomem, preserves_flags)
            );
        }
        (ecx & (1 << 21)) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

fn write_apic_reg(x2_msr: u32, mmio_off: u64, val: u32) {
    if USE_X2APIC.load(Ordering::Relaxed) {
        unsafe { wrmsr(x2_msr, val as u64) };
    } else {
        let base = XAPIC_VIRT_BASE.load(Ordering::Relaxed);
        if base != 0 {
            unsafe { core::ptr::write_volatile((base + mmio_off) as *mut u32, val) };
        }
    }
}

fn read_apic_reg(x2_msr: u32, mmio_off: u64) -> u32 {
    if USE_X2APIC.load(Ordering::Relaxed) {
        unsafe { rdmsr(x2_msr) as u32 }
    } else {
        let base = XAPIC_VIRT_BASE.load(Ordering::Relaxed);
        if base != 0 {
            unsafe { core::ptr::read_volatile((base + mmio_off) as *const u32) }
        } else {
            0
        }
    }
}

/// Calibrate LAPIC timer ticks per 10 ms using PIT channel 2 one-shot gate.
fn calibrate_lapic_ticks_per_ms() -> u64 {
    // Configure LAPIC divider = 16, masked one-shot, max initial count
    write_apic_reg(X2APIC_TIMER_DIV_MSR, LAPIC_TIMER_DIV_OFF, 0x3);
    write_apic_reg(
        X2APIC_LVT_TIMER_MSR,
        LAPIC_LVT_TIMER_OFF,
        (1 << 16) | (VECTOR_TIMER as u32),
    );
    write_apic_reg(X2APIC_TIMER_INIT_MSR, LAPIC_TIMER_INIT_OFF, u32::MAX);

    // PIT channel 2: 1193182 Hz / 100 = 11932 ticks (~10 ms)
    const PIT_10MS: u16 = 11932;
    unsafe {
        let gate = inb(0x61);
        outb(0x61, (gate & 0xFD) | 0x01); // Gate2=1, speaker=0
        outb(0x43, 0xB0); // Channel 2, lobyte/hibyte, mode 0 (interrupt on terminal count)
        outb(0x42, (PIT_10MS & 0xFF) as u8);
        outb(0x42, (PIT_10MS >> 8) as u8);
        // Restart channel 2 pulse
        let g = inb(0x61);
        outb(0x61, g & 0xFE);
        outb(0x61, g | 0x01);

        // Wait for PIT channel 2 OUT (bit 5 of port 0x61) with bounded spin guard
        let mut spins = 0u32;
        while (inb(0x61) & 0x20) == 0 && spins < 50_000_000 {
            core::hint::spin_loop();
            spins += 1;
        }
    }

    let remaining = read_apic_reg(X2APIC_TIMER_CURR_MSR, LAPIC_TIMER_CURR_OFF);
    write_apic_reg(X2APIC_TIMER_INIT_MSR, LAPIC_TIMER_INIT_OFF, 0);

    let elapsed_10ms = (u32::MAX - remaining) as u64;
    let per_ms = elapsed_10ms / 10;
    // Clamp to sensible bounds in case a hypervisor emulates fast/slow PIT
    per_ms.clamp(10_000, 100_000_000)
}

pub fn init(tick_hz: u32) -> TimerInfo {
    mask_legacy_pic();

    let x2 = cpu_supports_x2apic();
    let mut base_msr = unsafe { rdmsr(IA32_APIC_BASE_MSR) };
    base_msr |= 1 << 11; // Global APIC enable
    if x2 {
        base_msr |= 1 << 10; // x2APIC mode
        USE_X2APIC.store(true, Ordering::Relaxed);
    } else {
        let phys_base = base_msr & 0xFFFF_F000;
        XAPIC_VIRT_BASE.store(HHDM_OFFSET + phys_base, Ordering::Relaxed);
    }
    unsafe { wrmsr(IA32_APIC_BASE_MSR, base_msr) };

    // Enable APIC software bit (bit 8) and configure spurious vector 0xFF
    write_apic_reg(X2APIC_SVR_MSR, LAPIC_SVR_OFF, 0x100 | (VECTOR_SPURIOUS as u32));

    let ticks_per_ms = calibrate_lapic_ticks_per_ms();
    let hz = tick_hz.max(1);
    let period_ticks = ((ticks_per_ms * 1000) / hz as u64).clamp(1_000, u32::MAX as u64) as u32;

    // Arm periodic timer interrupt on VECTOR_TIMER (bit 17 = periodic)
    write_apic_reg(X2APIC_TIMER_DIV_MSR, LAPIC_TIMER_DIV_OFF, 0x3);
    write_apic_reg(
        X2APIC_LVT_TIMER_MSR,
        LAPIC_LVT_TIMER_OFF,
        (1 << 17) | (VECTOR_TIMER as u32),
    );
    write_apic_reg(X2APIC_TIMER_INIT_MSR, LAPIC_TIMER_INIT_OFF, period_ticks);

    TimerInfo {
        irq_chip_name: if x2 { "x2apic" } else { "xapic" },
        timer_name: "lapic-periodic",
        tick_hz: hz,
        ticks_per_ms,
    }
}

#[inline]
pub fn eoi() {
    write_apic_reg(X2APIC_EOI_MSR, LAPIC_EOI_OFF, 0);
}

pub fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig {
    // Standard x86 MSI address format: 0xFEE0_0000 | (dest_apic_id << 12)
    MsiConfig {
        address: 0xFEE0_0000 | ((target.0 as u64 & 0xFF) << 12),
        data: vector as u32,
    }
}

/// Broadcasts a fixed-delivery IPI with `vector` to all other CPUs (shorthand = All Excluding Self).
pub fn send_ipi_all_excluding_self(vector: u8) {
    // Destination Shorthand = 0b11 (All Excluding Self << 18), Level = Assert (1 << 14), Fixed (0 << 8)
    let icr_low: u32 = (0b11 << 18) | (1 << 14) | (vector as u32);
    if USE_X2APIC.load(Ordering::Acquire) {
        unsafe {
            #[cfg(target_arch = "x86_64")]
            asm!("mfence", options(nostack, preserves_flags));
            wrmsr(X2APIC_ICR_MSR, icr_low as u64);
        }
        return;
    }
    let base = XAPIC_VIRT_BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    let low_ptr = (base + LAPIC_ICR_LOW_OFF) as *mut u32;
    let high_ptr = (base + LAPIC_ICR_HIGH_OFF) as *mut u32;
    for _ in 0..1_000_000u32 {
        if (unsafe { core::ptr::read_volatile(low_ptr) } & LAPIC_ICR_DELIVERY_PENDING) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    unsafe {
        core::ptr::write_volatile(high_ptr, 0);
        core::ptr::write_volatile(low_ptr, icr_low);
    }
    for _ in 0..1_000_000u32 {
        if (unsafe { core::ptr::read_volatile(low_ptr) } & LAPIC_ICR_DELIVERY_PENDING) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
}

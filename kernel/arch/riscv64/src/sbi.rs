//! RISC-V SBI v0.2 (Timer, HSM, Reset), timer preemption hook, and PLIC interrupt controller.

#[cfg(target_arch = "riscv64")]
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_hal::{CpuId, HalError, IrqController, IrqToken, MsiConfig};

#[cfg(target_arch = "riscv64")]
const SBI_EXT_TIME: usize = 0x5449_4D45;
#[cfg(target_arch = "riscv64")]
const SBI_EXT_SRST: usize = 0x5352_5354;

const HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;
/// QEMU `virt` default PLIC physical base (`0x0C00_0000`) mapped through HHDM.
const DEFAULT_PLIC_VIRT: u64 = HHDM_OFFSET + 0x0C00_0000;

/// Maximum PLIC interrupt sources supported by the static dispatch table.
pub const MAX_PLIC_IRQS: usize = 128;

static TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
static TIMER_DELTA: AtomicU64 = AtomicU64::new(100_000); // 10 MHz QEMU virt / 100 Hz
static TIMER_HOOK: AtomicU64 = AtomicU64::new(0);

static PLIC_BASE_VIRT: AtomicU64 = AtomicU64::new(DEFAULT_PLIC_VIRT);
static IRQ_HANDLERS: [AtomicU64; MAX_PLIC_IRQS] = [const { AtomicU64::new(0) }; MAX_PLIC_IRQS];

#[inline]
pub fn sbi_call(ext: usize, fid: usize, a0: usize, a1: usize, a2: usize) -> (isize, isize) {
    #[cfg(target_arch = "riscv64")]
    {
        let err: isize;
        let val: isize;
        unsafe {
            asm!(
                "ecall",
                in("a7") ext,
                in("a6") fid,
                inlateout("a0") a0 => err,
                inlateout("a1") a1 => val,
                in("a2") a2,
                options(nomem, nostack)
            );
        }
        (err, val)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = (ext, fid, a0, a1, a2);
        (-2, 0)
    }
}

#[inline]
pub fn rdtime() -> u64 {
    #[cfg(target_arch = "riscv64")]
    {
        let t: u64;
        unsafe { asm!("csrr {}, time", out(reg) t, options(nomem, nostack)) };
        t
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        0
    }
}

/// Registers a preemptive scheduler / tick callback invoked on every SBI Supervisor Timer IRQ.
pub fn register_timer_hook(hook: fn()) {
    TIMER_HOOK.store(hook as usize as u64, Ordering::Release);
}

/// Configures the mapped virtual base address of the RISC-V PLIC MMIO region.
pub fn set_plic_base(base_virt: u64) {
    PLIC_BASE_VIRT.store(base_virt, Ordering::Release);
}

/// Registers a device IRQ handler for PLIC source `irq_id` (`1..MAX_PLIC_IRQS`).
/// On RISC-V targets with a mapped PLIC, sets S-mode threshold to 0 and enables the IRQ in PLIC + `sie.SEIE`.
pub fn register_irq_handler(irq_id: u32, handler: fn(u32)) {
    let idx = irq_id as usize;
    if idx == 0 || idx >= MAX_PLIC_IRQS {
        return;
    }
    IRQ_HANDLERS[idx].store(handler as usize as u64, Ordering::Release);

    #[cfg(target_arch = "riscv64")]
    {
        let base = PLIC_BASE_VIRT.load(Ordering::Acquire);
        if base != 0 {
            let mut plic = RiscvPlic::new(base);
            plic.set_threshold(0);
            plic.enable_irq(irq_id);
            unsafe {
                // Enable Supervisor External Interrupt (SEIE = bit 9 in sie)
                asm!("csrs sie, {}", in(reg) 1u64 << 9, options(nomem, nostack));
            }
        }
    }
}

/// Clears a previously registered PLIC IRQ handler for `irq_id`.
pub fn unregister_irq_handler(irq_id: u32) {
    let idx = irq_id as usize;
    if idx < MAX_PLIC_IRQS {
        IRQ_HANDLERS[idx].store(0, Ordering::Release);
    }
}

/// Dispatches a registered PLIC IRQ handler directly (also used by host unit tests).
#[inline]
pub fn dispatch_registered_irq(irq_id: u32) -> bool {
    let idx = irq_id as usize;
    if idx >= MAX_PLIC_IRQS {
        return false;
    }
    let f_addr = IRQ_HANDLERS[idx].load(Ordering::Acquire);
    if f_addr != 0 {
        let handler: fn(u32) = unsafe { core::mem::transmute(f_addr as usize) };
        handler(irq_id);
        true
    } else {
        false
    }
}

/// Claims a pending S-mode external interrupt from `RiscvPlic`, dispatches its registered handler,
/// and writes the PLIC completion register.
pub fn handle_external_irq() {
    let base = PLIC_BASE_VIRT.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    let mut plic = RiscvPlic::new(base);
    if let Some(token) = plic.acknowledge() {
        let _ = dispatch_registered_irq(token.0);
        plic.end_of_interrupt(token);
    }
}

pub fn init_timer(tick_hz: u32) -> u64 {
    const VIRT_TIMEBASE_HZ: u64 = 10_000_000;
    let delta = (VIRT_TIMEBASE_HZ / (tick_hz.max(1) as u64)).max(1000);
    TIMER_DELTA.store(delta, Ordering::Release);

    #[cfg(target_arch = "riscv64")]
    {
        let next = rdtime().wrapping_add(delta);
        let _ = sbi_call(SBI_EXT_TIME, 0, next as usize, 0, 0);
        unsafe {
            // Enable Supervisor Timer Interrupt (STIE = bit 5) and External Interrupt (SEIE = bit 9)
            asm!("csrs sie, {}", in(reg) (1u64 << 5) | (1u64 << 9), options(nomem, nostack));
        }
    }
    VIRT_TIMEBASE_HZ / 1000
}

pub fn on_timer_irq() {
    TIMER_TICKS.fetch_add(1, Ordering::Relaxed);
    let _delta = TIMER_DELTA.load(Ordering::Relaxed);

    #[cfg(target_arch = "riscv64")]
    {
        let next = rdtime().wrapping_add(_delta);
        let _ = sbi_call(SBI_EXT_TIME, 0, next as usize, 0, 0);
    }

    let hook_addr = TIMER_HOOK.load(Ordering::Acquire);
    if hook_addr != 0 {
        let hook: fn() = unsafe { core::mem::transmute(hook_addr as usize) };
        hook();
    }
}

pub fn timer_ticks() -> u64 {
    let irq = TIMER_TICKS.load(Ordering::Relaxed);
    if irq > 0 {
        irq
    } else {
        rdtime() / 100_000
    }
}

pub fn system_shutdown() -> ! {
    #[cfg(target_arch = "riscv64")]
    let _ = sbi_call(SBI_EXT_SRST, 0, 0, 0, 0);
    loop {
        #[cfg(target_arch = "riscv64")]
        unsafe {
            asm!("wfi", options(nomem, nostack));
        }
        #[cfg(not(target_arch = "riscv64"))]
        core::hint::spin_loop();
    }
}

/// Platform-Level Interrupt Controller (PLIC) MMIO driver for RISC-V.
pub struct RiscvPlic {
    base_virt: u64,
}

impl RiscvPlic {
    pub const fn new(base_virt: u64) -> Self {
        Self { base_virt }
    }

    /// Sets the S-mode priority threshold register (`base + 0x20_1000`) for context 1 (hart 0 S-mode).
    pub fn set_threshold(&mut self, threshold: u32) {
        let thr = (self.base_virt + 0x20_1000) as *mut u32;
        unsafe { thr.write_volatile(threshold) };
    }
}

impl IrqController for RiscvPlic {
    fn enable_irq(&mut self, irq: u32) {
        let prio = (self.base_virt + (irq as u64) * 4) as *mut u32;
        let en = (self.base_virt + 0x2080 + ((irq / 32) as u64) * 4) as *mut u32;
        unsafe {
            prio.write_volatile(1);
            let cur = en.read_volatile();
            en.write_volatile(cur | (1u32 << (irq % 32)));
        }
    }

    fn disable_irq(&mut self, irq: u32) {
        let en = (self.base_virt + 0x2080 + ((irq / 32) as u64) * 4) as *mut u32;
        unsafe {
            let cur = en.read_volatile();
            en.write_volatile(cur & !(1u32 << (irq % 32)));
        }
    }

    fn acknowledge(&mut self) -> Option<IrqToken> {
        let claim = (self.base_virt + 0x20_1004) as *const u32;
        let id = unsafe { claim.read_volatile() };
        if id == 0 { None } else { Some(IrqToken(id)) }
    }

    fn end_of_interrupt(&mut self, token: IrqToken) {
        let claim = (self.base_virt + 0x20_1004) as *mut u32;
        unsafe { claim.write_volatile(token.0) };
    }

    fn allocate_msi(&mut self, target: CpuId) -> Result<MsiConfig, HalError> {
        Ok(MsiConfig {
            address: 0x2800_0000 | ((target.0 as u64) << 12),
            data: 1,
        })
    }

    fn send_ipi(&mut self, target: CpuId, _vector: u8) {
        let mask = 1usize << (target.0 & 63);
        let _ = sbi_call(0x7350_49, 0, mask, 0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;

    static PLIC_IRQ_SEEN: AtomicU32 = AtomicU32::new(0);
    static TIMER_HOOK_HITS: AtomicU32 = AtomicU32::new(0);

    fn test_plic_handler(id: u32) {
        PLIC_IRQ_SEEN.store(id, Ordering::SeqCst);
    }

    fn test_timer_hook() {
        TIMER_HOOK_HITS.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn plic_irq_registration_and_timer_hook() {
        register_irq_handler(10, test_plic_handler);
        assert!(dispatch_registered_irq(10));
        assert_eq!(PLIC_IRQ_SEEN.load(Ordering::SeqCst), 10);
        unregister_irq_handler(10);
        assert!(!dispatch_registered_irq(10));

        let before = TIMER_HOOK_HITS.load(Ordering::SeqCst);
        register_timer_hook(test_timer_hook);
        on_timer_irq();
        assert_eq!(TIMER_HOOK_HITS.load(Ordering::SeqCst), before + 1);
    }
}

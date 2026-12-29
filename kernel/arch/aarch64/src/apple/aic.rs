//! Apple Silicon Interrupt Controller (AICv1/v2/v3) driver & FIQ/CNTV timer runtime.

#[cfg(target_os = "none")]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_hal::{CpuId, HalError, IrqController, IrqToken, MsiConfig};

/// Apple AIC event types in `AIC_EVENT` (`0x2004`).
const AIC_EVENT_NONE: u32 = 0;
const AIC_EVENT_HW_IRQ: u32 = 1;
const AIC_EVENT_IPI: u32 = 4;

const AIC_CFG_OFF: u64 = 0x0010;
const AIC_EVENT_OFF: u64 = 0x2004;
const AIC_IPI_SET_OFF: u64 = 0x2008;
const AIC_IPI_ACK_OFF: u64 = 0x200C;
const AIC_MASK_SET_OFF: u64 = 0x4100;
const AIC_MASK_CLR_OFF: u64 = 0x4180;

static AIC_BASE_VIRT: AtomicU64 = AtomicU64::new(0);
static AIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static AIC_TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
static AIC_TIMER_RELOAD: AtomicU64 = AtomicU64::new(240_000); // 24 MHz Apple Silicon / 100 Hz

/// Configures the mapped MMIO virtual base address of the Apple Interrupt Controller.
pub fn set_aic_base(base_virt: u64) {
    AIC_BASE_VIRT.store(base_virt, Ordering::Release);
}

#[inline]
pub fn is_aic_active() -> bool {
    AIC_ACTIVE.load(Ordering::Acquire)
}

#[inline]
pub fn aic_timer_ticks() -> u64 {
    AIC_TIMER_TICKS.load(Ordering::Relaxed)
}

/// Initializes the Apple Interrupt Controller (when MMIO base is configured) and arms the
/// ARM Generic Virtual Timer (`CNTV`, delivered as FIQ on Apple Silicon) at `tick_hz`.
pub fn init_aic_and_timer(tick_hz: u32) -> u64 {
    #[cfg(target_os = "none")]
    let freq: u64 = {
        let f: u64;
        unsafe { asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
        f
    };
    #[cfg(not(target_os = "none"))]
    let freq: u64 = 24_000_000;

    let reload = (freq / (tick_hz.max(1) as u64)).max(1000);
    AIC_TIMER_RELOAD.store(reload, Ordering::Release);

    let base = AIC_BASE_VIRT.load(Ordering::Acquire);
    if base != 0 {
        let aic = AppleAic::new(base);
        // Enable AIC interrupt delivery (AIC_CFG.ENABLE = bit 0)
        let cfg = aic.read32(AIC_CFG_OFF);
        aic.write32(AIC_CFG_OFF, cfg | 1);
    }

    #[cfg(target_os = "none")]
    unsafe {
        // Arm CNTV timer (CNTV_CTL_EL0.ENABLE=1, IMASK=0) and unmask FIQ (DAIF.F = 0)
        asm!(
            "msr cntv_tval_el0, {reload}",
            "mov x9, #1",
            "msr cntv_ctl_el0, x9",
            "msr daifclr, #1",
            "isb",
            reload = in(reg) reload,
            out("x9") _,
            options(nomem, nostack)
        );
    }

    AIC_ACTIVE.store(true, Ordering::Release);
    freq / 1000
}

/// Handles Apple Silicon FIQ/IRQ traps:
/// 1. Checks `CNTV_CTL_EL0.ISTATUS` for the ARM Generic Virtual Timer tick, re-arms, and invokes the
///    registered timer preemption hook.
/// 2. When AIC MMIO is mapped, acknowledges `AIC_EVENT`, masks, dispatches registered device IRQs,
///    and performs AIC EOI (or IPI ack).
pub fn handle_aic_irq() {
    // 1. Check ARM Generic Virtual Timer (FIQ on Apple Silicon)
    #[cfg(target_os = "none")]
    {
        let ctl: u64;
        unsafe { asm!("mrs {}, cntv_ctl_el0", out(reg) ctl, options(nomem, nostack)) };
        if (ctl & (1 << 2)) != 0 {
            let mpidr: u64;
            unsafe { asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack)) };
            if (mpidr & 0xFF) == 0 {
                AIC_TIMER_TICKS.fetch_add(1, Ordering::Relaxed);
            }
            let reload = AIC_TIMER_RELOAD.load(Ordering::Relaxed);
            unsafe {
                asm!("msr cntv_tval_el0, {}; isb", in(reg) reload, options(nomem, nostack));
            }
            crate::gic::invoke_timer_hook();
        }
    }

    // 2. Drain Apple AIC hardware events (device IRQs & IPIs)
    let base = AIC_BASE_VIRT.load(Ordering::Acquire);
    if base != 0 {
        let mut aic = AppleAic::new(base);
        let event = aic.read32(AIC_EVENT_OFF);
        let event_type = (event >> 16) & 0xFFFF;
        let event_num = event & 0xFFFF;
        match event_type {
            AIC_EVENT_NONE => {}
            AIC_EVENT_HW_IRQ => {
                // AIC auto-masks the line on ack; keep masked during handler, then unmask on EOI
                aic.disable_irq(event_num);
                let _ = crate::gic::dispatch_registered_irq(event_num);
                aic.end_of_interrupt(IrqToken(event_num));
            }
            AIC_EVENT_IPI => {
                aic.write32(AIC_IPI_ACK_OFF, event_num);
            }
            _ => {}
        }
    }
}

/// Apple Interrupt Controller (AICv1/v2/v3 MMIO registers).
pub struct AppleAic {
    base_virt: u64,
}

impl AppleAic {
    pub const fn new(base_virt: u64) -> Self {
        Self { base_virt }
    }

    #[inline]
    fn read32(&self, off: u64) -> u32 {
        unsafe { crate::mmio::mmio_read32(self.base_virt + off) }
    }

    #[inline]
    fn write32(&self, off: u64, val: u32) {
        unsafe { crate::mmio::mmio_write32(self.base_virt + off, val) }
    }
}

impl IrqController for AppleAic {
    fn enable_irq(&mut self, irq: u32) {
        let reg = AIC_MASK_CLR_OFF + ((irq / 32) as u64) * 4; // MASK_CLR
        self.write32(reg, 1u32 << (irq % 32));
    }

    fn disable_irq(&mut self, irq: u32) {
        let reg = AIC_MASK_SET_OFF + ((irq / 32) as u64) * 4; // MASK_SET
        self.write32(reg, 1u32 << (irq % 32));
    }

    fn acknowledge(&mut self) -> Option<IrqToken> {
        let event = self.read32(AIC_EVENT_OFF); // AIC_EVENT
        let event_type = (event >> 16) & 0xFFFF;
        if event_type == AIC_EVENT_NONE {
            None
        } else {
            Some(IrqToken(event & 0xFFFF))
        }
    }

    fn end_of_interrupt(&mut self, token: IrqToken) {
        // AIC re-enables the hardware IRQ line on EOI
        self.enable_irq(token.0);
    }

    fn allocate_msi(&mut self, target: CpuId) -> Result<MsiConfig, HalError> {
        Ok(MsiConfig {
            address: 0x0000_FFFF_F000, // Apple PCIe RC MSI doorbell
            data: target.0,
        })
    }

    fn send_ipi(&mut self, target: CpuId, _vector: u8) {
        let mask = 1u32 << (target.0 & 31);
        self.write32(AIC_IPI_SET_OFF, mask); // IPI_SET
    }
}

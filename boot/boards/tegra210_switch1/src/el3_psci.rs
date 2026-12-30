//! Minimal `#![no_std]` Tegra X1 EL3 -> EL1 transition, GICv2 init, and PSCI 1.0 SMC handler.
//!
//! Zero external `bl31.bin` required: initializes `GICD`/`GICC` Group-1 non-secure interrupts,
//! configures `SCR_EL3`/`HCR_EL2`/`CPTR_EL3`/`CNTFRQ_EL0`, manages 4-core Cortex-A57 PSCI
//! mailboxes, and transitions cleanly into EL1h for `BootStageCore` / kernel entry.

use crate::devices::car_pmc::CarPmcController;
use crate::devices::regs::{
    GICC_BPR, GICC_CTLR, GICC_PMR, GICD_CTLR, GICD_ICENABLER0, GICD_IGROUPR0, GICD_IPRIORITYR0,
    GICD_ITARGETSR0, GICD_TYPER, PMC_CNTRL,
};
use kernel_driver_kit::mmio::MmioRegion;

// PSCI 0.2 / 1.0 SMC function IDs (ARM DEN 0022D)
pub const PSCI_VERSION: u32 = 0x8400_0000;
pub const PSCI_CPU_SUSPEND_64: u32 = 0xC400_0001;
pub const PSCI_CPU_OFF: u32 = 0x8400_0002;
pub const PSCI_CPU_ON_64: u32 = 0xC400_0003;
pub const PSCI_AFFINITY_INFO_64: u32 = 0xC400_0004;
pub const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;
pub const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;
pub const PSCI_FEATURES: u32 = 0x8400_000A;

pub const PSCI_RET_SUCCESS: i64 = 0;
pub const PSCI_RET_NOT_SUPPORTED: i64 = -1;
pub const PSCI_RET_INVALID_PARAMETERS: i64 = -2;
pub const PSCI_RET_ALREADY_ON: i64 = -4;

pub const TEGRA210_CNTFRQ_HZ: u64 = 19_200_000;
pub const TEGRA210_CORES: usize = 4;
pub const RESIDENT_EL3_MONITOR_BASE: u64 = 0x8000_0000;
pub const RESIDENT_EL3_RESERVED_SIZE: u64 = 0x0008_0000;
pub const RESIDENT_EL3_MAILBOX_BASE: u64 = 0x8000_E000;
pub const RESIDENT_EL3_STACK_TOP: u64 = 0x8000_FF00;

/// Core lifecycle state tracked by the resident EL3 PSCI state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PsciCoreState {
    Off = 1,
    On = 0,
    OnPending = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PsciMailbox {
    pub state: PsciCoreState,
    pub entry_phys: u64,
    pub context_id: u64,
}

impl PsciMailbox {
    pub const fn off() -> Self {
        Self {
            state: PsciCoreState::Off,
            entry_phys: 0,
            context_id: 0,
        }
    }
}

/// ARM GICv2 (`GIC-400`) distributor + CPU interface initializer for EL3 -> EL1 handoff.
pub struct Gicv2Init {
    gicd: Option<MmioRegion>,
    gicc: Option<MmioRegion>,
    writes: u64,
}

impl Gicv2Init {
    pub const fn new(gicd_base: Option<u64>, gicc_base: Option<u64>) -> Self {
        let gicd = match gicd_base {
            Some(b) if b != 0 => Some(MmioRegion::new(b)),
            _ => None,
        };
        let gicc = match gicc_base {
            Some(b) if b != 0 => Some(MmioRegion::new(b)),
            _ => None,
        };
        Self {
            gicd,
            gicc,
            writes: 0,
        }
    }

    pub const fn writes(&self) -> u64 {
        self.writes
    }

    #[inline]
    fn wr_d(&mut self, off: u64, val: u32) {
        if let Some(m) = self.gicd {
            m.write32(off, val);
        }
        self.writes = self.writes.saturating_add(1);
    }

    #[inline]
    fn wr_c(&mut self, off: u64, val: u32) {
        if let Some(m) = self.gicc {
            m.write32(off, val);
        }
        self.writes = self.writes.saturating_add(1);
    }

    /// Initializes GICv2 distributor for Non-secure EL1 Group 1 interrupts.
    pub fn init_distributor(&mut self) -> u32 {
        self.wr_d(GICD_CTLR, 0x0);
        let typer = self.gicd.map(|m| m.read32(GICD_TYPER)).unwrap_or(4);
        let lines = ((typer & 0x1F) + 1).min(8);

        for i in 0..lines {
            let off = (i as u64) * 4;
            // Assign all SPIs + SGIs/PPIs to Group 1 (Non-secure EL1)
            self.wr_d(GICD_IGROUPR0 + off, 0xFFFF_FFFF);
            if i > 0 {
                self.wr_d(GICD_ICENABLER0 + off, 0xFFFF_FFFF);
            }
        }
        // Set default SPI priorities (0xA0) and target CPU0 (0x01)
        let regs = lines.saturating_mul(8);
        for i in 8..regs {
            let off = (i as u64) * 4;
            self.wr_d(GICD_IPRIORITYR0 + off, 0xA0A0_A0A0);
            self.wr_d(GICD_ITARGETSR0 + off, 0x0101_0101);
        }
        // Enable Group 0 + Group 1 forwarding
        self.wr_d(GICD_CTLR, 0x3);
        lines * 32
    }

    /// Initializes per-core GICv2 CPU interface (`GICC_PMR`, `GICC_BPR`, `GICC_CTLR`).
    pub fn init_cpu_interface(&mut self) {
        self.wr_d(GICD_IGROUPR0, 0xFFFF_FFFF);
        self.wr_c(GICC_PMR, 0xF0);
        self.wr_c(GICC_BPR, 0x0);
        self.wr_c(GICC_CTLR, 0x03);
    }
}

/// Resident PSCI 1.0 controller managing Cortex-A57 cores `0..=3`.
pub struct PsciController {
    cores: [PsciMailbox; TEGRA210_CORES],
    pmc: Option<MmioRegion>,
    last_system_action: Option<u32>,
}

impl PsciController {
    pub const fn new(pmc_base: Option<u64>) -> Self {
        let pmc = match pmc_base {
            Some(b) if b != 0 => Some(MmioRegion::new(b)),
            _ => None,
        };
        let mut cores = [PsciMailbox::off(); TEGRA210_CORES];
        cores[0].state = PsciCoreState::On;
        Self {
            cores,
            pmc,
            last_system_action: None,
        }
    }

    pub const fn core_state(&self, mpidr_aff0: usize) -> Option<PsciMailbox> {
        if mpidr_aff0 < TEGRA210_CORES {
            Some(self.cores[mpidr_aff0])
        } else {
            None
        }
    }

    pub const fn last_system_action(&self) -> Option<u32> {
        self.last_system_action
    }

    /// Dispatches a PSCI SMC call (`x0=fid, x1=arg1, x2=arg2, x3=arg3`), returning `x0`.
    pub fn handle_smc(
        &mut self,
        fid: u32,
        arg1: u64,
        arg2: u64,
        arg3: u64,
        car_pmc: Option<&mut CarPmcController>,
    ) -> i64 {
        match fid {
            PSCI_VERSION => 0x0001_0000, // PSCI v1.0
            PSCI_FEATURES => match arg1 as u32 {
                PSCI_VERSION
                | PSCI_CPU_ON_64
                | PSCI_CPU_OFF
                | PSCI_AFFINITY_INFO_64
                | PSCI_SYSTEM_OFF
                | PSCI_SYSTEM_RESET
                | PSCI_FEATURES => PSCI_RET_SUCCESS,
                _ => PSCI_RET_NOT_SUPPORTED,
            },
            PSCI_CPU_ON_64 => {
                if (arg1 & !0xFF) != 0 {
                    return PSCI_RET_INVALID_PARAMETERS;
                }
                let target = (arg1 & 0xFF) as usize;
                if target >= TEGRA210_CORES || arg2 == 0 || (arg2 & 0x3) != 0 {
                    return PSCI_RET_INVALID_PARAMETERS;
                }
                if self.cores[target].state != PsciCoreState::Off {
                    return PSCI_RET_ALREADY_ON;
                }
                self.cores[target] = PsciMailbox {
                    state: PsciCoreState::OnPending,
                    entry_phys: arg2,
                    context_id: arg3,
                };
                if let Some(ctrl) = car_pmc
                    && ctrl.launch_secondary_core(target as u8).is_err()
                {
                    self.cores[target].state = PsciCoreState::Off;
                    return PSCI_RET_INVALID_PARAMETERS;
                }
                self.cores[target].state = PsciCoreState::On;
                PSCI_RET_SUCCESS
            }
            PSCI_AFFINITY_INFO_64 => {
                if arg2 != 0 || (arg1 & !0xFF) != 0 {
                    return PSCI_RET_INVALID_PARAMETERS;
                }
                let target = (arg1 & 0xFF) as usize;
                if target >= TEGRA210_CORES {
                    PSCI_RET_INVALID_PARAMETERS
                } else {
                    self.cores[target].state as i64
                }
            }
            PSCI_CPU_OFF => PSCI_RET_SUCCESS,
            PSCI_CPU_SUSPEND_64 => PSCI_RET_NOT_SUPPORTED,
            PSCI_SYSTEM_RESET => {
                self.last_system_action = Some(PSCI_SYSTEM_RESET);
                if let Some(m) = self.pmc {
                    let cur = m.read32(PMC_CNTRL);
                    m.write32(PMC_CNTRL, cur | (1 << 4)); // PMC_CNTRL.MAIN_RST
                }
                PSCI_RET_SUCCESS
            }
            PSCI_SYSTEM_OFF => {
                self.last_system_action = Some(PSCI_SYSTEM_OFF);
                if let Some(m) = self.pmc {
                    let cur = m.read32(PMC_CNTRL);
                    m.write32(PMC_CNTRL, cur | (1 << 8)); // PMC_CNTRL.SIDE_EFFECT_LP0 / power-off
                }
                PSCI_RET_SUCCESS
            }
            _ => PSCI_RET_NOT_SUPPORTED,
        }
    }
}

/// Computed EL3 system register configuration for clean EL3 -> EL1h drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct El3SysregConfig {
    pub scr_el3: u64,
    pub cptr_el3: u64,
    pub hcr_el2: u64,
    pub sctlr_el1: u64,
    pub cntfrq_el0: u64,
    pub spsr_el3_el1h: u64,
}

pub const fn compute_el3_sysregs(cntfrq_hz: u64) -> El3SysregConfig {
    El3SysregConfig {
        // SCR_EL3: NS (1<<0) | HCE (1<<8) | RW (1<<10, AArch64 lower EL)
        scr_el3: (1 << 0) | (1 << 8) | (1 << 10),
        // CPTR_EL3: 0 (do not trap FP/SIMD to EL3)
        cptr_el3: 0,
        // HCR_EL2: RW (1<<31, AArch64 EL1)
        hcr_el2: 1 << 31,
        // SCTLR_EL1: RES1 bits (0x30D0_0800), MMU off initially
        sctlr_el1: 0x30D0_0800,
        cntfrq_el0: cntfrq_hz,
        // SPSR_EL3: EL1h (0b0101) + DAIF masked (0xF << 6) = 0x3C5
        spsr_el3_el1h: 0x3C5,
    }
}

/// Transitions from EL3 directly into EL1h at `entry_addr(arg0)` with `el1_stack`.
///
/// # Safety
/// Must only be executed on AArch64 at EL3 with valid `entry_addr` and 16-byte aligned `el1_stack`.
#[cfg(target_arch = "aarch64")]
pub unsafe fn drop_el3_to_el1(entry_addr: u64, el1_stack: u64, arg0: u64, vbar_el3: u64) -> ! {
    let regs = compute_el3_sysregs(TEGRA210_CNTFRQ_HZ);
    unsafe {
        core::arch::asm!(
            "msr scr_el3, {scr}",
            "msr cptr_el3, {cptr}",
            "msr hcr_el2, {hcr}",
            "msr sctlr_el1, {sctlr}",
            "msr cntfrq_el0, {cntfrq}",
            "msr vbar_el3, {vbar}",
            "msr sp_el1, {sp1}",
            "msr spsr_el3, {spsr}",
            "msr elr_el3, {elr}",
            "mov x0, {arg0}",
            "isb",
            "eret",
            scr = in(reg) regs.scr_el3,
            cptr = in(reg) regs.cptr_el3,
            hcr = in(reg) regs.hcr_el2,
            sctlr = in(reg) regs.sctlr_el1,
            cntfrq = in(reg) regs.cntfrq_el0,
            vbar = in(reg) vbar_el3,
            sp1 = in(reg) el1_stack & !15,
            spsr = in(reg) regs.spsr_el3_el1h,
            elr = in(reg) entry_addr,
            arg0 = in(reg) arg0,
            options(noreturn)
        );
    }
}

/// Installs EL1 4-level page tables (`TTBR0_EL1`, `TTBR1_EL1`, `MAIR_EL1`, `TCR_EL1`) and
/// jumps to higher-half kernel `_start(boot_info_virt)` on AArch64.
///
/// # Safety
/// Must be called on AArch64 at EL1 with valid identity-mapped trampoline & page tables.
#[cfg(target_arch = "aarch64")]
pub unsafe fn jump_el1_to_kernel(
    ttbr0_phys: u64,
    ttbr1_phys: u64,
    stack_top_virt: u64,
    boot_info_virt: u64,
    entry_virt: u64,
) -> ! {
    let mair: u64 = 0x0000_0000_0000_44FF;
    let tcr: u64 = 16 | (1 << 8) | (1 << 10) | (3 << 12) | (16 << 16)
        | (1 << 24) | (1 << 26) | (3 << 28) | (2 << 30) | (5 << 32);
    const SCTLR_CLEAR: u64 = (1 << 1) | (1 << 19) | (1 << 24) | (1 << 25);
    const SCTLR_SET: u64 = (1 << 0) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 11)
        | (1 << 12) | (1 << 14) | (1 << 15) | (1 << 22) | (1 << 23) | (1 << 26);

    unsafe {
        core::arch::asm!(
            "msr daifset, #0xf",
            "mrs x9, cpacr_el1",
            "orr x9, x9, #(3 << 20)",
            "msr cpacr_el1, x9",
            "mrs x9, cntkctl_el1",
            "orr x9, x9, #3",
            "msr cntkctl_el1, x9",
            "isb",
            "dsb sy",
            "mrs x9, sctlr_el1",
            "bic x9, x9, #1",
            "msr sctlr_el1, x9",
            "isb",
            "msr mair_el1, x20",
            "msr tcr_el1, x21",
            "msr ttbr0_el1, x22",
            "msr ttbr1_el1, x23",
            "dsb sy",
            "tlbi vmalle1",
            "dsb sy",
            "isb",
            "mrs x9, sctlr_el1",
            "bic x9, x9, x27",
            "orr x9, x9, x28",
            "msr sctlr_el1, x9",
            "dsb sy",
            "ic iallu",
            "dsb sy",
            "isb",
            "mov sp, x24",
            "mov x0, x25",
            "br x26",
            in("x27") SCTLR_CLEAR,
            in("x28") SCTLR_SET,
            in("x20") mair,
            in("x21") tcr,
            in("x22") ttbr0_phys,
            in("x23") ttbr1_phys,
            in("x24") stack_top_virt & !15,
            in("x25") boot_info_virt,
            in("x26") entry_virt,
            options(noreturn)
        );
    }
}

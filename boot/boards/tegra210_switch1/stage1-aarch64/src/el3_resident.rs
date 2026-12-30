//! Resident EL3 SMC and secondary-core entry for the native Tegra210 boot path.
//!
//! Stage1 remains reserved in DRAM after the EL1 kernel handoff. The EL3 vector,
//! stacks, and AP reset trampoline therefore use physical addresses in this image.

use boot_board_tegra210_switch1::devices::car_pmc::{CarPmcController, CarPmcMmioConfig};
use boot_board_tegra210_switch1::devices::regs::{SB_AA64_RESET_HIGH, SB_AA64_RESET_LOW};
use boot_board_tegra210_switch1::el3_psci::{psci_affinity_core_id, psci_core_id};
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use kernel_driver_kit::mmio::MmioRegion;

use crate::profiles::SWITCH1_BOOT_CONFIG;

const FLOW_BASE: u64 = 0x6000_7000;
const SB_BASE: u64 = 0x6000_C200;
const APB_MISC_BASE: u64 = 0x7000_0000;
const FUSE_BASE: u64 = 0x7000_F800;
const GICD_BASE: u64 = 0x5004_1000;
const GICD_TYPER: u64 = 0x004;
const GICD_IGROUPR0: u64 = 0x080;
const GICC_BASE: u64 = 0x5004_2000;
const GICC_CTLR: u64 = 0x000;
const GICC_PMR: u64 = 0x004;
const CORES: usize = 4;
const OFF: u8 = 1;
const ON: u8 = 0;
const PENDING: u8 = 2;
const PSCI_VERSION: u32 = 0x8400_0000;
const PSCI_CPU_ON_64: u32 = 0xC400_0003;
const PSCI_AFFINITY_INFO_64: u32 = 0xC400_0004;
const PSCI_FEATURES: u32 = 0x8400_000A;
const NOT_SUPPORTED: i64 = -1;
const INVALID_PARAMETERS: i64 = -2;
const ALREADY_ON: i64 = -4;
const ON_PENDING: i64 = -5;
const INTERNAL_FAILURE: i64 = -6;

struct ApSlot {
    state: AtomicU8,
    entry: AtomicU64,
    context: AtomicU64,
}

impl ApSlot {
    const fn new(state: u8) -> Self {
        Self {
            state: AtomicU8::new(state),
            entry: AtomicU64::new(0),
            context: AtomicU64::new(0),
        }
    }
}

static AP_SLOTS: [ApSlot; CORES] = [
    ApSlot::new(ON),
    ApSlot::new(OFF),
    ApSlot::new(OFF),
    ApSlot::new(OFF),
];

// Serialize the shared SB reset-vector update and CAR/PMC release sequence.
static CPU_ON_LOCK: AtomicU8 = AtomicU8::new(0);

/// Assign Group 1 while still at Secure EL3. With GIC security extensions,
/// later Non-secure EL1 writes to IGROUPR are read-as-zero/write-ignored.
/// SGI/PPI bits are banked, so each AP must program its own bank on reset.
#[unsafe(no_mangle)]
extern "C" fn el3_gic_group1_init(include_spis: u64) {
    let gicd = MmioRegion::new(GICD_BASE);
    gicd.write32(GICD_IGROUPR0, u32::MAX);
    if include_spis != 0 {
        let words = ((gicd.read32(GICD_TYPER) & 0x1f) + 1) as u64;
        for word in 1..words {
            gicd.write32(GICD_IGROUPR0 + word * 4, u32::MAX);
        }
    }
    let gicc = MmioRegion::new(GICC_BASE);
    // A Non-secure PMR write is ignored until Secure EL3 seeds the mask's
    // upper half; 0xf0 allows the later Group 1 PPI priority (0xd0).
    gicc.write32(GICC_PMR, 0xf0);
    gicc.write32(GICC_CTLR, 0x3);
    unsafe { asm!("dsb sy; isb", options(nostack, preserves_flags)) };
}

unsafe extern "C" {
    static __el3_ap_entry: u8;
}

#[inline]
fn ap_reset_entry_phys() -> u64 {
    core::ptr::addr_of!(__el3_ap_entry) as u64
}

fn cpu_on(target_mpidr: u64, entry: u64, context: u64) -> i64 {
    let Some(id) = psci_core_id(target_mpidr) else {
        return INVALID_PARAMETERS;
    };
    if id == 0 {
        return ALREADY_ON;
    }
    if entry == 0 || (entry & 3) != 0 {
        return INVALID_PARAMETERS;
    }
    let slot = &AP_SLOTS[id];
    while CPU_ON_LOCK
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let state = slot.state.load(Ordering::Acquire);
    if state != OFF {
        CPU_ON_LOCK.store(0, Ordering::Release);
        return if state == ON { ALREADY_ON } else { ON_PENDING };
    }
    slot.entry.store(entry, Ordering::Relaxed);
    slot.context.store(context, Ordering::Relaxed);
    slot.state.store(PENDING, Ordering::Release);
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };

    // QEMU and Tegra210 sample the common AA64 vector when an AP leaves reset.
    let reset_entry = ap_reset_entry_phys() | 1;
    let sb = MmioRegion::new(SB_BASE);
    sb.write32(SB_AA64_RESET_LOW, reset_entry as u32);
    sb.write32(SB_AA64_RESET_HIGH, (reset_entry >> 32) as u32);
    unsafe { asm!("dsb sy; isb", options(nostack, preserves_flags)) };

    let mmio = CarPmcMmioConfig::from_boot_config(
        &SWITCH1_BOOT_CONFIG,
        FLOW_BASE,
        SB_BASE,
        APB_MISC_BASE,
        FUSE_BASE,
    );
    let mut controller = CarPmcController::new(mmio);
    let launched = controller.launch_secondary_core(id as u8).is_ok();
    if !launched {
        slot.entry.store(0, Ordering::Relaxed);
        slot.context.store(0, Ordering::Relaxed);
        slot.state.store(OFF, Ordering::Release);
    }
    CPU_ON_LOCK.store(0, Ordering::Release);
    if launched { 0 } else { INTERNAL_FAILURE }
}

/// Called by the aligned lower-EL AArch64 synchronous exception vector.
#[unsafe(no_mangle)]
extern "C" fn el3_psci_dispatch(fid: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    match fid as u32 {
        PSCI_VERSION => 0x0001_0000,
        PSCI_FEATURES => match arg1 as u32 {
            PSCI_VERSION | PSCI_FEATURES | PSCI_CPU_ON_64 | PSCI_AFFINITY_INFO_64 => 0,
            _ => NOT_SUPPORTED,
        },
        PSCI_CPU_ON_64 => cpu_on(arg1, arg2, arg3),
        PSCI_AFFINITY_INFO_64 => psci_affinity_core_id(arg1, arg2)
            .map(|id| AP_SLOTS[id].state.load(Ordering::Acquire) as i64)
            .unwrap_or(INVALID_PARAMETERS),
        _ => NOT_SUPPORTED,
    }
}

/// Called by an AP before EL3 drops it into the kernel's physical EL1 bootstrap.
#[unsafe(no_mangle)]
extern "C" fn el3_secondary_take(id: u64, out: *mut u64) -> u64 {
    let Some(id @ 1..=3) = psci_core_id(id) else {
        return 0;
    };
    let slot = &AP_SLOTS[id];
    if slot.state.load(Ordering::Acquire) != PENDING {
        return 0;
    }
    let entry = slot.entry.load(Ordering::Acquire);
    if entry == 0 {
        return 0;
    }
    unsafe {
        core::ptr::write(out, entry);
        core::ptr::write(out.add(1), slot.context.load(Ordering::Acquire));
    }
    slot.state.store(ON, Ordering::Release);
    1
}

global_asm!(
    ".section .text.el3_vectors, \"ax\"",
    ".balign 2048",
    ".global __el3_vectors",
    "__el3_vectors:",
    ".rept 8",
    "    b .L_el3_unexpected",
    "    .space 124",
    ".endr",
    // Lower EL AArch64 synchronous vector is VBAR_EL3 + 0x400.
    "    b .L_el3_smc_vector",
    "    .space 124",
    ".rept 7",
    "    b .L_el3_unexpected",
    "    .space 124",
    ".endr",
    ".L_el3_smc_vector:",
    "    sub sp, sp, #752",
    "    stp x1, x2, [sp, #0]",
    "    stp x3, x4, [sp, #16]",
    "    stp x5, x6, [sp, #32]",
    "    stp x7, x8, [sp, #48]",
    "    stp x9, x10, [sp, #64]",
    "    stp x11, x12, [sp, #80]",
    "    stp x13, x14, [sp, #96]",
    "    stp x15, x16, [sp, #112]",
    "    stp x17, x18, [sp, #128]",
    "    stp x19, x20, [sp, #144]",
    "    stp x21, x22, [sp, #160]",
    "    stp x23, x24, [sp, #176]",
    "    stp x25, x26, [sp, #192]",
    "    stp x27, x28, [sp, #208]",
    "    stp x29, x30, [sp, #224]",
    "    stp q0, q1, [sp, #240]",
    "    stp q2, q3, [sp, #272]",
    "    stp q4, q5, [sp, #304]",
    "    stp q6, q7, [sp, #336]",
    "    stp q8, q9, [sp, #368]",
    "    stp q10, q11, [sp, #400]",
    "    stp q12, q13, [sp, #432]",
    "    stp q14, q15, [sp, #464]",
    "    stp q16, q17, [sp, #496]",
    "    stp q18, q19, [sp, #528]",
    "    stp q20, q21, [sp, #560]",
    "    stp q22, q23, [sp, #592]",
    "    stp q24, q25, [sp, #624]",
    "    stp q26, q27, [sp, #656]",
    "    stp q28, q29, [sp, #688]",
    "    stp q30, q31, [sp, #720]",
    "    bl el3_psci_dispatch",
    "    ldp q0, q1, [sp, #240]",
    "    ldp q2, q3, [sp, #272]",
    "    ldp q4, q5, [sp, #304]",
    "    ldp q6, q7, [sp, #336]",
    "    ldp q8, q9, [sp, #368]",
    "    ldp q10, q11, [sp, #400]",
    "    ldp q12, q13, [sp, #432]",
    "    ldp q14, q15, [sp, #464]",
    "    ldp q16, q17, [sp, #496]",
    "    ldp q18, q19, [sp, #528]",
    "    ldp q20, q21, [sp, #560]",
    "    ldp q22, q23, [sp, #592]",
    "    ldp q24, q25, [sp, #624]",
    "    ldp q26, q27, [sp, #656]",
    "    ldp q28, q29, [sp, #688]",
    "    ldp q30, q31, [sp, #720]",
    "    ldp x1, x2, [sp, #0]",
    "    ldp x3, x4, [sp, #16]",
    "    ldp x5, x6, [sp, #32]",
    "    ldp x7, x8, [sp, #48]",
    "    ldp x9, x10, [sp, #64]",
    "    ldp x11, x12, [sp, #80]",
    "    ldp x13, x14, [sp, #96]",
    "    ldp x15, x16, [sp, #112]",
    "    ldp x17, x18, [sp, #128]",
    "    ldp x19, x20, [sp, #144]",
    "    ldp x21, x22, [sp, #160]",
    "    ldp x23, x24, [sp, #176]",
    "    ldp x25, x26, [sp, #192]",
    "    ldp x27, x28, [sp, #208]",
    "    ldp x29, x30, [sp, #224]",
    "    add sp, sp, #752",
    "    eret",
    ".L_el3_unexpected:",
    "    wfi",
    "    b .L_el3_unexpected",
    ".section .text.el3_ap_entry, \"ax\"",
    ".balign 16",
    ".global __el3_ap_entry",
    "__el3_ap_entry:",
    "    msr daifset, #0xf",
    "    mrs x19, mpidr_el1",
    "    and x19, x19, #0xff",
    "    cbz x19, _start",
    "    cmp x19, #3",
    "    b.hi .L_el3_unexpected",
    "    adrp x9, __el3_stacks",
    "    add x9, x9, :lo12:__el3_stacks",
    "    add x9, x9, x19, lsl #12",
    "    add x9, x9, #1, lsl #12",
    "    msr spsel, #1",
    "    mov sp, x9",
    "    adrp x9, __el3_vectors",
    "    add x9, x9, :lo12:__el3_vectors",
    "    msr vbar_el3, x9",
    "    isb",
    "    mrs x9, cntfrq_el0",
    "    cbnz x9, .L_ap_cntfrq_ok",
    "    movz x9, #0xF800",
    "    movk x9, #0x0124, lsl #16",
    "    msr cntfrq_el0, x9",
    ".L_ap_cntfrq_ok:",
    "    mov x0, #0",                     // Secure AP: its banked SGI/PPI Group 1
    "    bl el3_gic_group1_init",
    "    sub sp, sp, #16",
    "    mov x0, x19",
    "    mov x1, sp",
    "    bl el3_secondary_take",
    "    cbz x0, .L_el3_unexpected",
    "    ldp x20, x21, [sp]",
    "    add sp, sp, #16",
    "    mov x9, #0x501",
    "    msr scr_el3, x9",
    "    msr cptr_el3, xzr",
    "    mov x9, #(1 << 31)",
    "    msr hcr_el2, x9",
    "    mrs x9, cnthctl_el2",
    "    orr x9, x9, #3",
    "    msr cnthctl_el2, x9",
    "    msr cntvoff_el2, xzr",
    "    msr cptr_el2, xzr",
    "    movz x9, #0x0800",
    "    movk x9, #0x30D0, lsl #16",
    "    msr sctlr_el1, x9",
    "    mov x9, #0x3C5",
    "    msr spsr_el3, x9",
    "    msr elr_el3, x20",
    "    mov x0, x21",
    "    isb",
    "    eret",
    ".section .bss.el3_stacks, \"aw\", %nobits",
    ".balign 16",
    ".global __el3_stacks",
    "__el3_stacks:",
    "    .space 16384",
);

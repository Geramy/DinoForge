use core::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use kernel_arch_aarch64::gic::gicv2::{
    GICC_BPR, GICC_CTLR, GICC_PMR, GICD_CTLR, GICD_ICENABLER, GICD_IPRIORITYR, GICD_ISENABLER,
    GICD_ITARGETSR, GICD_SGIR, disable_spi_v2_at, enable_spi_v2_at, init_gicv2_mmio_at,
    init_secondary_gicv2_mmio_at, send_resched_sgi_v2_at,
};
use kernel_arch_aarch64::gic::{
    DEFAULT_GICD_PHYS, DEFAULT_GICR_PHYS, GITS_TRANSLATER_PHYS, PPI_VTIMER, SGI_RESCHED,
    configure_gicv2, configure_gicv3, dispatch_registered_irq, gicc_or_gicr_phys, gicd_phys,
    init_gic_and_timer, is_gicv2, register_irq_handler, unregister_irq_handler,
};
use kernel_arch_aarch64::smp::{
    PSCI_ALREADY_ON, PSCI_INVALID_ADDRESS, PSCI_INVALID_PARAMETERS, PSCI_NOT_SUPPORTED,
    PSCI_SUCCESS, decode_psci_status, is_psci_use_smc, set_psci_use_smc,
};
use kernel_arch_aarch64::Aarch64Arch;
use kernel_hal::{Arch, CpuId, HalError};

/// Serialize tests that mutate global GICv2/GICv3 configuration atomics.
static GIC_CFG_LOCK: Mutex<()> = Mutex::new(());

#[repr(C, align(64))]
struct MockGicPage([u32; 1024]);

static SEEN_SPI: AtomicU32 = AtomicU32::new(0);

fn spi_handler(irq_id: u32) {
    SEEN_SPI.store(irq_id, Ordering::SeqCst);
}

#[test]
fn default_is_gicv3_and_configure_gicv2_switches_cleanly() {
    let _guard = GIC_CFG_LOCK.lock().unwrap();

    // Verify default GICv3 state (QEMU virt addresses) before toggling.
    assert!(!is_gicv2());
    assert_eq!(gicd_phys(), DEFAULT_GICD_PHYS);
    assert_eq!(gicc_or_gicr_phys(), DEFAULT_GICR_PHYS);

    let msi_v3 = <Aarch64Arch<4096> as Arch>::allocate_msi(CpuId(0), 0x40);
    assert_eq!(msi_v3.address, GITS_TRANSLATER_PHYS);
    assert_eq!(msi_v3.data, 0x40);

    // Switch to Tegra X1 GIC-400 (GICv2) coordinates.
    configure_gicv2(0x5004_1000, 0x5004_2000);
    assert!(is_gicv2());
    assert_eq!(gicd_phys(), 0x5004_1000);
    assert_eq!(gicc_or_gicr_phys(), 0x5004_2000);

    let timer = <Aarch64Arch<4096> as Arch>::init_traps_and_timer(100);
    assert_eq!(timer.irq_chip_name, "gicv2");
    assert_eq!(timer.tick_hz, 100);
    assert_eq!(timer.ticks_per_ms, 19_200);

    // GICv2 must never allocate a GICv3 ITS MSI address.
    let msi_v2 = <Aarch64Arch<4096> as Arch>::allocate_msi(CpuId(0), 0x40);
    assert_eq!(msi_v2.address, 0);
    assert_eq!(msi_v2.data, 0x40);

    // Register, dispatch, and unregister an SPI in GICv2 mode.
    SEEN_SPI.store(0, Ordering::SeqCst);
    register_irq_handler(109, spi_handler);
    assert!(dispatch_registered_irq(109));
    assert_eq!(SEEN_SPI.load(Ordering::SeqCst), 109);
    unregister_irq_handler(109);
    assert!(!dispatch_registered_irq(109));

    // Restore GICv3 default so other tests see untouched QEMU virt defaults.
    configure_gicv3(DEFAULT_GICD_PHYS, DEFAULT_GICR_PHYS);
    assert!(!is_gicv2());
    let restored = init_gic_and_timer(100);
    assert_eq!(restored, 62_500);
}

#[test]
fn gicv2_mmio_init_spi_enable_disable_and_sgi_write_exact_registers() {
    let mut gicd = MockGicPage([0u32; 1024]);
    let mut gicc = MockGicPage([0u32; 1024]);
    let gicd_base = gicd.0.as_mut_ptr() as u64;
    let gicc_base = gicc.0.as_mut_ptr() as u64;

    unsafe {
        init_gicv2_mmio_at(gicd_base, gicc_base);
    }

    assert_eq!(gicd.0[(GICD_CTLR / 4) as usize], 0x3);
    assert_eq!(
        gicd.0[(GICD_ISENABLER / 4) as usize],
        0xFFFF | (1u32 << PPI_VTIMER)
    );
    for reg_idx in 0..8usize {
        assert_eq!(
            gicd.0[(GICD_IPRIORITYR / 4) as usize + reg_idx],
            0x8080_8080
        );
    }
    assert_eq!(gicc.0[(GICC_PMR / 4) as usize], 0xFF);
    assert_eq!(gicc.0[(GICC_BPR / 4) as usize], 0x0);
    assert_eq!(gicc.0[(GICC_CTLR / 4) as usize], 0x3);

    // Secondary CPU banked init writes identical SGI/PPI + GICC registers.
    gicd.0.fill(0);
    gicc.0.fill(0);
    unsafe {
        init_secondary_gicv2_mmio_at(gicd_base, gicc_base);
    }
    assert_eq!(
        gicd.0[(GICD_ISENABLER / 4) as usize],
        0xFFFF | (1u32 << PPI_VTIMER)
    );
    assert_eq!(gicc.0[(GICC_PMR / 4) as usize], 0xFF);
    assert_eq!(gicc.0[(GICC_CTLR / 4) as usize], 0x3);

    // Enable SPI 109 (Tegra210 AHUB/I2S1): word=3, bit=13, byte_reg=108, shift=8.
    unsafe {
        enable_spi_v2_at(gicd_base, 109);
    }
    assert_eq!(
        gicd.0[((GICD_IPRIORITYR + 108) / 4) as usize],
        0x80u32 << 8
    );
    assert_eq!(
        gicd.0[((GICD_ITARGETSR + 108) / 4) as usize],
        0x01u32 << 8
    );
    assert_eq!(
        gicd.0[((GICD_ISENABLER + 3 * 4) / 4) as usize],
        1u32 << 13
    );

    // Disable SPI 109 writes the exact bit in GICD_ICENABLER3.
    unsafe {
        disable_spi_v2_at(gicd_base, 109);
    }
    assert_eq!(
        gicd.0[((GICD_ICENABLER + 3 * 4) / 4) as usize],
        1u32 << 13
    );

    // Broadcast reschedule SGI uses TargetListFilter = 0b01 (all other CPUs) | SGI_RESCHED.
    unsafe {
        send_resched_sgi_v2_at(gicd_base);
    }
    assert_eq!(
        gicd.0[(GICD_SGIR / 4) as usize],
        (1u32 << 24) | SGI_RESCHED
    );
}

#[test]
fn psci_conduit_toggle_and_status_decoding() {
    assert!(!is_psci_use_smc());
    set_psci_use_smc(true);
    assert!(is_psci_use_smc());
    set_psci_use_smc(false);
    assert!(!is_psci_use_smc());

    assert_eq!(decode_psci_status(PSCI_SUCCESS as u64), Ok(()));
    assert_eq!(
        decode_psci_status(PSCI_ALREADY_ON as u64),
        Err(HalError::AlreadyMapped)
    );
    assert_eq!(
        decode_psci_status(0xFFFF_FFFC), // 32-bit zero-extended -4 (ALREADY_ON)
        Err(HalError::AlreadyMapped)
    );
    assert_eq!(
        decode_psci_status(PSCI_NOT_SUPPORTED as u64),
        Err(HalError::Unsupported)
    );
    assert_eq!(
        decode_psci_status(0xFFFF_FFFF), // 32-bit zero-extended -1 (NOT_SUPPORTED)
        Err(HalError::Unsupported)
    );
    assert_eq!(
        decode_psci_status(PSCI_INVALID_PARAMETERS as u64),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        decode_psci_status(PSCI_INVALID_ADDRESS as u64),
        Err(HalError::InvalidAlignment)
    );
}

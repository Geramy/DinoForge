use kernel_arch_riscv64::{Riscv64Arch, set_boot_hart_id};
use kernel_hal::{Arch, CpuId};

#[test]
fn boot_hart_id_roundtrip() {
    set_boot_hart_id(3);
    assert_eq!(Riscv64Arch::cpu_id(), CpuId(3));
    set_boot_hart_id(0);
    assert_eq!(Riscv64Arch::cpu_id(), CpuId(0));
}

use kernel_arch_aarch64::Aarch64Arch;
use kernel_hal::{Arch, PageTable};

#[test]
fn aarch64_arch_4k_and_16k_const_geometry() {
    assert_eq!(<Aarch64Arch<4096> as Arch>::PAGE_SIZE, 4096);
    assert_eq!(<Aarch64Arch<4096> as Arch>::CACHE_LINE, 64);
    assert_eq!(<<Aarch64Arch<4096> as Arch>::PageTable as PageTable>::LEVELS, 4);

    assert_eq!(<Aarch64Arch<16384> as Arch>::PAGE_SIZE, 16384);
    assert_eq!(<Aarch64Arch<16384> as Arch>::CACHE_LINE, 128);
    assert_eq!(<<Aarch64Arch<16384> as Arch>::PageTable as PageTable>::LEVELS, 3);
}

use dinoforge_boot::paging_riscv64::{
    FramePool, HHDM_OFFSET, PTE_DEVICE, PTE_NO_EXECUTE, PTE_PBMT_IO, PTE_PBMT_NC, PTE_W, PTE_WC,
    PTE_WRITABLE, PTE_X, PageTableBuilder,
};

#[repr(align(4096))]
struct BootPool([u8; 4096 * 16]);

#[test]
fn riscv64_boot_sv48_builder_maps_4k_2m_1g_and_svpbmt() {
    let mut mem = Box::new(BootPool([0u8; 4096 * 16]));
    let base = mem.0.as_mut_ptr() as u64;
    let mut pt = PageTableBuilder::new(FramePool::new(base, 16)).unwrap();

    pt.map_4k(
        0xffff_ffff_8000_1000,
        0x8020_1000,
        PTE_WRITABLE | PTE_NO_EXECUTE,
    )
    .unwrap();
    let (pa4k, pte4k) = pt.lookup_leaf(0xffff_ffff_8000_1234).unwrap();
    assert_eq!(pa4k, 0x8020_1234);
    assert_ne!(pte4k & PTE_W, 0);
    assert_eq!(pte4k & PTE_X, 0);

    pt.map_2m(
        HHDM_OFFSET + 0x1000_0000,
        0x1000_0000,
        PTE_WRITABLE | PTE_DEVICE | PTE_NO_EXECUTE,
    )
    .unwrap();
    let (pa2m, pte2m) = pt.lookup_leaf(HHDM_OFFSET + 0x1005_4321).unwrap();
    assert_eq!(pa2m, 0x1005_4321);
    assert_eq!(pte2m & (0b11 << 61), PTE_PBMT_IO);

    pt.map_1g(
        HHDM_OFFSET + 0x4000_0000,
        0x8000_0000,
        PTE_WRITABLE | PTE_WC | PTE_NO_EXECUTE,
    )
    .unwrap();
    let (pa1g, pte1g) = pt.lookup_leaf(HHDM_OFFSET + 0x4012_3456).unwrap();
    assert_eq!(pa1g, 0x8012_3456);
    assert_eq!(pte1g & (0b11 << 61), PTE_PBMT_NC);
}

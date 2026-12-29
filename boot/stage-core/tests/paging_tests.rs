use boot_stage_core::{
    BoardMemoryRegion, FramePool, PTE_DEVICE, PTE_NO_EXECUTE, PTE_WC, PTE_WRITABLE,
    PageTableBuilder, PageTableDialect, classify_chunk_as_device, map_hhdm_and_framebuffer,
};
use runtime_abi::{FramebufferInfo, MemoryKind, PixelFormat};

#[repr(align(4096))]
struct AlignedPool([u8; 4096 * 64]);

#[test]
fn paging_builder_supports_x86_64_aarch64_and_riscv64_sv48() {
    for dialect in [
        PageTableDialect::X86_64,
        PageTableDialect::AArch64,
        PageTableDialect::Riscv64Sv48,
    ] {
        let mut backing = Box::new(AlignedPool([0u8; 4096 * 64]));
        let phys_base = 0x4000_0000u64;
        let pool = unsafe { FramePool::new(phys_base, backing.0.as_mut_ptr(), 64) };
        let mut pt = PageTableBuilder::new(dialect, pool).expect("create page table");

        // 4 KiB higher-half kernel page (RO + executable)
        pt.map_4k(0xffff_ffff_8000_1000, 0x8020_1000, 0).unwrap();
        let (pa4k, pte4k) = pt.lookup_leaf(0xffff_ffff_8000_1234).unwrap().unwrap();
        assert_eq!(pa4k, 0x8020_1234);

        // 2 MiB HHDM device MMIO page
        pt.map_2m(
            0xffff_8000_0900_0000,
            0x0900_0000,
            PTE_WRITABLE | PTE_NO_EXECUTE | PTE_DEVICE,
        )
        .unwrap();
        let (pa2m, pte2m) = pt.lookup_leaf(0xffff_8000_0900_1000).unwrap().unwrap();
        assert_eq!(pa2m, 0x0900_1000);

        // 1 GiB WC framebuffer superpage in lower half
        pt.map_1g(0x4000_0000, 0x8000_0000, PTE_WRITABLE | PTE_WC | PTE_NO_EXECUTE)
            .unwrap();
        let (pa1g, pte1g) = pt.lookup_leaf(0x4012_3456).unwrap().unwrap();
        assert_eq!(pa1g, 0x8012_3456);

        match dialect {
            PageTableDialect::X86_64 => {
                assert_eq!(pte4k & (1 << 1), 0);
                assert_eq!(pte4k & (1 << 63), 0);
                assert_ne!(pte2m & (1 << 4), 0); // PCD
                assert_ne!(pte1g & (1 << 3), 0); // PWT
            }
            PageTableDialect::AArch64 => {
                assert_ne!(pt.roots().secondary_root, 0);
                assert_ne!(pte4k & (0b10 << 6), 0); // AP RO
                assert_eq!(pte4k & (1 << 53), 0); // PXN clear
                assert_eq!(pte2m & (0b111 << 2), 2 << 2); // MAIR idx 2 (Device)
                assert_eq!(pte1g & (0b111 << 2), 1 << 2); // MAIR idx 1 (WC)
            }
            PageTableDialect::Riscv64Sv48 => {
                assert_ne!(pte4k & (1 << 3), 0); // X
                assert_eq!(pte4k & (1 << 2), 0); // W clear
                assert_eq!(pte2m & (0b11 << 61), 0b10 << 61); // PBMT IO
                assert_eq!(pte1g & (0b11 << 61), 0b01 << 61); // PBMT NC
            }
        }
    }
}

#[test]
fn hhdm_mapping_classifies_mmio_and_framebuffer() {
    let regions = [
        BoardMemoryRegion {
            base: 0x0900_0000,
            len: 0x1000,
            kind: MemoryKind::Mmio,
            is_usable_ram: false,
            is_ram_backed: false,
            is_mmio: true,
        },
        BoardMemoryRegion {
            base: 0x4000_0000,
            len: 0x4000_0000,
            kind: MemoryKind::Usable,
            is_usable_ram: true,
            is_ram_backed: true,
            is_mmio: false,
        },
    ];
    assert!(classify_chunk_as_device(0x0900_0000, &regions));
    assert!(!classify_chunk_as_device(0x4000_0000, &regions));

    let fb = FramebufferInfo {
        phys_base: 0x5000_0000,
        virt_base: 0xffff_8000_5000_0000,
        size_bytes: 1920 * 1080 * 4,
        width: 1920,
        height: 1080,
        stride_pixels: 1920,
        pixel_format: PixelFormat::Bgr888,
    };

    let mut backing = Box::new(AlignedPool([0u8; 4096 * 64]));
    let pool = unsafe { FramePool::from_identity(backing.0.as_mut_ptr() as u64, 64) };
    let mut pt = PageTableBuilder::new(PageTableDialect::AArch64, pool).unwrap();

    map_hhdm_and_framebuffer(&mut pt, 0xffff_8000_0000_0000, 0x0200_0000, Some(&fb), &regions)
        .unwrap();

    let (fb_pa, fb_pte) = pt
        .lookup_leaf(0xffff_8000_5000_1000)
        .unwrap()
        .expect("framebuffer mapped");
    assert_eq!(fb_pa, 0x5000_1000);
    assert_eq!(fb_pte & (0b111 << 2), 1 << 2); // MAIR_IDX_WC
}

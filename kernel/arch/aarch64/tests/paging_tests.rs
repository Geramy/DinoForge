use kernel_arch_aarch64::paging::Aarch64PageTable;
use kernel_hal::{
    FrameAllocator, HalError, MemoryType, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr,
};

#[repr(align(16384))]
struct AlignedPool([u8; 16384 * 16]);

struct PoolAlloc {
    base_ptr: u64,
    page_size: usize,
    next_idx: usize,
    max_pages: usize,
    dealloc_count: usize,
}

impl PoolAlloc {
    fn new(buf: &mut AlignedPool, page_size: usize) -> Self {
        let max_pages = buf.0.len() / page_size;
        // Start simulated physical addresses at 0x10_0000 so root phys is never 0
        let sim_phys_base = 0x0010_0000u64;
        Self {
            base_ptr: (buf.0.as_mut_ptr() as u64).wrapping_sub(sim_phys_base),
            page_size,
            next_idx: 0,
            max_pages,
            dealloc_count: 0,
        }
    }
}

impl FrameAllocator for PoolAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if self.next_idx >= self.max_pages {
            return None;
        }
        let pa = 0x0010_0000u64 + (self.next_idx * self.page_size) as u64;
        self.next_idx += 1;
        Some(PhysAddr::new(pa))
    }

    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if self.next_idx + count > self.max_pages {
            return None;
        }
        let pa = 0x0010_0000u64 + (self.next_idx * self.page_size) as u64;
        self.next_idx += count;
        Some(PhysAddr::new(pa))
    }

    fn dealloc_frame(&mut self, _frame: PhysAddr) {
        self.dealloc_count += 1;
    }
}

#[test]
fn aarch64_4k_granule_base_large_and_huge_mappings() {
    let mut pool = Box::new(AlignedPool([0u8; 16384 * 16]));
    let mut alloc = PoolAlloc::new(&mut pool, 4096);
    let ttbr0 = alloc.alloc_frame().unwrap();
    let ttbr1 = alloc.alloc_frame().unwrap();
    let mut pt = Aarch64PageTable::<4096>::from_roots_with_hhdm(ttbr0, ttbr1, alloc.base_ptr);
    assert_eq!(Aarch64PageTable::<4096>::LEVELS, 4);

    // 4 KiB Base page
    let va4k = VirtAddr::new(0x0000_0000_0040_1000);
    let pa4k = PhysAddr::new(0x0000_0000_8001_2000);
    pt.map(va4k, pa4k, PageFlags::KERNEL_RW, PageSize::Base, &mut alloc)
        .unwrap();
    assert_eq!(
        pt.translate(VirtAddr::new(va4k.as_u64() + 0x345)),
        Some(PhysAddr::new(pa4k.as_u64() + 0x345))
    );

    // 2 MiB Large block
    let va2m = VirtAddr::new(0x0000_0000_0080_0000);
    let pa2m = PhysAddr::new(0x0000_0000_9020_0000);
    pt.map(
        va2m,
        pa2m,
        PageFlags::KERNEL_RW,
        PageSize::Large,
        &mut alloc,
    )
    .unwrap();
    assert_eq!(
        pt.translate(VirtAddr::new(va2m.as_u64() + 0x12_3456)),
        Some(PhysAddr::new(pa2m.as_u64() + 0x12_3456))
    );

    // Unaligned 2 MiB must fail
    assert_eq!(
        pt.map(
            VirtAddr::new(0x0000_0000_0080_1000),
            pa2m,
            PageFlags::KERNEL_RW,
            PageSize::Large,
            &mut alloc
        ),
        Err(HalError::InvalidAlignment)
    );

    // 1 GiB Huge block in TTBR1 higher half
    let va1g = VirtAddr::new(0xffff_8000_4000_0000);
    let pa1g = PhysAddr::new(0x0000_0000_4000_0000);
    pt.map(va1g, pa1g, PageFlags::KERNEL_RW, PageSize::Huge, &mut alloc)
        .unwrap();
    assert_eq!(
        pt.translate(VirtAddr::new(va1g.as_u64() + 0x1234_5678)),
        Some(PhysAddr::new(pa1g.as_u64() + 0x1234_5678))
    );

    assert_eq!(pt.unmap(va2m), Ok(pa2m));
    assert_eq!(pt.translate(va2m), None);
    assert_eq!(pt.unmap(va4k), Ok(pa4k));
    assert_eq!(pt.translate(va4k), None);
    assert_eq!(alloc.dealloc_count, 0);
}

#[test]
fn aarch64_16k_apple_silicon_granule_base_and_32m_large_mappings() {
    let mut pool = Box::new(AlignedPool([0u8; 16384 * 16]));
    let mut alloc = PoolAlloc::new(&mut pool, 16384);
    let ttbr0 = alloc.alloc_frame().unwrap();
    let ttbr1 = alloc.alloc_frame().unwrap();
    let mut pt = Aarch64PageTable::<16384>::from_roots_with_hhdm(ttbr0, ttbr1, alloc.base_ptr);
    assert_eq!(Aarch64PageTable::<16384>::LEVELS, 3);
    assert_eq!(Aarch64PageTable::<16384>::ENTRIES, 2048);

    // 16 KiB Base page
    let va16k = VirtAddr::new(0x0000_0010_0004_0000);
    let pa16k = PhysAddr::new(0x0000_0008_0008_4000);
    pt.map(
        va16k,
        pa16k,
        PageFlags::KERNEL_RW,
        PageSize::Base,
        &mut alloc,
    )
    .unwrap();
    assert_eq!(
        pt.translate(VirtAddr::new(va16k.as_u64() + 0x3ABC)),
        Some(PhysAddr::new(pa16k.as_u64() + 0x3ABC))
    );

    // 4 KiB-aligned (but NOT 16 KiB-aligned) must fail
    assert_eq!(
        pt.map(
            VirtAddr::new(0x0000_0010_0004_1000),
            pa16k,
            PageFlags::KERNEL_RW,
            PageSize::Base,
            &mut alloc
        ),
        Err(HalError::InvalidAlignment)
    );

    // 32 MiB Large block at L2
    let va32m = VirtAddr::new(0x0000_0020_0200_0000);
    let pa32m = PhysAddr::new(0x0000_0001_0200_0000);
    pt.map(
        va32m,
        pa32m,
        PageFlags::KERNEL_RW,
        PageSize::Large,
        &mut alloc,
    )
    .unwrap();
    assert_eq!(
        pt.translate(VirtAddr::new(va32m.as_u64() + 0x01AB_CDEF)),
        Some(PhysAddr::new(pa32m.as_u64() + 0x01AB_CDEF))
    );

    // Reclaim lower half frees both 32 MiB block (2048 frames) + 16K page + intermediate tables
    let reclaimed = pt.reclaim_lower_half(&mut alloc);
    assert!(reclaimed >= 2048 + 1 + 3);
}

#[test]
fn protect_page_break_before_make_preserves_pa_and_rejects_unmapped() {
    let mut pool = Box::new(AlignedPool([0u8; 16384 * 16]));
    let mut alloc = PoolAlloc::new(&mut pool, 4096);
    let ttbr0 = alloc.alloc_frame().unwrap();
    let ttbr1 = alloc.alloc_frame().unwrap();
    let mut pt = Aarch64PageTable::<4096>::from_roots_with_hhdm(ttbr0, ttbr1, alloc.base_ptr);

    let va = VirtAddr::new(0x0000_0000_0040_2000);
    let pa = PhysAddr::new(0x0000_0000_8002_3000);
    let user_rw = PageFlags {
        readable: true,
        writable: true,
        executable: false,
        user: true,
        global: false,
        mem_type: MemoryType::NormalWriteBack,
    };
    let user_rx = PageFlags {
        readable: true,
        writable: false,
        executable: true,
        user: true,
        global: false,
        mem_type: MemoryType::NormalWriteBack,
    };
    pt.map(va, pa, user_rw, PageSize::Base, &mut alloc)
        .unwrap();
    assert_eq!(pt.translate(va), Some(pa));

    pt.protect_page(va, user_rx).unwrap();
    assert_eq!(pt.translate(va), Some(pa));

    let unmapped = VirtAddr::new(0x0000_0000_0040_8000);
    assert_eq!(pt.protect_page(unmapped, user_rx), Err(HalError::NotMapped));
}

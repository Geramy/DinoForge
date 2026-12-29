use core::sync::atomic::{AtomicU32, Ordering};
use kernel_arch_riscv64::paging::{PTE_PBMT_IO, PTE_PBMT_NC, PTE_PBMT_PMA, Riscv64PageTable};
use kernel_arch_riscv64::sbi::{
    dispatch_registered_irq, on_timer_irq, register_irq_handler, register_timer_hook,
    unregister_irq_handler,
};
use kernel_arch_riscv64::{Riscv64Arch, set_boot_hart_id};
use kernel_hal::{
    Arch, CpuId, FrameAllocator, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr,
};

#[test]
fn boot_hart_id_roundtrip() {
    set_boot_hart_id(3);
    assert_eq!(Riscv64Arch::cpu_id(), CpuId(3));
    set_boot_hart_id(0);
    assert_eq!(Riscv64Arch::cpu_id(), CpuId(0));
}

#[repr(align(4096))]
struct PagePool([u8; 4096 * 32]);

struct PoolAlloc {
    hhdm: u64,
    next_idx: usize,
    max_pages: usize,
    deallocs: usize,
}

impl PoolAlloc {
    fn new(buf: &mut PagePool) -> Self {
        let sim_phys = 0x0010_0000u64;
        Self {
            hhdm: (buf.0.as_mut_ptr() as u64).wrapping_sub(sim_phys),
            next_idx: 0,
            max_pages: buf.0.len() / 4096,
            deallocs: 0,
        }
    }
}

impl FrameAllocator for PoolAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if self.next_idx >= self.max_pages {
            return None;
        }
        let pa = 0x0010_0000u64 + (self.next_idx * 4096) as u64;
        self.next_idx += 1;
        Some(PhysAddr::new(pa))
    }
    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if self.next_idx + count > self.max_pages {
            return None;
        }
        let pa = 0x0010_0000u64 + (self.next_idx * 4096) as u64;
        self.next_idx += count;
        Some(PhysAddr::new(pa))
    }
    fn dealloc_frame(&mut self, _frame: PhysAddr) {
        self.deallocs += 1;
    }
}

#[test]
fn sv48_superpages_and_svpbmt_attributes() {
    let mut pool = Box::new(PagePool([0u8; 4096 * 32]));
    let mut alloc = PoolAlloc::new(&mut pool);
    let root = alloc.alloc_frame().unwrap();
    let mut pt = Riscv64PageTable::from_root_with_hhdm(root, alloc.hhdm);

    // Verify Svpbmt bit encodings
    let pte_wb = Riscv64PageTable::encode_leaf(PhysAddr::new(0x8000_0000), PageFlags::KERNEL_RW);
    let pte_wc = Riscv64PageTable::encode_leaf(PhysAddr::new(0x8000_0000), PageFlags::KERNEL_WC);
    let pte_io =
        Riscv64PageTable::encode_leaf(PhysAddr::new(0x1000_0000), PageFlags::KERNEL_MMIO);
    assert_eq!(pte_wb & (0b11 << 61), PTE_PBMT_PMA);
    assert_eq!(pte_wc & (0b11 << 61), PTE_PBMT_NC);
    assert_eq!(pte_io & (0b11 << 61), PTE_PBMT_IO);

    // 4 KiB page
    let va4k = VirtAddr::new(0x0000_0000_0040_1000);
    let pa4k = PhysAddr::new(0x0000_0000_8020_1000);
    pt.map(va4k, pa4k, PageFlags::KERNEL_RW, PageSize::Base, &mut alloc)
        .unwrap();
    assert_eq!(
        pt.translate(VirtAddr::new(va4k.as_u64() + 0x789)),
        Some(PhysAddr::new(pa4k.as_u64() + 0x789))
    );

    // 2 MiB Large megapage (L1 leaf)
    let va2m = VirtAddr::new(0x0000_0000_0080_0000);
    let pa2m = PhysAddr::new(0x0000_0000_8400_0000);
    pt.map(
        va2m,
        pa2m,
        PageFlags::KERNEL_WC,
        PageSize::Large,
        &mut alloc,
    )
    .unwrap();
    assert_eq!(
        pt.translate(VirtAddr::new(va2m.as_u64() + 0x15_4321)),
        Some(PhysAddr::new(pa2m.as_u64() + 0x15_4321))
    );

    // 1 GiB Huge gigapage (L2 leaf)
    let va1g = VirtAddr::new(0xffff_8000_4000_0000);
    let pa1g = PhysAddr::new(0x0000_0000_4000_0000);
    pt.map(
        va1g,
        pa1g,
        PageFlags::KERNEL_MMIO,
        PageSize::Huge,
        &mut alloc,
    )
    .unwrap();
    assert_eq!(
        pt.translate(VirtAddr::new(va1g.as_u64() + 0x2345_6789)),
        Some(PhysAddr::new(pa1g.as_u64() + 0x2345_6789))
    );

    assert_eq!(pt.unmap(va2m), Ok(pa2m));
    assert_eq!(pt.translate(va2m), None);
    assert_eq!(pt.unmap(va1g), Ok(pa1g));
    assert_eq!(pt.translate(va1g), None);
}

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

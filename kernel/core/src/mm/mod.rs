pub mod frame;
pub mod heap;

use frame::BitmapFrameAllocator;
use kernel_hal::{Arch, FrameAllocator, HalError, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr};

/// Exercises live higher-half VMM mapping, translation, read/write, unmap, and TLB flush.
pub fn vmm_self_test<A: Arch>(
    pt: &mut A::PageTable,
    alloc: &mut BitmapFrameAllocator,
) -> Result<(VirtAddr, PhysAddr), HalError> {
    let regions = A::vm_regions();
    let test_va = VirtAddr::new(regions.vmalloc_base + (A::PAGE_SIZE as u64) * 4);
    let test_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;

    pt.map(test_va, test_pa, PageFlags::KERNEL_RW, PageSize::Base, alloc)?;

    let translated = pt.translate(test_va).ok_or(HalError::NotMapped)?;
    if translated != test_pa {
        return Err(HalError::NotMapped);
    }

    // Write and read back a 64-bit canary through the newly mapped vmalloc page
    const CANARY: u64 = 0xD140_F046_E050_0001;
    unsafe {
        core::ptr::write_volatile(test_va.as_mut_ptr::<u64>(), CANARY);
        let read_back = core::ptr::read_volatile(test_va.as_ptr::<u64>());
        if read_back != CANARY {
            return Err(HalError::NotMapped);
        }
    }

    let unmapped_pa = pt.unmap(test_va)?;
    alloc.dealloc_frame(unmapped_pa);
    Ok((test_va, test_pa))
}

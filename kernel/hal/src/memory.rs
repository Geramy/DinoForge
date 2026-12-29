use crate::addr::{HalError, PhysAddr, VirtAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryType {
    NormalWriteBack,
    WriteCombining,
    DeviceMmio,
    /// AMD SEV-SNP / confidential-computing encrypted normal write-back memory (sets C-bit on x86_64).
    EncryptedNormal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageSize {
    Base,
    Large,
    Huge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFlags {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub user: bool,
    pub global: bool,
    pub mem_type: MemoryType,
}

impl PageFlags {
    pub const KERNEL_RO: Self = Self {
        readable: true,
        writable: false,
        executable: false,
        user: false,
        global: true,
        mem_type: MemoryType::NormalWriteBack,
    };

    pub const KERNEL_RW: Self = Self {
        readable: true,
        writable: true,
        executable: false,
        user: false,
        global: true,
        mem_type: MemoryType::NormalWriteBack,
    };

    pub const KERNEL_RX: Self = Self {
        readable: true,
        writable: false,
        executable: true,
        user: false,
        global: true,
        mem_type: MemoryType::NormalWriteBack,
    };

    pub const KERNEL_MMIO: Self = Self {
        readable: true,
        writable: true,
        executable: false,
        user: false,
        global: true,
        mem_type: MemoryType::DeviceMmio,
    };

    pub const KERNEL_WC: Self = Self {
        readable: true,
        writable: true,
        executable: false,
        user: false,
        global: true,
        mem_type: MemoryType::WriteCombining,
    };

    pub const KERNEL_RW_ENCRYPTED: Self = Self {
        readable: true,
        writable: true,
        executable: false,
        user: false,
        global: true,
        mem_type: MemoryType::EncryptedNormal,
    };

    #[inline]
    pub const fn is_encrypted(&self) -> bool {
        matches!(self.mem_type, MemoryType::EncryptedNormal)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmRegions {
    pub hhdm_base: u64,
    pub vmalloc_base: u64,
    pub mmio_base: u64,
    pub kernel_base: u64,
}

/// Architecture-level VMM constants (Sv39-safe: every paging mode supplies its own windows).
pub trait VmLayout {
    const HHDM_BASE: u64;
    const VMALLOC_BASE: u64;
    const MMIO_BASE: u64;
    const KERNEL_BASE: u64;
}

pub trait FrameAllocator {
    #[track_caller]
    fn alloc_frame(&mut self) -> Option<PhysAddr>;
    #[track_caller]
    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr>;
    #[track_caller]
    fn dealloc_frame(&mut self, frame: PhysAddr);
}

pub trait PageTable {
    const LEVELS: usize;

    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        size: PageSize,
        alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError>;

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError>;
    fn translate(&self, va: VirtAddr) -> Option<PhysAddr>;
    /// Physical address of this page-table root (`CR3` / `TTBR0_EL1` / `satp` PPN<<12).
    fn root_phys(&self) -> PhysAddr {
        PhysAddr::new(0)
    }
    fn clone_kernel_half(&self, alloc: &mut impl FrameAllocator) -> Result<Self, HalError>
    where
        Self: Sized;
    fn activate(&self);
    /// Reclaims all lower-half user data frames and intermediate paging tables back to `alloc`,
    /// freeing the root table itself only if it is not currently active.
    ///
    /// Callers MUST switch away from `self` (e.g. `parent_pt.activate()`) before invoking this on
    /// an exiting address space. Returns the total number of reclaimed frames.
    fn reclaim_lower_half(&mut self, _alloc: &mut impl FrameAllocator) -> usize {
        0
    }
    fn flush_page_local(va: VirtAddr);
    fn flush_all_local();
    /// Updates protection flags on an already-mapped virtual page (`VmoProtect` / W^X toggling).
    fn protect_page(
        &mut self,
        va: VirtAddr,
        flags: PageFlags,
        alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let pa = self.unmap(va)?;
        self.map(va, pa, flags, PageSize::Base, alloc)
    }
}

/// Compile-time zero-cost DMA coherency ops. Compiles to zero instructions when `COHERENT == true`.
pub trait DmaCoherency {
    const COHERENT: bool;
    fn clean_for_device(va: VirtAddr, len: usize);
    fn invalidate_from_device(va: VirtAddr, len: usize);
}

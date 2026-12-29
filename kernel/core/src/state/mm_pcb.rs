use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_hal::{Arch, PageTable, PhysAddr, VirtAddr};
use runtime_abi::syscall::{ChildExtraFdDesc, PROT_R, PROT_W, StdioSlotDesc};

use crate::demand_elf::DemandAddressSpace;
use crate::elf_audit::StaticAuditReport;
use crate::mm::reclaim::PowerClass;
use crate::sandbox::SandboxContext;
use crate::sched::OpaquePageTable;
use crate::sync::SpinLock;
use super::FaultHandlerConfig;

pub(crate) const DMA_STAGING_SLOTS: usize = 4;
pub(crate) const MAX_GFX_LAYERS: usize = 14;
pub(crate) const USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;
pub(crate) const GRANTS_DB_PATH: &str = "data/services/userd/grants.db";
pub const MAX_PATH_LEN: usize = 256;
pub const VMA_OP_MMAP: u8 = 1;
pub const VMA_OP_MPROTECT: u8 = 2;
pub const VMA_OP_MUNMAP: u8 = 3;
pub const VMA_OP_MAPFILE: u8 = 4;
pub const VMA_OP_MADVISE: u8 = 5;
pub const VMA_OP_RING_LEN: usize = 16;

/// Ring entry `(op, tid, va, len, prot)` where `op` is `1=mmap, 2=mprotect, 3=munmap, 4=mapfile, 5=madvise`.
pub type VmaOpRecord = (u8, u32, u64, u64, u32);

/// Scatter-gather Virtual Memory Object backing (non-contiguous physical frames allocated
/// page-by-page, flattened/IOMMU-mapped only on explicit DMA request).
#[derive(Debug, Clone)]
pub struct VmoBacking {
    pub key: u64,
    pub size_bytes: u64,
    pub page_size: usize,
    pub pages: Vec<Option<PhysAddr>>,
    pub contiguous_phys: Option<PhysAddr>,
    pub contig_page_count: usize,
    pub mapped_va: Option<u64>,
    pub prot: u32,
    /// Number of active virtual `VmoMap` / `VmoMapFile(Memfd)` regions referencing this backing.
    pub map_refcount: usize,
    /// Number of open `CapObject::Memfd` descriptor/IPC references (`0` for `VmoCreate`).
    pub fd_refcount: usize,
    /// Linux `memfd` seal bitmask (`F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`).
    pub seals: u32,
}

impl VmoBacking {
    pub fn new_scatter_gather(key: u64, size_bytes: u64, page_size: usize, pages: Vec<Option<PhysAddr>>) -> Self {
        Self {
            key,
            size_bytes,
            page_size,
            pages,
            contiguous_phys: None,
            contig_page_count: 0,
            mapped_va: None,
            prot: PROT_R | PROT_W,
            map_refcount: 0,
            fd_refcount: 0,
            seals: 0,
        }
    }

    /// Returns `true` if all populated pages happen to be physically contiguous starting at `pages[0]`.
    pub fn is_physically_contiguous(&self) -> bool {
        let Some(Some(first)) = self.pages.first() else {
            return false;
        };
        let ps = self.page_size as u64;
        for (i, slot) in self.pages.iter().enumerate() {
            match slot {
                Some(pa) if pa.as_u64() == first.as_u64() + (i as u64) * ps => {}
                _ => return false,
            }
        }
        true
    }
}

/// Content-addressed key for sharing read-only `.text`/`.rodata` pages across processes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SharedVmoKey {
    pub file_path: String,
    pub file_page_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedRoFrame {
    pub phys_addr: PhysAddr,
    pub refcount: usize,
}

/// Global registry of shared read-only file-backed physical frames (e.g. `/lib/ld-dino.so`, `libxul.so`).
#[derive(Debug, Default)]
pub struct SharedVmoRegistry {
    pub frames: BTreeMap<SharedVmoKey, SharedRoFrame>,
}

impl SharedVmoRegistry {
    pub const fn new() -> Self {
        Self {
            frames: BTreeMap::new(),
        }
    }

    pub fn retain(&mut self, key: &SharedVmoKey) -> Option<PhysAddr> {
        let entry = self.frames.get_mut(key)?;
        entry.refcount = entry.refcount.saturating_add(1);
        Some(entry.phys_addr)
    }

    pub fn insert_or_retain(&mut self, key: SharedVmoKey, pa: PhysAddr) -> (PhysAddr, bool) {
        if let Some(existing) = self.frames.get_mut(&key) {
            existing.refcount = existing.refcount.saturating_add(1);
            return (existing.phys_addr, false);
        }
        self.frames.insert(
            key,
            SharedRoFrame {
                phys_addr: pa,
                refcount: 1,
            },
        );
        (pa, true)
    }

    /// Decrements the refcount for `key`. Returns `Some(phys_addr)` when the refcount reaches `0`
    /// so the caller can return the physical frame to `BitmapFrameAllocator`.
    pub fn release(&mut self, key: &SharedVmoKey) -> Option<PhysAddr> {
        let should_remove = if let Some(entry) = self.frames.get_mut(key) {
            entry.refcount = entry.refcount.saturating_sub(1);
            entry.refcount == 0
        } else {
            return None;
        };
        if should_remove {
            self.frames.remove(key).map(|e| e.phys_addr)
        } else {
            None
        }
    }

    pub fn shared_frame_count(&self) -> usize {
        self.frames.len()
    }

    pub fn total_refcount(&self) -> usize {
        self.frames.values().map(|f| f.refcount).sum()
    }
}

/// Refcounted per-process memory management descriptor (`Arc<SpinLock<ProcessMm>>`), shareable
/// across sibling threads (`Tid`s) and isolated across processes (`CR3`/`TTBR0_EL1`).
#[derive(Debug)]
pub struct ProcessMm {
    pub pid: u32,
    pub pt_root_phys: u64,
    pub pt: Option<OpaquePageTable>,
    pub unmap_va_fn: Option<fn(usize, u64) -> Option<PhysAddr>>,
    pub demand_aspace: DemandAddressSpace,
    pub next_user_mmap_va: u64,
    pub fault_handler: Option<FaultHandlerConfig>,
    pub user_stack_top: u64,
    pub user_stack_guard_va: u64,
    pub shared_ro_vas: BTreeMap<u64, SharedVmoKey>,
    /// Per-process `VmoMap` virtual regions: `va_base -> (vmo_key, mapped_len, page_size)`.
    pub mapped_vmos: BTreeMap<u64, (u64, u64, usize)>,
    pub vma_ops: [VmaOpRecord; VMA_OP_RING_LEN],
    pub vma_ops_head: usize,
    pub vma_ops_count: u64,
}

impl ProcessMm {
    pub fn new(pid: u32, pt_root_phys: u64) -> Self {
        Self {
            pid,
            pt_root_phys,
            pt: None,
            unmap_va_fn: None,
            demand_aspace: DemandAddressSpace::new(),
            next_user_mmap_va: 0x1000_0000,
            fault_handler: None,
            user_stack_top: 0,
            user_stack_guard_va: 0,
            shared_ro_vas: BTreeMap::new(),
            mapped_vmos: BTreeMap::new(),
            vma_ops: [(0, 0, 0, 0, 0); VMA_OP_RING_LEN],
            vma_ops_head: 0,
            vma_ops_count: 0,
        }
    }

    pub fn record_vma_op(&mut self, op: u8, tid: u32, va: u64, len: u64, prot: u32) {
        let idx = self.vma_ops_head % VMA_OP_RING_LEN;
        self.vma_ops[idx] = (op, tid, va, len, prot);
        self.vma_ops_head = (idx + 1) % VMA_OP_RING_LEN;
        self.vma_ops_count = self.vma_ops_count.saturating_add(1);
    }

    pub fn snapshot_vma_ops(&self) -> ([VmaOpRecord; VMA_OP_RING_LEN], usize) {
        let n = (self.vma_ops_count as usize).min(VMA_OP_RING_LEN);
        let mut out = [(0u8, 0u32, 0u64, 0u64, 0u32); VMA_OP_RING_LEN];
        let start = if self.vma_ops_count as usize >= VMA_OP_RING_LEN {
            self.vma_ops_head % VMA_OP_RING_LEN
        } else {
            0
        };
        for (i, slot) in out.iter_mut().enumerate().take(n) {
            *slot = self.vma_ops[(start + i) % VMA_OP_RING_LEN];
        }
        (out, n)
    }

    /// Attaches an `A::PageTable` together with an arch-neutral page-unmap hook so process
    /// teardown (`reap_async_child_process`) can unmap shared pages before `reclaim_and_drop`.
    pub fn set_pt<A: Arch>(&mut self, pt: A::PageTable) {
        fn unmap_impl<A: Arch>(ptr: usize, va: u64) -> Option<PhysAddr> {
            let pt = unsafe { &mut *(ptr as *mut A::PageTable) };
            let res = pt.unmap(VirtAddr::new(va)).ok();
            if res.is_some() {
                A::PageTable::flush_page_local(VirtAddr::new(va));
            }
            res
        }
        self.pt_root_phys = pt.root_phys().as_u64();
        self.pt = Some(OpaquePageTable::new::<A>(pt));
        self.unmap_va_fn = Some(unmap_impl::<A>);
    }

    /// Unmaps a single page `va` from the stored `OpaquePageTable` without freeing its frame.
    pub fn unmap_pt_page(&mut self, va: u64) -> Option<PhysAddr> {
        let pt_ptr = self.pt.as_ref().map(|p| p.ptr()).unwrap_or(0);
        let func = self.unmap_va_fn?;
        if pt_ptr == 0 {
            return None;
        }
        func(pt_ptr, va)
    }
}

/// Heap-backed per-process control block storing `Arc<SpinLock<ProcessMm>>`, long `cwd`,
/// `args`/`env`, `stdio_handles`, and sandbox/audit state.
pub struct ProcessControlBlock {
    pub pid: u32,
    pub parent_pid: u32,
    pub mm: Arc<SpinLock<ProcessMm>>,
    pub cwd: String,
    pub args: Vec<u8>,
    pub env: Vec<u8>,
    pub stdio_handles: [u32; 3],
    pub stdio_slots: [StdioSlotDesc; 3],
    pub extra_fds: Vec<ChildExtraFdDesc>,
    pub sandbox: SandboxContext,
    pub app_id: String,
    pub audit: Option<StaticAuditReport>,
    pub has_manifest: bool,
    pub revoked: bool,
    pub exited: bool,
    pub exit_code: isize,
    pub power_class: PowerClass,
}

impl ProcessControlBlock {
    pub fn new(pid: u32, parent_pid: u32, pt_root_phys: u64) -> Self {
        Self {
            pid,
            parent_pid,
            mm: Arc::new(SpinLock::new(ProcessMm::new(pid, pt_root_phys))),
            cwd: String::from("/"),
            args: Vec::new(),
            env: Vec::new(),
            stdio_handles: [0; 3],
            stdio_slots: [StdioSlotDesc::empty(); 3],
            extra_fds: Vec::new(),
            sandbox: SandboxContext::unrestricted_root(),
            app_id: String::new(),
            audit: None,
            has_manifest: true,
            revoked: false,
            exited: false,
            exit_code: 0,
            power_class: if pid <= 1 {
                PowerClass::Critical
            } else {
                PowerClass::Interactive
            },
        }
    }
}

/// Result of kernel ring-3 / EL0 page fault handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserFaultResolution {
    /// Demand-paged or COW/lazy-zero frame was mapped; retry the faulting instruction.
    DemandMapped,
    /// Dispatched to registered `FaultHandlerRegister` (`28`) userspace trampoline.
    Trampoline {
        handler_va: u64,
        alt_stack_top: u64,
    },
    /// Unrecoverable fault; caller must terminate the faulting user process cleanly.
    Terminate {
        errno: isize,
    },
}

#[derive(Clone, Copy)]
pub(crate) struct GfxLayerSlot {
    pub(crate) buf_virt: u64,
    pub(crate) buf_cap_bytes: usize,
    pub(crate) vmo_key: u64,
    pub(crate) owned_contig_phys: u64,
    pub(crate) owned_contig_pages: usize,
    pub(crate) owned_page_size: usize,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) screen_x: u32,
    pub(crate) screen_y: u32,
    pub(crate) prev_x: u32,
    pub(crate) prev_y: u32,
    pub(crate) prev_w: u32,
    pub(crate) prev_h: u32,
    pub(crate) prev_visible: bool,
    pub(crate) visible: bool,
    pub(crate) z_order: u8,
    pub(crate) valid: bool,
}

impl GfxLayerSlot {
    pub(crate) const fn empty() -> Self {
        Self {
            buf_virt: 0,
            buf_cap_bytes: 0,
            vmo_key: 0,
            owned_contig_phys: 0,
            owned_contig_pages: 0,
            owned_page_size: 0,
            width: 0,
            height: 0,
            screen_x: 0,
            screen_y: 0,
            prev_x: 0,
            prev_y: 0,
            prev_w: 0,
            prev_h: 0,
            prev_visible: false,
            visible: false,
            z_order: 0,
            valid: false,
        }
    }
}

#[inline]
pub(crate) fn union_damage(
    cur: Option<(u32, u32, u32, u32)>,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    max_w: u32,
    max_h: u32,
) -> Option<(u32, u32, u32, u32)> {
    if w == 0 || h == 0 || max_w == 0 || max_h == 0 {
        return cur;
    }
    let rx0 = x.min(max_w);
    let ry0 = y.min(max_h);
    let rx1 = x.saturating_add(w).min(max_w);
    let ry1 = y.saturating_add(h).min(max_h);
    if rx0 >= rx1 || ry0 >= ry1 {
        return cur;
    }
    match cur {
        None => Some((rx0, ry0, rx1, ry1)),
        Some((ax0, ay0, ax1, ay1)) => Some((ax0.min(rx0), ay0.min(ry0), ax1.max(rx1), ay1.max(ry1))),
    }
}


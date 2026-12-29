//! Milestone M1a integration tests covering:
//! - Heap sizing (`>= 64 MiB` @ 512 MiB RAM, `>= 128 MiB` @ 2 GiB+ RAM) & minimal `.bss` footprint
//! - Scalable `DemandAddressSpace` (`>= 4096` VMAs), VMA splitting, W^X enforcement
//! - Long path resolution (`>= 256` bytes)
//! - Scatter-gather `VmoCreate` under fragmented RAM & conditional physical DMA flattening
//! - Lazy multi-page `VmoMapFile` & cross-process `SharedVmoRegistry` RO sharing
//! - `MmapAnon` (`125`), `VmoProtect` (`109`), `#PF`/EL0 fault resolution, `FaultHandlerRegister` (`28`)
//! - Large ELF64 (`> 16 MiB`), `PT_INTERP` (`/lib/ld-dino.so`), and SysV initial stack + `auxv`

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_core::boot::{
    KERNEL_FAULT_SENTINEL, UserFaultTrampolineOut, compute_kernel_heap_bytes,
    kernel_trap_and_syscall_entry,
};
use kernel_core::demand_elf::{
    DEFAULT_INTERP_LOAD_BASE, DEMAND_PAGE_SIZE, DemandAddressSpace, DemandVma, MAX_DEMAND_VMAS,
    PROT_R, PROT_W, PROT_X, PageBacking, ZramPager, evict_clean_file_page_checked,
    parse_elf64_to_demand_vmas, resolve_user_fault,
};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::mm::zram::{AllocSlabBackend, PortableZramSimd};
use kernel_core::sched::{CoreTopology, KernelSchedCtx, Pid};
use kernel_core::state::{
    ProcessMm, SCHEDULER, UserFaultResolution, VMA_OP_MMAP, VMA_OP_MPROTECT, VMA_OP_MUNMAP,
    VMA_OP_RING_LEN, clear_runtime_test_pointers, configure_runtime_for_test,
    demand_telemetry_snapshot, handle_user_page_fault, record_child_exit, resolve_abs_cwd_string,
    resolve_rel_path_string, test_find_demand_vma, test_register_demand_vma, test_vmo_page_count,
};
use kernel_core::sync::SpinLock;
use kernel_core::user_elf::{
    AT_BASE, AT_DINO_BOOT_CAP, AT_ENTRY, AT_EXECFN, AT_NULL, AT_PAGESZ, AT_PHDR, AT_PHENT,
    AT_PHNUM, AT_RANDOM, EM_AARCH64, EM_X86_64, ET_DYN, ET_EXEC, PT_GNU_RELRO, PT_INTERP, PT_LOAD,
    PT_PHDR, PT_TLS, USER_VA_MAX, load_user_elf,
};
use kernel_dino_fs::DinoFs;
use kernel_hal::{
    Arch, BlockDevice, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable,
    PhysAddr, PlatformDevices, PlatformInfo, SyscallHandler, TaskContext, TimerInfo, VirtAddr,
    VmRegions,
};
use runtime_abi::syscall::{
    Errno, FS_OPEN_READ, FS_OPEN_TRUNC, FS_OPEN_WRITE, GFX_OP_LAYER_BEGIN, GFX_OP_RECT,
    LoomGfxCmd, MADV_DONTNEED, MADV_FREE, MADV_NORMAL, SpawnExDesc, SyscallNr,
};
use runtime_abi::{BootInfo, FingerprintMode, MemoryKind, MemoryRegion};

static TEST_LOCK: SpinLock<()> = SpinLock::new(());
static MOCK_PTS: SpinLock<BTreeMap<u64, Vec<(u64, PhysAddr, PageFlags)>>> =
    SpinLock::new(BTreeMap::new());
static ACTIVE_PT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_PT_ID: AtomicU64 = AtomicU64::new(2);
static LAST_ENTRY_VA: AtomicU64 = AtomicU64::new(0);
static LAST_USER_SP: AtomicU64 = AtomicU64::new(0);
static STACK_CAPTURE: SpinLock<Vec<u8>> = SpinLock::new(Vec::new());
static TEST_HHDM: AtomicU64 = AtomicU64::new(0);
static MOCK_TLB_SHOOTDOWNS: AtomicU64 = AtomicU64::new(0);

fn reset_mock_pts() {
    MOCK_PTS.lock().clear();
    ACTIVE_PT_ID.store(1, Ordering::Relaxed);
    NEXT_PT_ID.store(2, Ordering::Relaxed);
}

struct MockCtx;
impl TaskContext for MockCtx {
    fn empty() -> Self {
        Self
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
        Self
    }
}

#[derive(Clone, Copy)]
struct MockPt {
    id: u64,
}

impl MockPt {
    fn active() -> Self {
        Self {
            id: ACTIVE_PT_ID.load(Ordering::Relaxed),
        }
    }
}

impl PageTable for MockPt {
    const LEVELS: usize = 4;

    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let mut pts = MOCK_PTS.lock();
        let tbl = pts.entry(self.id).or_default();
        if tbl.iter().any(|(v, _, _)| *v == va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        tbl.push((va.as_u64(), pa, flags));
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let mut pts = MOCK_PTS.lock();
        let tbl = pts.get_mut(&self.id).ok_or(HalError::NotMapped)?;
        let pos = tbl
            .iter()
            .position(|(v, _, _)| *v == va.as_u64())
            .ok_or(HalError::NotMapped)?;
        Ok(tbl.remove(pos).1)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        let page = va.as_u64() & !0xFFF;
        let off = va.as_u64() & 0xFFF;
        MOCK_PTS
            .lock()
            .get(&self.id)?
            .iter()
            .find(|(v, _, _)| *v == page)
            .map(|(_, pa, _)| PhysAddr::new(pa.as_u64() + off))
    }

    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        let id = NEXT_PT_ID.fetch_add(1, Ordering::Relaxed);
        MOCK_PTS.lock().entry(id).or_default();
        Ok(Self { id })
    }

    fn activate(&self) {
        ACTIVE_PT_ID.store(self.id, Ordering::Relaxed);
    }

    fn reclaim_lower_half(&mut self, alloc: &mut impl FrameAllocator) -> usize {
        let Some(entries) = MOCK_PTS.lock().remove(&self.id) else {
            return 0;
        };
        let mut freed = 0usize;
        for (_, pa, _) in entries {
            alloc.dealloc_frame(pa);
            freed += 1;
        }
        freed
    }

    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
}

fn mock_pt_flags(va: u64) -> Option<PageFlags> {
    let page = va & !0xFFF;
    let id = ACTIVE_PT_ID.load(Ordering::Relaxed);
    MOCK_PTS
        .lock()
        .get(&id)?
        .iter()
        .find(|(v, _, _)| *v == page)
        .map(|(_, _, f)| *f)
}

struct MockArch;
impl Arch for MockArch {
    const NAME: &'static str = "x86_64";
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE: usize = 64;
    const HHDM_OFFSET: u64 = 0;
    const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;
    type PageTable = MockPt;
    type Context = MockCtx;

    fn early_init() {}
    fn vm_regions() -> VmRegions {
        VmRegions {
            hhdm_base: 0,
            vmalloc_base: 0,
            mmio_base: 0,
            kernel_base: Self::KERNEL_BASE,
        }
    }
    fn active_page_table() -> Self::PageTable {
        MockPt::active()
    }
    fn clear_lower_half(_pt: &mut Self::PageTable) {}
    fn init_traps_and_timer(_tick_hz: u32) -> TimerInfo {
        TimerInfo {
            irq_chip_name: "mock",
            timer_name: "mock",
            tick_hz: 100,
            ticks_per_ms: 1,
        }
    }
    fn init_syscalls(_handler: SyscallHandler) {}
    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize {
        LAST_ENTRY_VA.store(entry_va, Ordering::Relaxed);
        LAST_USER_SP.store(user_sp, Ordering::Relaxed);
        let hhdm = TEST_HHDM.load(Ordering::Relaxed);
        let mut captured = Vec::new();
        if hhdm != 0
            && let Some(pa) = MockPt::active().translate(VirtAddr::new(user_sp))
        {
            let page_off = (user_sp & 0xFFF) as usize;
            let avail = 4096usize.saturating_sub(page_off);
            let src = unsafe {
                core::slice::from_raw_parts((hhdm + pa.as_u64()) as *const u8, avail)
            };
            captured.extend_from_slice(src);
        }
        *STACK_CAPTURE.lock() = captured;
        0
    }
    fn exit_userspace(_exit_code: isize) -> ! {
        loop {}
    }
    fn timer_ticks() -> u64 {
        1
    }
    fn allocate_msi(_target: CpuId, vector: u8) -> MsiConfig {
        MsiConfig {
            address: 0xFEE0_0000,
            data: vector as u32,
        }
    }
    unsafe fn switch_context(_old: *mut Self::Context, _new: *const Self::Context) {}
    fn cpu_id() -> CpuId {
        CpuId(0)
    }
    fn disable_irqs() {}
    fn enable_irqs() {}
    fn halt_once() {}
    fn halt_loop() -> ! {
        loop {}
    }
    fn spin_hint() {}
    fn flush_tlb_shootdown_ipi() {
        MOCK_TLB_SHOOTDOWNS.fetch_add(1, Ordering::Relaxed);
    }
}

struct MockInfo;
impl PlatformInfo for MockInfo {
    const MACHINE_ID: &'static str = "test-machine";
    const TARGET_CPU: &'static str = "test-cpu";
    const NUM_CORES: usize = 4;
    const PAGE_SIZE: usize = 4096;
    const CACHE_LINE_BYTES: usize = 64;
    const PAGING_LEVELS: usize = 4;
    const DMA_COHERENT: bool = true;
    const FINGERPRINT_MODE: FingerprintMode = FingerprintMode::Relaxed;
    const KERNEL_CORES_MASK: u64 = 0b0001;
    const USER_CORES_MASK: u64 = 0b1110;
    const ALLOW_EXCLUSIVE_PINNING: bool = true;
    const REBAR_SPARSE_APERTURE: bool = true;
    const VIRTUAL_MMIO_BRIDGE: bool = true;
    const ROOT_FS: &'static str = "dinofs";
    const VPP_ENABLED: bool = false;
    const PROTOCOL_STUDIO_ENABLED: bool = false;
    const LOOM_ENABLED: bool = false;
}

struct MemBlk {
    sectors: Vec<[u8; 512]>,
}

impl MemBlk {
    fn new(num_sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; num_sectors],
        }
    }
}

impl BlockDevice for MemBlk {
    fn sector_size(&self) -> u32 {
        512
    }
    fn sector_count(&self) -> u64 {
        self.sectors.len() as u64
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        buf[..512].copy_from_slice(&self.sectors[idx]);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let idx = lba as usize;
        if idx >= self.sectors.len() || buf.len() < 512 {
            return Err(HalError::InvalidAlignment);
        }
        self.sectors[idx].copy_from_slice(&buf[..512]);
        Ok(())
    }
}

struct MockPlatform {
    blk: MemBlk,
}

impl MockPlatform {
    fn new(sectors: usize) -> Self {
        Self {
            blk: MemBlk::new(sectors),
        }
    }
}

impl PlatformDevices for MockPlatform {
    type Info = MockInfo;
    type BootBlock = MemBlk;

    fn init(_boot_info: &BootInfo) -> Self {
        Self::new(4096)
    }
    fn write_console(&mut self, _s: &str) {}
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        Some(&mut self.blk)
    }
}

struct Arena<const PAGES: usize> {
    _data: Box<[u8]>,
}

impl<const PAGES: usize> Arena<PAGES> {
    fn new_aligned() -> (Self, u64) {
        let total = (PAGES + 2) * 4096;
        let _data = vec![0u8; total].into_boxed_slice();
        let raw = _data.as_ptr() as u64;
        let aligned = (raw + 4095) & !4095;
        (Self { _data }, aligned)
    }
}

fn setup_runtime<const PAGES: usize>(
    usable_pages: usize,
    sectors: usize,
) -> (Arena<PAGES>, u64, BitmapFrameAllocator, MockPlatform) {
    reset_mock_pts();
    SCHEDULER
        .lock()
        .reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    LAST_ENTRY_VA.store(0, Ordering::Relaxed);
    LAST_USER_SP.store(0, Ordering::Relaxed);
    STACK_CAPTURE.lock().clear();

    let (arena, hhdm) = Arena::<PAGES>::new_aligned();
    TEST_HHDM.store(hhdm, Ordering::Relaxed);
    let regions = [MemoryRegion {
        base: 4096,
        len: (usable_pages as u64) * 4096,
        kind: MemoryKind::Usable,
        _pad: 0,
    }];
    let alloc = unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() };
    let mut plat = MockPlatform::new(sectors);
    let fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    configure_runtime_for_test(0, 0, hhdm, Some(fs));
    (arena, hhdm, alloc, plat)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawEhdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawPhdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

fn build_raw_elf(e_type: u16, machine: u16, entry: u64, phdrs: &[RawPhdr], data: &[u8]) -> Vec<u8> {
    let ehdr_sz = core::mem::size_of::<RawEhdr>();
    let phdr_sz = core::mem::size_of::<RawPhdr>();
    let hdr_bytes = ehdr_sz + phdrs.len() * phdr_sz;
    let mut out = vec![0u8; hdr_bytes.max(data.len())];
    let mut ident = [0u8; 16];
    ident[0..4].copy_from_slice(b"\x7fELF");
    ident[4] = 2; // ELFCLASS64
    ident[5] = 1; // ELFDATA2LSB
    ident[6] = 1; // EV_CURRENT
    let ehdr = RawEhdr {
        e_ident: ident,
        e_type,
        e_machine: machine,
        e_version: 1,
        e_entry: entry,
        e_phoff: ehdr_sz as u64,
        e_shoff: 0,
        e_flags: 0,
        e_ehsize: ehdr_sz as u16,
        e_phentsize: phdr_sz as u16,
        e_phnum: phdrs.len() as u16,
        e_shentsize: 0,
        e_shnum: 0,
        e_shstrndx: 0,
    };
    unsafe {
        core::ptr::write_unaligned(out.as_mut_ptr() as *mut RawEhdr, ehdr);
        for (i, p) in phdrs.iter().enumerate() {
            core::ptr::write_unaligned(
                out.as_mut_ptr().add(ehdr_sz + i * phdr_sz) as *mut RawPhdr,
                *p,
            );
        }
    }
    if !data.is_empty() {
        if out.len() < data.len() {
            out.resize(data.len(), 0);
        }
        let copy_start = hdr_bytes.min(data.len());
        out[copy_start..data.len()].copy_from_slice(&data[copy_start..]);
    }
    out
}

#[test]
fn user_elf_rejects_wrong_machine_and_kernel_half_addresses() {
    let _g = TEST_LOCK.lock();
    reset_mock_pts();
    let ehdr_sz = core::mem::size_of::<RawEhdr>();
    let phdr_sz = core::mem::size_of::<RawPhdr>();
    let mut data = vec![0u8; 256];
    data[ehdr_sz + phdr_sz..ehdr_sz + phdr_sz + 4].copy_from_slice(&[0xC3; 4]);
    let phdr = RawPhdr {
        p_type: PT_LOAD,
        p_flags: 5,
        p_offset: (ehdr_sz + phdr_sz) as u64,
        p_vaddr: 0x0040_0000,
        p_paddr: 0,
        p_filesz: 4,
        p_memsz: 4,
        p_align: 0x1000,
    };

    let wrong_arch = build_raw_elf(ET_EXEC, EM_AARCH64, 0x0040_0000, &[phdr], &data);
    let alloc = {
        let mut backing = vec![0u8; 32 * 4096];
        let hhdm = backing.as_mut_ptr() as u64;
        let regions = [MemoryRegion {
            base: 4096,
            len: 28 * 4096,
            kind: MemoryKind::Usable,
            _pad: 0,
        }];
        let mut fa = unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() };
        let mut pt = MockPt::active();
        assert!(load_user_elf::<MockArch, _>(&wrong_arch, hhdm, &mut pt, &mut fa).is_err());

        let kernel_phdr = RawPhdr {
            p_vaddr: USER_VA_MAX + 0x1000,
            ..phdr
        };
        let kernel_elf = build_raw_elf(
            ET_EXEC,
            EM_X86_64,
            USER_VA_MAX + 0x1000,
            &[kernel_phdr],
            &data,
        );
        assert!(load_user_elf::<MockArch, _>(&kernel_elf, hhdm, &mut pt, &mut fa).is_err());
        fa
    };
    assert!(alloc.free_frames() > 0);
}

#[test]
fn user_elf_handles_overlapping_pt_load_page_boundary_guard_page_and_pt_tls() {
    let _g = TEST_LOCK.lock();
    let ehdr_sz = core::mem::size_of::<RawEhdr>();
    let phdr_sz = core::mem::size_of::<RawPhdr>();
    let text_off = (ehdr_sz + 3 * phdr_sz) as u64;
    let rodata_off = text_off + 64;
    let tls_off = rodata_off + 64;
    let mut data = vec![0u8; (tls_off + 64) as usize];
    data[text_off as usize..text_off as usize + 8].fill(0x90);
    data[rodata_off as usize..rodata_off as usize + 8].fill(0xAB);
    data[tls_off as usize..tls_off as usize + 16].fill(0x55);

    let phdrs = [
        RawPhdr {
            p_type: PT_LOAD,
            p_flags: 5, // R|X
            p_offset: text_off,
            p_vaddr: 0x0040_0000,
            p_paddr: 0,
            p_filesz: 8,
            p_memsz: 8,
            p_align: 0x1000,
        },
        RawPhdr {
            p_type: PT_LOAD,
            p_flags: 6, // R|W sharing same 4 KiB page!
            p_offset: rodata_off,
            p_vaddr: 0x0040_0400,
            p_paddr: 0,
            p_filesz: 8,
            p_memsz: 64,
            p_align: 0x1000,
        },
        RawPhdr {
            p_type: PT_TLS,
            p_flags: 4,
            p_offset: tls_off,
            p_vaddr: 0x0040_0800,
            p_paddr: 0,
            p_filesz: 16,
            p_memsz: 32,
            p_align: 16,
        },
    ];
    let elf = build_raw_elf(ET_EXEC, EM_X86_64, 0x0040_0000, &phdrs, &data);
    let (_arena, hhdm, mut fa, _plat) = setup_runtime::<128>(96, 2048);
    let mut pt = MockPt::active();
    let img = load_user_elf::<MockArch, _>(&elf, hhdm, &mut pt, &mut fa).unwrap();
    let tls = img.tls_template.expect("expected PT_TLS");
    assert_eq!(tls.mem_size, 32);
    assert_eq!(tls.file_size, 16);
    assert!(img.mapped_pages >= 2);
    // Stack guard page below stack base must remain unmapped
    assert!(pt.translate(VirtAddr::new(img.stack_guard_va)).is_none());
    assert!(pt.translate(VirtAddr::new(img.user_stack_top - 4096)).is_some());
    clear_runtime_test_pointers();
}


#[test]
fn kernel_heap_scales_proportionally_for_512mib_2gib_and_small_vms() {
    let mib = 1024 * 1024usize;
    let heap_512 = compute_kernel_heap_bytes(512 * mib as u64, 4096);
    assert!(
        heap_512 >= 64 * mib,
        "512 MiB machine should scale kernel heap >= 64 MiB, got {}",
        heap_512
    );
    let heap_2g = compute_kernel_heap_bytes(2048 * mib as u64, 4096);
    assert!(
        heap_2g >= 128 * mib,
        "2 GiB machine should scale kernel heap >= 128 MiB, got {}",
        heap_2g
    );
    let heap_4g = compute_kernel_heap_bytes(4096 * mib as u64, 4096);
    assert!(heap_4g >= heap_2g);
    let heap_small = compute_kernel_heap_bytes(32 * mib as u64, 4096);
    assert!(heap_small >= 2 * mib && heap_small < 16 * mib);
}

#[test]
fn demand_aspace_supports_over_4096_vmas_with_minimal_bss_footprint() {
    assert!(
        core::mem::size_of::<DemandAddressSpace>() <= 160,
        "DemandAddressSpace must be heap-backed and tiny in .bss, got {} bytes",
        core::mem::size_of::<DemandAddressSpace>()
    );
    assert!(MAX_DEMAND_VMAS >= 4096);

    let mut aspace = DemandAddressSpace::new();
    for i in 0..5000u64 {
        let va = 0x1000_0000 + i * 2 * DEMAND_PAGE_SIZE;
        aspace
            .add_vma(DemandVma::new_anon(
                va,
                va + DEMAND_PAGE_SIZE,
                PROT_R | PROT_W,
            ))
            .expect("must support >= 4096 VMAs");
    }
    assert_eq!(aspace.vma_count(), 5000);
    assert!(aspace.find_vma(0x1000_0000 + 4999 * 2 * DEMAND_PAGE_SIZE).is_some());

    // Split a 3-page VMA in the middle using protect_range
    let base = 0x8000_0000u64;
    aspace
        .add_vma(DemandVma::new_anon(
            base,
            base + 3 * DEMAND_PAGE_SIZE,
            PROT_R | PROT_W,
        ))
        .unwrap();
    aspace
        .protect_range(
            base + DEMAND_PAGE_SIZE,
            base + 2 * DEMAND_PAGE_SIZE,
            PROT_R | PROT_X,
        )
        .unwrap();
    assert_eq!(aspace.find_vma(base).unwrap().flags, PROT_R | PROT_W);
    assert_eq!(
        aspace.find_vma(base + DEMAND_PAGE_SIZE).unwrap().flags,
        PROT_R | PROT_X
    );
    assert_eq!(
        aspace.find_vma(base + 2 * DEMAND_PAGE_SIZE).unwrap().flags,
        PROT_R | PROT_W
    );
    // Reject W^X
    assert!(
        aspace
            .protect_range(base, base + DEMAND_PAGE_SIZE, PROT_W | PROT_X)
            .is_err()
    );

    let free_gap = aspace.find_free_region(0x9000_0000, 4 * DEMAND_PAGE_SIZE, 1, DEMAND_PAGE_SIZE);
    assert!(free_gap.is_some());
}

#[test]
fn long_paths_at_least_256_bytes_resolve_cleanly() {
    let deep_cwd = format!(
        "/{}/{}/{}/{}/{}",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(60),
        "e".repeat(40)
    );
    assert!(deep_cwd.len() > 256);
    let abs = resolve_abs_cwd_string(&deep_cwd, "./sub/../bin/ld_test_binary")
        .expect("paths >= 256 bytes must succeed");
    assert!(abs.len() > 256);
    assert!(abs.ends_with("/bin/ld_test_binary"));

    let rel = resolve_rel_path_string(&deep_cwd, "apps/protocol_studio_daemon")
        .expect("relative paths >= 256 bytes must resolve");
    assert!(rel.len() > 256);
    assert!(!rel.starts_with('/'));
}

#[test]
fn scatter_gather_vmo_succeeds_under_fragmented_memory_and_flattens_only_on_phys_pin() {
    let _g = TEST_LOCK.lock();
    let (_arena, _hhdm, mut fa, mut plat) = setup_runtime::<192>(160, 2048);

    // Fragment RAM into checkerboard: allocate every odd frame so no 2-frame contiguous run exists.
    let mut odd_frames = Vec::new();
    while let Some(p) = fa.alloc_frame() {
        odd_frames.push(p);
    }
    // Free only even-indexed frames (checkerboard!).
    for (idx, p) in odd_frames.iter().enumerate() {
        if idx % 2 == 0 {
            fa.dealloc_frame(*p);
        }
    }
    // Prove contiguous allocation of 4 frames FAILS right now!
    assert!(fa.alloc_contiguous(4).is_none());

    {
        configure_runtime_for_test(
            (&mut plat as *mut MockPlatform) as usize,
            (&mut fa as *mut BitmapFrameAllocator) as usize,
            TEST_HHDM.load(Ordering::Relaxed),
            None,
        );
    }

    let free_before = fa.free_frames();
    // 1. VmoCreate(4 * 4096) MUST succeed via scatter-gather!
    let vmo_cap = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoCreate as u64,
        4 * 4096,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(
        vmo_cap > 0,
        "scatter-gather VmoCreate must succeed under fragmented RAM, got {}",
        vmo_cap
    );
    assert_eq!(fa.free_frames(), free_before - 4);
    assert_eq!(test_vmo_page_count(vmo_cap as u64), Some(4));

    // 2. Map & Unmap SG VMO cleanly
    let mapped_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        vmo_cap as u64,
        0,
        (PROT_R | PROT_W) as u64,
        0,
        0,
        0,
    );
    assert!(mapped_va > 0);
    assert_eq!(test_vmo_page_count(mapped_va as u64), Some(4));
    for p in 0..4u64 {
        assert!(
            MockPt::active()
                .translate(VirtAddr::new(mapped_va as u64 + p * 4096))
                .is_some()
        );
    }

    // 3. IOMMU SG pin (`a1 = 1`) works WITHOUT flattening contiguous memory!
    let iova = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoPinDma as u64,
        vmo_cap as u64,
        1,
        0,
        0,
        0,
        0,
    );
    assert!(iova > 0);

    // 4. Direct physical contiguous pin (`a1 = 0`) rejects with NoMem when fragmented,
    //    and succeeds once a 4-frame contiguous run is freed!
    let no_contig = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoPinDma as u64,
        vmo_cap as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(no_contig, Errno::NoMem as isize);

    for idx in (1..15).step_by(2) {
        if idx < odd_frames.len() {
            fa.dealloc_frame(odd_frames[idx]);
        }
    }
    let flat_pa = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoPinDma as u64,
        vmo_cap as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(flat_pa > 0);

    // Unmap cleanly -> no mapped pages left in PT
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            mapped_va as u64,
            4 * 4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert!(MockPt::active().translate(VirtAddr::new(mapped_va as u64)).is_none());
    clear_runtime_test_pointers();
}


#[test]
fn vmo_map_file_multipage_is_lazy_and_shared_ro_across_processes() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);

    // Create a 128 KiB (32-page) read-only data file in DinoFS
    let mut payload = vec![0u8; 32 * 4096];
    for p in 0..32 {
        payload[p * 4096] = (0xA0 + p) as u8;
        payload[p * 4096 + 4095] = (0x10 + p) as u8;
    }
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.write_file(&mut plat.blk, "rodata.bin", &payload, 0).unwrap();
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let file_path = b"/rodata.bin";
    let fd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        file_path.as_ptr() as u64,
        file_path.len() as u64,
        1, // FS_OPEN_READ
        0,
        0,
        0,
    );
    assert!(fd > 0);

    let free_before_map = fa.free_frames();
    let va1 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd as u64,
        0,
        32 * 4096,
        PROT_R as u64,
        0,
        0,
    );
    let va2 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd as u64,
        0,
        32 * 4096,
        PROT_R as u64,
        0,
        0,
    );
    assert!(va1 > 0 && va2 > 0 && va1 != va2);
    // Zero frames allocated upfront for multi-page lazy file VMOs!
    assert_eq!(fa.free_frames(), free_before_map);
    let snap0 = demand_telemetry_snapshot();
    assert!(snap0.demand_bytes_saved >= 64 * 4096);

    // Fault page 5 on va1 -> allocates 1 frame and registers in SharedVmoRegistry
    assert!(matches!(
        handle_user_page_fault::<MockArch, MockPlatform>(
            va1 as u64 + 5 * 4096,
            0x40_0000,
            false,
            false,
            false,
        ),
        UserFaultResolution::DemandMapped
    ));
    assert_eq!(fa.free_frames(), free_before_map - 1);

    // Fault same file page 5 on va2 -> shares the SAME physical RO frame (0 new frames allocated!)
    assert!(matches!(
        handle_user_page_fault::<MockArch, MockPlatform>(
            va2 as u64 + 5 * 4096,
            0x40_0000,
            false,
            false,
            false,
        ),
        UserFaultResolution::DemandMapped
    ));
    assert_eq!(fa.free_frames(), free_before_map - 1);
    let pa1 = MockPt::active()
        .translate(VirtAddr::new(va1 as u64 + 5 * 4096))
        .unwrap();
    let pa2 = MockPt::active()
        .translate(VirtAddr::new(va2 as u64 + 5 * 4096))
        .unwrap();
    assert_eq!(pa1, pa2);
    let val = unsafe { core::ptr::read((hhdm + pa1.as_u64()) as *const u8) };
    assert_eq!(val, 0xA5);

    let snap1 = demand_telemetry_snapshot();
    assert_eq!(snap1.shared_ro_frames, 1);
    assert_eq!(snap1.shared_ro_refcount, 2);

    clear_runtime_test_pointers();
}


#[test]
fn mmap_anon_guard_pages_vmo_protect_wx_rejection_and_traps() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<128>(96, 2048);
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        None,
    );

    let free_before = fa.free_frames();
    // 1. MmapAnon (`125`) reserves 2 lazy RW pages with guard pages (`flags |= 0x10`)
    let va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0,
        2 * 4096,
        (PROT_R | PROT_W) as u64,
        0x10,
        0,
        0,
    );
    assert!(va > 0);
    let va_u64 = va as u64;
    assert_eq!(fa.free_frames(), free_before, "MmapAnon must be lazy");
    // Guard page below va_u64 must NOT be present in DemandAddressSpace
    assert!(test_find_demand_vma(va_u64 - 4096).is_none());
    assert!(test_find_demand_vma(va_u64).is_some());

    // 2. Write fault demand-maps page 0 with RW
    assert!(matches!(
        handle_user_page_fault::<MockArch, MockPlatform>(va_u64 + 16, 0x40_0000, true, false, false),
        UserFaultResolution::DemandMapped
    ));
    assert_eq!(fa.free_frames(), free_before - 1);
    assert!(mock_pt_flags(va_u64).unwrap().writable);

    // 3. VmoProtect (`109`) MUST reject W^X (`PROT_W | PROT_X`) with Errno::Perm
    let wx_rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoProtect as u64,
        va_u64,
        4096,
        (PROT_R | PROT_W | PROT_X) as u64,
        1, // is_va_mode
        0,
        0,
    );
    assert_eq!(wx_rc, Errno::Perm as isize);

    // 4. VmoProtect RW -> RX updates both DemandVma and PTE PageFlags
    let rx_rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoProtect as u64,
        va_u64,
        4096,
        (PROT_R | PROT_X) as u64,
        1, // is_va_mode
        0,
        0,
    );
    assert_eq!(rx_rc, 0);
    let flags_after = mock_pt_flags(va_u64).unwrap();
    assert!(!flags_after.writable);
    assert!(flags_after.executable);

    // 5. Write fault on RX page without FaultHandler -> Terminate(Perm)
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(va_u64, 0x40_0000, true, false, true),
        UserFaultResolution::Terminate {
            errno: Errno::Perm as isize
        }
    );

    // 6. Register FaultHandler (`28`) -> write fault routes to trampoline via KERNEL_FAULT_SENTINEL!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FaultHandlerRegister as u64,
            0x50_0000,
            0x60_0000,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let mut out = UserFaultTrampolineOut::default();
    let sentinel_rc = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        KERNEL_FAULT_SENTINEL,
        va_u64,
        0x40_0000,
        0b101, // write + present
        &mut out as *mut UserFaultTrampolineOut as u64,
        0,
        0,
    );
    assert_eq!(sentinel_rc, 1);
    assert_eq!(out.handler_va, 0x50_0000);
    assert_eq!(out.alt_stack_top, 0x60_0000);

    // 7. Unmapped guard-page fault terminates cleanly when no fault handler is set
    kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FaultHandlerRegister as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(
            va_u64 - 4096,
            0x40_0000,
            false,
            false,
            false,
        ),
        UserFaultResolution::Terminate {
            errno: Errno::Fault as isize
        }
    );

    clear_runtime_test_pointers();
}


#[test]
fn large_elf64_and_pt_interp_sysv_stack_auxv_demand_paging() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<256>(200, 4096);

    // 1. Build interpreter ELF (`/lib/ld-dino.so`) as ET_DYN
    let ehdr_sz = core::mem::size_of::<RawEhdr>();
    let phdr_sz = core::mem::size_of::<RawPhdr>();
    let ld_off = (ehdr_sz + phdr_sz) as u64;
    let mut ld_data = vec![0u8; ld_off as usize + 16];
    ld_data[ld_off as usize..ld_off as usize + 4].copy_from_slice(&[0xC3; 4]);
    let ld_phdr = RawPhdr {
        p_type: PT_LOAD,
        p_flags: 5, // R|X
        p_offset: ld_off,
        p_vaddr: 0x0,
        p_paddr: 0,
        p_filesz: 16,
        p_memsz: 16,
        p_align: 0x1000,
    };
    let ld_elf = build_raw_elf(ET_DYN, EM_X86_64, 0x1000 + ld_off, &[ld_phdr], &ld_data);

    // 2. Build dynamically linked main ELF (`ET_DYN`) with:
    //    - `PT_PHDR`
    //    - `PT_INTERP` = "/lib/ld-dino.so\0"
    //    - `PT_LOAD` #1: R|X (0x1000..0x2000)
    //    - `PT_LOAD` #2: R   (0x2000..0x0100_2000 -> 16 MiB virtual `.rodata`! > 512 KiB old cap!)
    //    - `PT_GNU_RELRO`
    let interp_str = b"/lib/ld-dino.so\0";
    let main_hdr_end = (ehdr_sz + 5 * phdr_sz) as u64;
    let interp_off = main_hdr_end;
    let main_code_off = (interp_off + interp_str.len() as u64 + 15) & !15;
    let ro_data_off = main_code_off + 32;
    let mut main_data = vec![0u8; ro_data_off as usize + 32];
    main_data[interp_off as usize..interp_off as usize + interp_str.len()]
        .copy_from_slice(interp_str);
    main_data[main_code_off as usize..main_code_off as usize + 4].copy_from_slice(&[0x90; 4]);
    main_data[ro_data_off as usize..ro_data_off as usize + 8].copy_from_slice(b"BIGELF64");

    let sixteen_mib = 16 * 1024 * 1024u64;
    let main_phdrs = [
        RawPhdr {
            p_type: PT_PHDR,
            p_flags: 4,
            p_offset: ehdr_sz as u64,
            p_vaddr: ehdr_sz as u64,
            p_paddr: ehdr_sz as u64,
            p_filesz: (5 * phdr_sz) as u64,
            p_memsz: (5 * phdr_sz) as u64,
            p_align: 8,
        },
        RawPhdr {
            p_type: PT_INTERP,
            p_flags: 4,
            p_offset: interp_off,
            p_vaddr: interp_off,
            p_paddr: interp_off,
            p_filesz: interp_str.len() as u64,
            p_memsz: interp_str.len() as u64,
            p_align: 1,
        },
        RawPhdr {
            p_type: PT_LOAD,
            p_flags: 5, // PF_R | PF_X
            p_offset: main_code_off,
            p_vaddr: 0x1000,
            p_paddr: 0,
            p_filesz: 32,
            p_memsz: 4096,
            p_align: 0x1000,
        },
        RawPhdr {
            p_type: PT_LOAD,
            p_flags: 4, // PF_R (16 MiB virtual `.rodata` + zero BSS!)
            p_offset: ro_data_off,
            p_vaddr: 0x2000,
            p_paddr: 0,
            p_filesz: 32,
            p_memsz: sixteen_mib,
            p_align: 0x1000,
        },
        RawPhdr {
            p_type: PT_GNU_RELRO,
            p_flags: 4,
            p_offset: ro_data_off,
            p_vaddr: 0x2000,
            p_paddr: 0,
            p_filesz: 4096,
            p_memsz: 4096,
            p_align: 1,
        },
    ];
    let main_elf = build_raw_elf(ET_DYN, EM_X86_64, 0x1000, &main_phdrs, &main_data);

    // Quick unit check on parse_elf64_to_demand_vmas directly with >16 MiB ELF image size
    let parsed = parse_elf64_to_demand_vmas(&main_elf, 1).unwrap();
    assert!(parsed.address_space.total_mapped_bytes >= sixteen_mib);
    assert!(parsed.interp.is_some());

    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.mkdir(&mut plat.blk, "lib").unwrap();
    fs.mkdir(&mut plat.blk, "bin").unwrap();
    fs.write_file(&mut plat.blk, "lib/ld-dino.so", &ld_elf, 0)
        .unwrap();
    fs.write_file(&mut plat.blk, "bin/big_dyn", &main_elf, 0)
        .unwrap();

    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );
    // Register a synthetic guard VMA to check SysV auxv & PT_INTERP spawn path cleanly
    test_register_demand_vma(DemandVma::new_anon(0x0010_0000, 0x0010_1000, PROT_R), None).unwrap();

    let path = b"/bin/big_dyn";
    let args = b"/bin/big_dyn\0--verbose\0";
    let env = b"PATH=/bin\0";
    let desc = SpawnExDesc {
        path_ptr: path.as_ptr() as u64,
        path_len: path.len() as u64,
        argv_ptr: args.as_ptr() as u64,
        argv_len: args.len() as u64,
        envp_ptr: env.as_ptr() as u64,
        envp_len: env.len() as u64,
        stdin_h: 0,
        stdout_h: 0,
        stderr_h: 0,
    };

    let pid = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::TaskSpawnEx as u64,
        &desc as *const SpawnExDesc as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(
        pid > 1,
        "16 MiB PT_INTERP TaskSpawnEx must succeed without 512 KiB cap, got {}",
        pid
    );

    // Must jump directly to `/lib/ld-dino.so` entry at DEFAULT_INTERP_LOAD_BASE!
    let entry_va = LAST_ENTRY_VA.load(Ordering::Relaxed);
    let user_sp = LAST_USER_SP.load(Ordering::Relaxed);
    assert_eq!(entry_va, DEFAULT_INTERP_LOAD_BASE + 0x1000 + ld_off);
    assert_eq!(
        user_sp % 16,
        0,
        "SysV PT_INTERP initial SP must be 16-byte aligned"
    );

    // Verify SysV initial stack layout captured at entry
    let stack = STACK_CAPTURE.lock().clone();
    assert!(stack.len() >= 256, "captured stack len={}", stack.len());
    let read_u64 = |idx: usize| -> u64 {
        let off = idx * 8;
        u64::from_le_bytes(stack[off..off + 8].try_into().unwrap())
    };
    let argc = read_u64(0);
    assert_eq!(argc, 2, "expected argc=2 on SysV stack");
    assert_ne!(read_u64(1), 0, "argv[0]");
    assert_ne!(read_u64(2), 0, "argv[1]");
    assert_eq!(read_u64(3), 0, "argv NULL terminator");
    assert_ne!(read_u64(4), 0, "envp[0]");
    assert_eq!(read_u64(5), 0, "envp NULL terminator");

    // Scan auxv pairs starting at slot 6
    let mut aux_pairs = Vec::new();
    let mut i = 6usize;
    while (i + 1) * 8 < stack.len() {
        let k = read_u64(i);
        let v = read_u64(i + 1);
        aux_pairs.push((k, v));
        i += 2;
        if k == AT_NULL {
            break;
        }
    }
    let find_aux = |key: u64| aux_pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    assert_eq!(find_aux(AT_PAGESZ), Some(4096));
    assert_eq!(find_aux(AT_BASE), Some(DEFAULT_INTERP_LOAD_BASE));
    assert_eq!(find_aux(AT_PHENT), Some(phdr_sz as u64));
    assert_eq!(find_aux(AT_PHNUM), Some(5));
    assert!(find_aux(AT_PHDR).is_some());
    assert!(find_aux(AT_ENTRY).is_some());
    assert!(find_aux(AT_RANDOM).is_some());
    assert!(find_aux(AT_EXECFN).is_some());
    assert!(find_aux(AT_DINO_BOOT_CAP).is_some());

    clear_runtime_test_pointers();
}


#[test]
fn map_fixed_does_not_hijack_mmap_cursor_and_process_mm_isolates_vmo_map_file() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);

    let mut dso = vec![0u8; 4 * 4096];
    dso[0..4].copy_from_slice(b"\x7fELF");
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.mkdir(&mut plat.blk, "lib").unwrap();
    fs.write_file(&mut plat.blk, "lib/libplug.so", &dso, 0)
        .unwrap();

    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let plug_path = b"/lib/libplug.so";
    let fd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        plug_path.as_ptr() as u64,
        plug_path.len() as u64,
        1, // FS_OPEN_READ
        0,
        0,
        0,
    );
    assert!(fd > 0);

    // Schedule Task A with its own ProcessMm
    let mm_a = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        let pid_a = sched
            .spawn_task(100, 4, 1, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_a = sched.pick_next(0).unwrap();
        let mm = Arc::new(SpinLock::new(ProcessMm::new(pid_a.0, 0)));
        sched.task_mut(idx_a).unwrap().mm = Some(Arc::clone(&mm));
        mm
    };

    // 1. MAP_FIXED at 0x7100_0014_d000 (simulating libc.so .bss) MUST NOT hijack next_user_mmap_va
    let fixed_va = 0x7100_0014_d000u64;
    let r_fixed = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        fixed_va,
        0x2_9000,
        (PROT_R | PROT_W) as u64,
        0x10, // MAP_FIXED
        0,
        0,
    );
    assert_eq!(r_fixed, fixed_va as isize);
    assert_eq!(
        mm_a.lock().next_user_mmap_va,
        0x1000_0000,
        "MAP_FIXED must NOT advance next_user_mmap_va into LIVE_DSO_BASE"
    );

    // Subsequent dynamic MmapAnon(0, ...) stays near 0x1000_0000, far below 0x7100_0000_0000!
    let dyn_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0,
        4096,
        (PROT_R | PROT_W) as u64,
        0,
        0,
        0,
    );
    assert_eq!(dyn_va, 0x1000_0000);
    assert!(mm_a.lock().next_user_mmap_va < 0x2000_0000);

    // dlopen("/lib/libplug.so") mapping at 0x7100_0018_5000 succeeds cleanly without -EBUSY
    let dlopen_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd as u64,
        0,
        2 * 4096,
        (PROT_R | PROT_X) as u64,
        0x7100_0018_5000,
        0,
    );
    assert_eq!(dlopen_va, 0x7100_0018_5000);

    // 2. ProcessMm isolation: Task A maps VmoMapFile at 0x7100_0000_0000...
    let dso_va_a = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd as u64,
        0,
        2 * 4096,
        (PROT_R | PROT_X) as u64,
        0x7100_0000_0000,
        0,
    );
    assert_eq!(dso_va_a, 0x7100_0000_0000);

    // ...then Task B (e.g. posix_spawn child) with a distinct ProcessMm maps the SAME VA
    // 0x7100_0000_0000 without colliding (-EBUSY) against Task A!
    let mm_b = {
        let mut sched = SCHEDULER.lock();
        let pid_b = sched
            .spawn_task(200, 4, 1, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_b = sched.pick_next(0).unwrap();
        let mm = Arc::new(SpinLock::new(ProcessMm::new(pid_b.0, 0)));
        sched.task_mut(idx_b).unwrap().mm = Some(Arc::clone(&mm));
        mm
    };
    let dso_va_b = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd as u64,
        0,
        2 * 4096,
        (PROT_R | PROT_X) as u64,
        0x7100_0000_0000,
        0,
    );
    assert_eq!(
        dso_va_b, 0x7100_0000_0000,
        "distinct ProcessMm must not collide with another process's VmoMapFile at 0x7100_0000_0000"
    );
    assert!(mm_a.lock().demand_aspace.find_vma(0x7100_0000_0000).is_some());
    assert!(mm_b.lock().demand_aspace.find_vma(0x7100_0000_0000).is_some());

    SCHEDULER
        .lock()
        .reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    clear_runtime_test_pointers();
}


#[test]
fn shared_ro_vas_survives_async_child_reap_without_double_free() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);

    // Build minimal child ELF + shared `.so` payload (`libxul.so`)
    let ehdr_sz = core::mem::size_of::<RawEhdr>();
    let phdr_sz = core::mem::size_of::<RawPhdr>();
    let code_off = (ehdr_sz + phdr_sz) as u64;
    let mut child_data = vec![0u8; code_off as usize + 16];
    child_data[code_off as usize..code_off as usize + 4].copy_from_slice(&[0xC3; 4]);
    let child_phdr = RawPhdr {
        p_type: PT_LOAD,
        p_flags: 5,
        p_offset: code_off,
        p_vaddr: 0x0040_0000,
        p_paddr: 0,
        p_filesz: 16,
        p_memsz: 16,
        p_align: 0x1000,
    };
    let child_elf = build_raw_elf(ET_EXEC, EM_X86_64, 0x0040_0000, &[child_phdr], &child_data);

    let mut dso = vec![0u8; 4 * 4096];
    dso[0..8].copy_from_slice(b"LIBXULRO");
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.mkdir(&mut plat.blk, "bin").unwrap();
    fs.mkdir(&mut plat.blk, "lib").unwrap();
    fs.write_file(&mut plat.blk, "bin/child", &child_elf, 0)
        .unwrap();
    fs.write_file(&mut plat.blk, "lib/libxul.so", &dso, 0)
        .unwrap();

    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    // Configure 2-core preemptive topology so TaskSpawnEx takes the async spawn path & registers child ProcessMm
    let mm_parent = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(2, 0b01, 0b10, false));
        sched.set_preemptive_mode(true);
        let pid_p = sched
            .spawn_task(100, 4, 0b01, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_p = sched.pick_next(0).unwrap();
        let mm = Arc::new(SpinLock::new(ProcessMm::new(pid_p.0, 0)));
        mm.lock().set_pt::<MockArch>(MockPt { id: 1 });
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&mm));
        mm
    };
    let pt_parent = MockPt { id: 1 };
    pt_parent.activate();

    let free_start = fa.free_frames();

    let dso_path = b"/lib/libxul.so";
    let fd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        dso_path.as_ptr() as u64,
        dso_path.len() as u64,
        1,
        0,
        0,
        0,
    );
    assert!(fd > 0);

    // Parent maps `/lib/libxul.so` RO at 0x7100_0000_0000 and faults page 0 -> refcount = 1
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoMapFile as u64,
            fd as u64,
            0,
            4 * 4096,
            (PROT_R | PROT_X) as u64,
            0x7100_0000_0000,
            0,
        ),
        0x7100_0000_0000
    );
    assert!(matches!(
        handle_user_page_fault::<MockArch, MockPlatform>(0x7100_0000_0000, 0x40_0000, false, false, false),
        UserFaultResolution::DemandMapped
    ));
    let shared_pa = pt_parent
        .translate(VirtAddr::new(0x7100_0000_0000))
        .expect("parent shared page must be mapped");
    assert_eq!(fa.free_frames(), free_start - 1);

    // Spawn async child -> allocates child_pt & child_mm
    let cpath = b"/bin/child";
    let desc = SpawnExDesc {
        path_ptr: cpath.as_ptr() as u64,
        path_len: cpath.len() as u64,
        argv_ptr: cpath.as_ptr() as u64,
        argv_len: cpath.len() as u64,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: 0,
        stdout_h: 0,
        stderr_h: 0,
    };
    let child_pid = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::TaskSpawnEx as u64,
        &desc as *const SpawnExDesc as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_pid > 1);

    // Switch CPU 0 temporarily to child_mm + child_pt, map same `/lib/libxul.so` RO + fault private anon page
    let child_mm = {
        let sched = SCHEDULER.lock();
        let idx_c = sched
            .find_by_pid(Pid(child_pid as u32))
            .expect("child must be registered in SCHEDULER");
        sched.task(idx_c).unwrap().mm.as_ref().map(Arc::clone).unwrap()
    };
    // Switch current running task on CPU 0 temporarily via child task on CPU 0 or run on CPU 0:
    {
        let mut sched = SCHEDULER.lock();
        let idx_p = sched.current_task(0).unwrap();
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&child_mm));
    }
    child_mm.lock().pt.as_ref().unwrap().activate();
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoMapFile as u64,
            fd as u64,
            0,
            4 * 4096,
            (PROT_R | PROT_X) as u64,
            0x7100_0000_0000,
            0,
        ),
        0x7100_0000_0000
    );
    assert!(matches!(
        handle_user_page_fault::<MockArch, MockPlatform>(0x7100_0000_0000, 0x40_0000, false, false, false),
        UserFaultResolution::DemandMapped
    ));
    let child_anon = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0,
        4096,
        (PROT_R | PROT_W) as u64,
        0,
        0,
        0,
    );
    assert!(child_anon > 0);
    assert!(matches!(
        handle_user_page_fault::<MockArch, MockPlatform>(child_anon as u64, 0x40_0000, true, false, false),
        UserFaultResolution::DemandMapped
    ));

    let snap_both = demand_telemetry_snapshot();
    assert_eq!(snap_both.shared_ro_frames, 1);
    assert_eq!(snap_both.shared_ro_refcount, 2);

    // Restore parent on CPU 0 + pt_parent, exit & reap child (`reap_async_child_process`)
    {
        let mut sched = SCHEDULER.lock();
        let idx_p = sched.current_task(0).unwrap();
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&mm_parent));
    }
    pt_parent.activate();
    assert!(record_child_exit(child_pid as u32, 0));
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::TaskWait as u64,
            child_pid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );

    // CRITICAL INVARIANTS after child `reap_async_child_process` (`reclaim_and_drop`):
    // 1. Shared RO frame `shared_pa` is STILL alive (refcount == 1), NOT double-freed!
    // 2. Child's stack + private anon page WERE reclaimed (`free_frames() == free_start - 1`)!
    let snap_after_reap = demand_telemetry_snapshot();
    assert_eq!(snap_after_reap.shared_ro_frames, 1);
    assert_eq!(snap_after_reap.shared_ro_refcount, 1);
    assert_eq!(
        fa.free_frames(),
        free_start - 1,
        "child reap must free child's private frames WITHOUT freeing shared RO frame"
    );
    assert_eq!(pt_parent.translate(VirtAddr::new(0x7100_0000_0000)), Some(shared_pa));
    let ro_bytes = unsafe { core::slice::from_raw_parts((hhdm + shared_pa.as_u64()) as *const u8, 8) };
    assert_eq!(ro_bytes, b"LIBXULRO");

    // Parent unmaps last reference -> `shared_pa` is finally freed cleanly!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            0x7100_0000_0000,
            4 * 4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let snap_final = demand_telemetry_snapshot();
    assert_eq!(snap_final.shared_ro_frames, 0);
    assert_eq!(snap_final.shared_ro_refcount, 0);
    assert_eq!(fa.free_frames(), free_start);

    SCHEDULER
        .lock()
        .reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    clear_runtime_test_pointers();
}


#[test]
fn shared_vmo_survives_child_unmap_and_async_reap_until_last_owner() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);

    let ehdr_sz = core::mem::size_of::<RawEhdr>();
    let phdr_sz = core::mem::size_of::<RawPhdr>();
    let code_off = (ehdr_sz + phdr_sz) as u64;
    let mut child_data = vec![0u8; code_off as usize + 16];
    child_data[code_off as usize..code_off as usize + 4].copy_from_slice(&[0xC3; 4]);
    let child_phdr = RawPhdr {
        p_type: PT_LOAD,
        p_flags: 5,
        p_offset: code_off,
        p_vaddr: 0x0040_0000,
        p_paddr: 0,
        p_filesz: 16,
        p_memsz: 16,
        p_align: 0x1000,
    };
    let child_elf = build_raw_elf(ET_EXEC, EM_X86_64, 0x0040_0000, &[child_phdr], &child_data);

    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.mkdir(&mut plat.blk, "bin").unwrap();
    fs.write_file(&mut plat.blk, "bin/child", &child_elf, 0)
        .unwrap();

    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let mm_parent = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(2, 0b01, 0b10, false));
        sched.set_preemptive_mode(true);
        let pid_p = sched
            .spawn_task(100, 4, 0b01, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_p = sched.pick_next(0).unwrap();
        let mm = Arc::new(SpinLock::new(ProcessMm::new(pid_p.0, 0)));
        mm.lock().set_pt::<MockArch>(MockPt { id: 1 });
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&mm));
        mm
    };
    let pt_parent = MockPt { id: 1 };
    pt_parent.activate();

    let free_start = fa.free_frames();

    // 1. Parent creates 8 KiB VMO and maps it into `mm_parent` (`map_refcount = 1`)
    let vmo_cap = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoCreate as u64,
        8192,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(vmo_cap > 0);
    assert_eq!(fa.free_frames(), free_start - 2);

    let va_parent = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        vmo_cap as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(va_parent > 0);
    let pa0 = pt_parent
        .translate(VirtAddr::new(va_parent as u64))
        .expect("parent VMO page 0 mapped");
    unsafe {
        core::ptr::copy_nonoverlapping(b"GECKO_IPDL_SHMEM".as_ptr(), (hhdm + pa0.as_u64()) as *mut u8, 16);
    }

    // 2. Spawn async child (`child_pt`, `child_mm`)
    let cpath = b"/bin/child";
    let desc = SpawnExDesc {
        path_ptr: cpath.as_ptr() as u64,
        path_len: cpath.len() as u64,
        argv_ptr: cpath.as_ptr() as u64,
        argv_len: cpath.len() as u64,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: 0,
        stdout_h: 0,
        stderr_h: 0,
    };
    let child_pid = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::TaskSpawnEx as u64,
        &desc as *const SpawnExDesc as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_pid > 1);
    let child_mm = {
        let sched = SCHEDULER.lock();
        let idx_c = sched
            .find_by_pid(Pid(child_pid as u32))
            .expect("child runnable in SCHEDULER");
        sched.task(idx_c).unwrap().mm.as_ref().map(Arc::clone).unwrap()
    };

    // Switch CPU 0 to child's ProcessMm + child_pt; child maps the SAME VMO (`map_refcount = 2`)
    {
        let mut sched = SCHEDULER.lock();
        let idx_p = sched.current_task(0).unwrap();
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&child_mm));
    }
    child_mm.lock().pt.as_ref().unwrap().activate();

    let va_child = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        vmo_cap as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(va_child > 0);
    assert_eq!(MockPt::active().translate(VirtAddr::new(va_child as u64)), Some(pa0));

    // Subtest A: Child unmaps `va_child` -> VMO frames MUST NOT be freed while parent still holds mapping!
    let free_before_child_unmap = fa.free_frames();
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va_child as u64,
            8192,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        fa.free_frames(),
        free_before_child_unmap,
        "child VmoUnmap must NOT free VMO frames while parent still maps VMO"
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 1);

    // Subtest B: Child maps VMO again (`va_child_2`), then exits -> `reap_async_child_process`
    // MUST unmap `va_child_2` before `reclaim_and_drop` so the 2 VMO frames stay intact for parent!
    let va_child_2 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        vmo_cap as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(va_child_2 > 0);

    {
        let mut sched = SCHEDULER.lock();
        let idx_p = sched.current_task(0).unwrap();
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&mm_parent));
    }
    pt_parent.activate();
    assert!(record_child_exit(child_pid as u32, 0));
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::TaskWait as u64,
            child_pid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );

    assert_eq!(
        fa.free_frames(),
        free_start - 2,
        "child reap must reclaim child stack ONLY and keep shared VMO's 2 frames alive"
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 1);
    assert_eq!(pt_parent.translate(VirtAddr::new(va_parent as u64)), Some(pa0));
    let parent_bytes = unsafe { core::slice::from_raw_parts((hhdm + pa0.as_u64()) as *const u8, 16) };
    assert_eq!(parent_bytes, b"GECKO_IPDL_SHMEM");

    // 3. Last owner (parent) unmaps -> `map_refcount == 0` -> both frames freed cleanly!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va_parent as u64,
            8192,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 0);
    assert_eq!(fa.free_frames(), free_start);

    SCHEDULER
        .lock()
        .reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    clear_runtime_test_pointers();
}


#[test]
fn demand_aspace_remove_range_splits_prefix_suffix_middle_and_map_fixed() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<128>(96, 2048);

    // 1. Unit tests on DemandAddressSpace::remove_range with file-backed VMAs
    let mut aspace = DemandAddressSpace::new();
    let p = DEMAND_PAGE_SIZE;
    let base = 0x3000_0000u64;
    // 4-page file-backed VMA: [base, base + 4*p), file_offset = 0x2000, file_size = 3*p + 512, mem_size = 4*p
    aspace
        .add_vma(DemandVma::new_aligned(
            base,
            base + 4 * p,
            0x2000,
            3 * p + 512,
            4 * p,
            PROT_R,
            7,
        ))
        .unwrap();

    // Prefix cut [base, base + p) -> suffix [base + p, base + 4*p) with file_offset = 0x3000!
    assert_eq!(aspace.remove_range(base, base + p), 1);
    assert!(aspace.find_vma(base).is_none());
    let suffix = aspace.find_vma(base + p).expect("suffix VMA must survive");
    assert_eq!(suffix.start_va, base + p);
    assert_eq!(suffix.end_va, base + 4 * p);
    assert_eq!(suffix.file_offset, 0x2000 + p);
    assert_eq!(suffix.file_size, 2 * p + 512);
    assert_eq!(aspace.total_mapped_bytes, 3 * p);

    // Suffix cut [base + 3*p, base + 4*p) -> prefix [base + p, base + 3*p) remains!
    assert_eq!(aspace.remove_range(base + 3 * p, base + 4 * p), 1);
    assert!(aspace.find_vma(base + 3 * p).is_none());
    let prefix = aspace.find_vma(base + p).expect("prefix VMA must survive");
    assert_eq!(prefix.start_va, base + p);
    assert_eq!(prefix.end_va, base + 3 * p);
    assert_eq!(prefix.file_offset, 0x2000 + p);
    assert_eq!(prefix.file_size, 2 * p);
    assert_eq!(aspace.total_mapped_bytes, 2 * p);

    // Middle punch-hole on 4-page anonymous VMA
    let anon_base = 0x4000_0000u64;
    aspace
        .add_vma(DemandVma::new_anon(anon_base, anon_base + 4 * p, PROT_R | PROT_W))
        .unwrap();
    assert_eq!(aspace.remove_range(anon_base + p, anon_base + 2 * p), 1);
    assert!(aspace.find_vma(anon_base + p).is_none());
    let left = aspace.find_vma(anon_base).expect("left half must survive");
    assert_eq!((left.start_va, left.end_va), (anon_base, anon_base + p));
    let right = aspace
        .find_vma(anon_base + 2 * p)
        .expect("right half must survive");
    assert_eq!(
        (right.start_va, right.end_va),
        (anon_base + 2 * p, anon_base + 4 * p)
    );
    assert_eq!(aspace.total_mapped_bytes, 5 * p);

    // 2. Syscall integration: MmapAnon(5 pages) -> MAP_FIXED overwrite middle page -> VmoUnmap(page 3)
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        None,
    );
    let region = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0x2000_0000,
        5 * p,
        (PROT_R | PROT_W) as u64,
        0,
        0,
        0,
    );
    assert_eq!(region, 0x2000_0000);

    // MAP_FIXED partial overwrite on page 2 -> must preserve pages 0..2 and 3..5!
    let fixed = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0x2000_0000 + 2 * p,
        p,
        PROT_R as u64,
        0x10, // MAP_FIXED
        0,
        0,
    );
    assert_eq!(fixed, (0x2000_0000 + 2 * p) as isize);
    assert_eq!(
        test_find_demand_vma(0x2000_0000).unwrap().flags,
        PROT_R | PROT_W
    );
    assert_eq!(
        test_find_demand_vma(0x2000_0000 + 2 * p).unwrap().flags,
        PROT_R
    );
    assert_eq!(
        test_find_demand_vma(0x2000_0000 + 3 * p).unwrap().flags,
        PROT_R | PROT_W
    );

    // Partial munmap (`VmoUnmap`) on page 3 punches a hole without deleting page 4!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            0x2000_0000 + 3 * p,
            p,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert!(test_find_demand_vma(0x2000_0000 + 3 * p).is_none());
    assert_eq!(
        test_find_demand_vma(0x2000_0000 + 4 * p).unwrap().flags,
        PROT_R | PROT_W
    );

    clear_runtime_test_pointers();
}


#[test]
fn fs_get_cwd_accepts_path_max_4096_and_returns_erange_when_too_small() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<128>(96, 2048);
    let fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    // PATH_MAX (4096) buffer MUST succeed (not -EINVAL from MAX_CAP_PATH_LEN clamp)
    let mut big_buf = vec![0xAAu8; 4096];
    let n1 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsGetCwd as u64,
        big_buf.as_mut_ptr() as u64,
        big_buf.len() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(n1, 1);
    assert_eq!(&big_buf[..2], b"/\0");

    let work = b"work";
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsMkdir as u64,
            work.as_ptr() as u64,
            work.len() as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsChdir as u64,
            work.as_ptr() as u64,
            work.len() as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );

    // musl getcwd(buf, 4096) passes (buf, 4095)
    let n2 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsGetCwd as u64,
        big_buf.as_mut_ptr() as u64,
        4095,
        0,
        0,
        0,
        0,
    );
    assert_eq!(n2, 5);
    assert_eq!(&big_buf[..6], b"/work\0");

    // Buffer too small for "/work" (len 5) -> returns -ERANGE (-34)
    let mut tiny = [0u8; 4];
    let erange = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsGetCwd as u64,
        tiny.as_mut_ptr() as u64,
        tiny.len() as u64,
        0,
        0,
        0,
        0,
    );
    assert_eq!(erange, -34);

    // Zero size -> Errno::Inval
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsGetCwd as u64,
            tiny.as_mut_ptr() as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );

    clear_runtime_test_pointers();
}

#[test]
fn v8_4gib_prot_none_reservation_mprotect_subrange_split_coalesce_map_fixed_and_unmap() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut frame_alloc, mut plat) = setup_runtime::<128>(96, 2048);

    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut frame_alloc as *mut BitmapFrameAllocator) as usize,
        hhdm,
        None,
    );

    // 1. Reserve 4 GiB PROT_NONE cage at randomized hint 0x2abe_0000_0000 (0 physical frames used)
    let cage_base = 0x2abe_0000_0000u64;
    let cage_len = 0x1_0000_0000u64;
    let free_before = frame_alloc.free_frames();
    let res_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        cage_base,
        cage_len,
        0, // PROT_NONE
        0x22, // MAP_PRIVATE | MAP_ANONYMOUS
        u64::MAX,
        0,
    );
    assert_eq!(res_va, cage_base as isize);
    assert_eq!(frame_alloc.free_frames(), free_before);

    // Faulting inside PROT_NONE must reject cleanly, never mapping
    assert!(matches!(
        handle_user_page_fault::<MockArch, MockPlatform>(0x2abe_2b52_7000, 0x1fb6578, true, false, false),
        UserFaultResolution::Terminate { errno } if errno == Errno::Fault as isize
    ));
    assert!(
        MockArch::active_page_table()
            .translate(VirtAddr::new(0x2abe_2b52_7000))
            .is_none()
    );

    // 2. Commit 256 KiB V8 OLD_SPACE chunk [0x2abe_2b50_0000, 0x2abe_2b54_0000) via VmoProtect
    let chunk_va = 0x2abe_2b50_0000u64;
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoProtect as u64,
            chunk_va,
            0x4_0000,
            (PROT_R | PROT_W) as u64,
            1,
            0,
            0,
        ),
        0
    );

    // Fault across page boundary 0x2abe_2b52_6fff -> 0x2abe_2b52_7000 and verify strict zeroing
    for fault_va in [0x2abe_2b52_6000u64, 0x2abe_2b52_7000u64] {
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(fault_va, 0x1fb6578, true, false, false),
            UserFaultResolution::DemandMapped
        );
        let pa = MockArch::active_page_table()
            .translate(VirtAddr::new(fault_va))
            .unwrap();
        let slice = unsafe { core::slice::from_raw_parts((hhdm + pa.as_u64()) as *const u8, 4096) };
        assert!(slice.iter().all(|&b| b == 0), "demand page must be strictly zeroed");
        // Dirty the page to prove subsequent MAP_FIXED replacement yields fresh zeroed frame
        unsafe { core::ptr::write_bytes((hhdm + pa.as_u64()) as *mut u8, 0xA5, 4096) };
    }

    // 3. Adjacent VmoProtect commits must coalesce cleanly instead of fragmenting VMAs
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoProtect as u64,
            0x2abe_2b54_0000,
            0x2_0000,
            (PROT_R | PROT_W) as u64,
            1,
            0,
            0,
        ),
        0
    );
    let coalesced = test_find_demand_vma(0x2abe_2b52_7000).unwrap();
    assert_eq!(coalesced.start_va, chunk_va);
    assert_eq!(coalesced.end_va, 0x2abe_2b56_0000);

    // 4. MAP_FIXED inside the committed chunk replaces dirty page with a fresh zeroed demand page
    let fixed_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0x2abe_2b52_7000,
        4096,
        (PROT_R | PROT_W) as u64,
        0x32, // MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED
        u64::MAX,
        0,
    );
    assert_eq!(fixed_va, 0x2abe_2b52_7000isize);
    assert!(
        MockArch::active_page_table()
            .translate(VirtAddr::new(0x2abe_2b52_7000))
            .is_none()
    );
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(0x2abe_2b52_7000, 0x1fb6578, true, false, false),
        UserFaultResolution::DemandMapped
    );
    let pa_new = MockArch::active_page_table()
        .translate(VirtAddr::new(0x2abe_2b52_7000))
        .unwrap();
    let slice_new = unsafe { core::slice::from_raw_parts((hhdm + pa_new.as_u64()) as *const u8, 4096) };
    assert!(slice_new.iter().all(|&b| b == 0), "MAP_FIXED replacement must refault zeroes");

    // 5. Unmap the entire 4 GiB sparse cage cleanly (must complete fast via resident_pages_in_range and leak 0 frames)
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            cage_base,
            cage_len,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(frame_alloc.free_frames(), free_before);
    assert!(test_find_demand_vma(0x2abe_2b52_7000).is_none());

    // 6. Re-reserve at same hint cleanly after unmap
    let rereserved = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        cage_base,
        cage_len,
        0,
        0x22,
        u64::MAX,
        0,
    );
    assert_eq!(rereserved, cage_base as isize);

    clear_runtime_test_pointers();
}

#[test]
fn partial_vmo_unmap_preserves_surviving_vmo_slice_and_refcount() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut frame_alloc, mut plat) = setup_runtime::<128>(96, 2048);

    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut frame_alloc as *mut BitmapFrameAllocator) as usize,
        hhdm,
        None,
    );

    let free_start = frame_alloc.free_frames();
    let vmo = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoCreate as u64,
        3 * 4096,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(vmo > 0);
    let va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        vmo as u64,
        0,
        0,
        0,
        0,
        0,
    ) as u64;
    assert_eq!(frame_alloc.free_frames(), free_start - 3);

    // Punch a hole in the middle page (page 1): surviving prefix (page 0) and suffix (page 2) remain mapped and VMO stays alive!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va + 4096,
            4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert!(MockArch::active_page_table().translate(VirtAddr::new(va)).is_some());
    assert!(MockArch::active_page_table().translate(VirtAddr::new(va + 4096)).is_none());
    assert!(MockArch::active_page_table().translate(VirtAddr::new(va + 8192)).is_some());
    // Backing frames must NOT be freed while surviving slices hold references
    assert_eq!(frame_alloc.free_frames(), free_start - 3);

    // Unmap prefix and suffix: now last mapping slice drops -> all 3 VMO frames reclaimed!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va,
            4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(frame_alloc.free_frames(), free_start - 3);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va + 8192,
            4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(frame_alloc.free_frames(), free_start);

    clear_runtime_test_pointers();
}

#[test]
fn concurrent_sibling_demand_fault_handles_already_mapped_without_efault() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, _plat) = setup_runtime::<160>(128, 2048);

    struct RaceBlk {
        inner: MemBlk,
        inject_pt_id: u64,
        inject_va: u64,
        inject_pa: PhysAddr,
        arm_inject: std::sync::atomic::AtomicBool,
    }
    impl BlockDevice for RaceBlk {
        fn sector_size(&self) -> u32 { self.inner.sector_size() }
        fn sector_count(&self) -> u64 { self.inner.sector_count() }
        fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
            self.inner.read_sector(lba, buf)?;
            if self.arm_inject.swap(false, Ordering::AcqRel) {
                let mut pts = MOCK_PTS.lock();
                let tbl = pts.entry(self.inject_pt_id).or_default();
                if !tbl.iter().any(|(v, _, _)| *v == self.inject_va) {
                    tbl.push((
                        self.inject_va,
                        self.inject_pa,
                        DemandVma::new_anon(0, 4096, PROT_R).to_page_flags(),
                    ));
                }
            }
            Ok(())
        }
        fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
            self.inner.write_sector(lba, buf)
        }
    }
    struct RacePlat {
        blk: RaceBlk,
    }
    impl PlatformDevices for RacePlat {
        type Info = MockInfo;
        type BootBlock = RaceBlk;
        fn init(_boot_info: &BootInfo) -> Self { unreachable!() }
        fn write_console(&mut self, _s: &str) {}
        fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> { Some(&mut self.blk) }
    }

    let mut blk = MemBlk::new(2048);
    let mut fs = DinoFs::format(&mut blk, 2).unwrap();
    let mut lib_bytes = vec![0x90u8; 4 * 4096];
    lib_bytes[..8].copy_from_slice(b"LIBCMAP!");
    fs.mkdir(&mut blk, "lib").unwrap();
    fs.write_file(&mut blk, "lib/libc.so", &lib_bytes, 0).unwrap();

    let pre_pa = fa.alloc_frame().unwrap();
    let mut rplat = RacePlat {
        blk: RaceBlk {
            inner: blk,
            inject_pt_id: 1,
            inject_va: 0x7100_0000_0000,
            inject_pa: pre_pa,
            arm_inject: std::sync::atomic::AtomicBool::new(false),
        },
    };
    configure_runtime_for_test(
        (&mut rplat as *mut RacePlat) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let pt = MockPt { id: 1 };
    let mm = Arc::new(SpinLock::new(ProcessMm::new(1, 0)));
    mm.lock().set_pt::<MockArch>(pt);
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        let _ = sched.spawn_task(100, 4, 1, KernelSchedCtx::empty_const()).unwrap();
        let idx = sched.pick_next(0).unwrap();
        sched.task_mut(idx).unwrap().mm = Some(Arc::clone(&mm));
    }
    pt.activate();

    let lib_path = b"/lib/libc.so";
    let fd = kernel_trap_and_syscall_entry::<MockArch, RacePlat>(
        SyscallNr::FsOpen as u64,
        lib_path.as_ptr() as u64,
        lib_path.len() as u64,
        1,
        0,
        0,
        0,
    );
    assert!(fd > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, RacePlat>(
            SyscallNr::VmoMapFile as u64,
            fd as u64,
            0,
            4 * 4096,
            (PROT_R | PROT_X) as u64,
            0x7100_0000_0000,
            0,
        ),
        0x7100_0000_0000
    );

    // Arm sibling-thread mid-fault race: while SYSCALL_STATE is dropped reading lib/libc.so,
    // MockPt maps 0x7100_0000_0000. Must return DemandMapped (never Terminate(-12))!
    let free_before = fa.free_frames();
    rplat.blk.arm_inject.store(true, Ordering::Release);
    let res = handle_user_page_fault::<MockArch, RacePlat>(
        0x7100_0000_0238,
        0x7100_0000_0238,
        false,
        true,
        false,
    );
    assert_eq!(res, UserFaultResolution::DemandMapped);
    assert_eq!(
        fa.free_frames(),
        free_before,
        "already-mapped race resolution must NOT leak or double-allocate frames"
    );

    // Concurrent multi-thread demand faults on the same unmapped VMO page 1 and anon page
    // must all succeed cleanly with DemandMapped and allocate exactly 1 frame per page.
    let anon_va = kernel_trap_and_syscall_entry::<MockArch, RacePlat>(
        SyscallNr::MmapAnon as u64,
        0,
        4096,
        (PROT_R | PROT_W) as u64,
        0,
        0,
        0,
    ) as u64;
    let free_before_par = fa.free_frames();
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                barrier.wait();
                let r1 = handle_user_page_fault::<MockArch, RacePlat>(
                    0x7100_0000_1238,
                    0x7100_0000_1238,
                    false,
                    true,
                    false,
                );
                let r2 = handle_user_page_fault::<MockArch, RacePlat>(
                    anon_va + 0x10,
                    0x7100_0000_1238,
                    true,
                    false,
                    false,
                );
                assert_eq!(r1, UserFaultResolution::DemandMapped);
                assert_eq!(r2, UserFaultResolution::DemandMapped);
            });
        }
    });
    assert_eq!(fa.free_frames(), free_before_par - 2);

    SCHEDULER
        .lock()
        .reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    clear_runtime_test_pointers();
}

#[test]
fn debug_write_rejects_unmapped_and_invalid_user_ptrs_without_faulting() {
    struct MockHhdmArch;
    impl Arch for MockHhdmArch {
        const NAME: &'static str = "aarch64";
        const PAGE_SIZE: usize = 4096;
        const CACHE_LINE: usize = 64;
        const HHDM_OFFSET: u64 = 1;
        const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;
        type PageTable = MockPt;
        type Context = MockCtx;

        fn early_init() {}
        fn vm_regions() -> VmRegions {
            MockArch::vm_regions()
        }
        fn active_page_table() -> Self::PageTable {
            MockPt::active()
        }
        fn clear_lower_half(_pt: &mut Self::PageTable) {}
        fn init_traps_and_timer(tick_hz: u32) -> TimerInfo {
            MockArch::init_traps_and_timer(tick_hz)
        }
        fn init_syscalls(_handler: SyscallHandler) {}
        unsafe fn enter_userspace(_entry_va: u64, _user_sp: u64) -> isize {
            0
        }
        fn exit_userspace(exit_code: isize) -> ! {
            MockArch::exit_userspace(exit_code)
        }
        fn timer_ticks() -> u64 {
            1
        }
        fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig {
            MockArch::allocate_msi(target, vector)
        }
        unsafe fn switch_context(_old: *mut Self::Context, _new: *const Self::Context) {}
        fn cpu_id() -> CpuId {
            CpuId(0)
        }
        fn disable_irqs() {}
        fn enable_irqs() {}
        fn halt_once() {}
        fn halt_loop() -> ! {
            MockArch::halt_loop()
        }
        fn spin_hint() {}
    }

    let _guard = TEST_LOCK.lock();
    let (_arena, _hhdm, mut fa, _plat) = setup_runtime::<64>(32, 4096);

    // Unmapped demand-paged VA (reproducing EL1 abort FAR=0x4b830a) must return -EFAULT cleanly.
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockHhdmArch, MockPlatform>(
            SyscallNr::DebugWrite as u64,
            0x4b830a,
            5,
            0,
            0,
            0,
            0,
        ),
        Errno::Fault as isize
    );

    // Low <4096 pointer must return -EFAULT without touching address 0x100.
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockHhdmArch, MockPlatform>(
            SyscallNr::DebugWrite as u64,
            0x100,
            5,
            0,
            0,
            0,
            0,
        ),
        Errno::Fault as isize
    );

    // Null pointer must return -EINVAL; zero length returns 0.
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockHhdmArch, MockPlatform>(
            SyscallNr::DebugWrite as u64,
            0,
            5,
            0,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockHhdmArch, MockPlatform>(
            SyscallNr::DebugWrite as u64,
            0x4b830a,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );

    // When 0x4b8000..0x4ba000 is validly mapped, copy_from_user_safe copies through HHDM and succeeds,
    // while oversize len (>4096) returns -EINVAL.
    let mut user_page = [0u8; 4096];
    user_page[0x30a..0x30f].copy_from_slice(b"hello");
    let mut pt = MockPt::active();
    let backing_pa = PhysAddr::new((user_page.as_ptr() as u64).wrapping_sub(MockHhdmArch::HHDM_OFFSET));
    let flags = PageFlags {
        readable: true,
        writable: false,
        executable: false,
        user: true,
        global: false,
        mem_type: kernel_hal::MemoryType::NormalWriteBack,
    };
    pt.map(VirtAddr::new(0x4b8000), backing_pa, flags, PageSize::Base, &mut fa)
        .unwrap();
    pt.map(VirtAddr::new(0x4b9000), backing_pa, flags, PageSize::Base, &mut fa)
        .unwrap();
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockHhdmArch, MockPlatform>(
            SyscallNr::DebugWrite as u64,
            0x4b830a,
            5,
            0,
            0,
            0,
            0,
        ),
        5
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockHhdmArch, MockPlatform>(
            SyscallNr::DebugWrite as u64,
            0x4b8000,
            4097,
            0,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );

    clear_runtime_test_pointers();
}

#[test]
fn test_locked_frame_allocator_concurrent_smp_uniqueness() {
    use kernel_core::mm::frame::LockedFrameAllocator;
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    let arena = vec![0u8; 520 * 4096].into_boxed_slice();
    let hhdm = ((arena.as_ptr() as u64) + 4095) & !4095;
    let regions = [MemoryRegion {
        base: 4096,
        len: 512 * 4096,
        kind: MemoryKind::Usable,
        _pad: 0,
    }];
    let alloc = unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() };
    let initial_free = alloc.free_frames();
    assert!(initial_free >= 256);

    let live_frames: Mutex<BTreeSet<u64>> = Mutex::new(BTreeSet::new());
    let dup_detected = core::sync::atomic::AtomicBool::new(false);

    std::thread::scope(|s| {
        for tid in 0u8..4 {
            let alloc_ref = &alloc;
            let live_ref = &live_frames;
            let dup_ref = &dup_detected;
            s.spawn(move || {
                let mut lfa = LockedFrameAllocator(alloc_ref);
                let mut mine = Vec::with_capacity(8);
                for iter in 0u8..200 {
                    for _ in 0..8 {
                        if let Some(pa) = lfa.alloc_frame() {
                            if !live_ref.lock().unwrap().insert(pa.as_u64()) {
                                dup_ref.store(true, Ordering::Release);
                            }
                            let ptr = (hhdm + pa.as_u64()) as *mut u8;
                            unsafe {
                                core::ptr::write_bytes(ptr, tid ^ iter ^ 0xA5, 4096);
                            }
                            mine.push(pa);
                        }
                    }
                    std::thread::yield_now();
                    for pa in mine.drain(..) {
                        let ptr = (hhdm + pa.as_u64()) as *const u8;
                        let expected = tid ^ iter ^ 0xA5;
                        unsafe {
                            assert_eq!(*ptr, expected, "concurrent frame overwrite detected");
                            assert_eq!(*ptr.add(4095), expected);
                        }
                        assert!(live_ref.lock().unwrap().remove(&pa.as_u64()));
                        lfa.dealloc_frame(pa);
                    }
                }
            });
        }
    });

    assert!(
        !dup_detected.load(Ordering::Acquire),
        "LockedFrameAllocator must never double-allocate a live PhysAddr under SMP contention"
    );
    assert!(live_frames.lock().unwrap().is_empty());
    assert_eq!(alloc.free_frames(), initial_free);
}

#[test]
fn test_user_fault_task_mm_revalidates_and_file_map_stays_lazy() {
    use kernel_core::demand_elf::PageBacking;
    use runtime_abi::syscall::FS_OPEN_READ;

    let _guard = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<128>(64, 4096);
    let big_file = vec![0x7Cu8; 8192];
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.write_file(&mut plat.blk, "lazy_map.bin", &big_file, 0)
        .unwrap();
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let pt = MockPt { id: 1 };
    let mm = Arc::new(SpinLock::new(ProcessMm::new(1, 0)));
    mm.lock().set_pt::<MockArch>(pt);
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        let _ = sched
            .spawn_task(100, 4, 1, KernelSchedCtx::empty_const())
            .unwrap();
        let idx = sched.pick_next(0).unwrap();
        sched.task_mut(idx).unwrap().mm = Some(Arc::clone(&mm));
    }
    pt.activate();

    // A) Multi-page VmoMapFile with hint_va == 0 must NOT prematurely mark va_base Resident.
    let path = b"/lazy_map.bin";
    let fd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd > 0);
    let mapped_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd as u64,
        0,
        8192,
        PROT_R as u64,
        0,
        0,
    );
    assert!(mapped_va > 0);
    let va_u64 = mapped_va as u64;
    assert_eq!(
        mm.lock().demand_aspace.page_backing(va_u64),
        None,
        "multi-page hint_va==0 VmoMapFile must remain unmapped/non-Resident before fault"
    );
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(va_u64, 0x4000, false, false, false),
        UserFaultResolution::DemandMapped
    );
    assert_eq!(
        mm.lock().demand_aspace.page_backing(va_u64),
        Some(PageBacking::Resident)
    );

    // B) Unmapping a page removes VMA cleanly; faulting it afterwards must NOT resurrect mapping.
    let anon_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0,
        8192,
        (PROT_R | PROT_W) as u64,
        0,
        0,
        0,
    ) as u64;
    assert!(anon_va >= 0x1000_0000);
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(anon_va, 0x4000, true, false, false),
        UserFaultResolution::DemandMapped
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            anon_va + 4096,
            4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(anon_va + 4096, 0x4000, true, false, false),
        UserFaultResolution::Terminate {
            errno: Errno::Fault as isize,
        }
    );
    assert_eq!(mm.lock().demand_aspace.page_backing(anon_va + 4096), None);

    // C) Simulate stale RO PTE on an already-mapped page after VmoProtect upgrades VMA to RW.
    let ro_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0,
        4096,
        PROT_R as u64,
        0,
        0,
        0,
    ) as u64;
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(ro_va, 0x4000, false, false, false),
        UserFaultResolution::DemandMapped
    );
    assert!(!mock_pt_flags(ro_va).unwrap().writable);
    assert!(
        mm.lock()
            .demand_aspace
            .protect_range(ro_va, ro_va + 4096, PROT_R | PROT_W)
            .is_ok()
    );
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(ro_va, 0x4000, true, false, true),
        UserFaultResolution::DemandMapped
    );
    assert!(
        mock_pt_flags(ro_va).unwrap().writable,
        "present write fault under upgraded VMA must synchronize hardware PTE writable flag"
    );

    clear_runtime_test_pointers();
}

#[test]
fn test_prefault_syscall_args_socket_recvmsg_iov_and_fs_ioctl() {
    use kernel_core::boot::prefault_syscall_args;
    use runtime_abi::syscall::SocketMsgDesc;

    struct MockHhdmArch;
    impl Arch for MockHhdmArch {
        const NAME: &'static str = "aarch64";
        const PAGE_SIZE: usize = 4096;
        const CACHE_LINE: usize = 64;
        const HHDM_OFFSET: u64 = 1;
        const KERNEL_BASE: u64 = 0xFFFF_8000_0000_0000;
        type PageTable = MockPt;
        type Context = MockCtx;

        fn early_init() {}
        fn vm_regions() -> VmRegions {
            MockArch::vm_regions()
        }
        fn active_page_table() -> Self::PageTable {
            MockPt::active()
        }
        fn clear_lower_half(_pt: &mut Self::PageTable) {}
        fn init_traps_and_timer(tick_hz: u32) -> TimerInfo {
            MockArch::init_traps_and_timer(tick_hz)
        }
        fn init_syscalls(_handler: SyscallHandler) {}
        unsafe fn enter_userspace(_entry_va: u64, _user_sp: u64) -> isize {
            0
        }
        fn exit_userspace(exit_code: isize) -> ! {
            MockArch::exit_userspace(exit_code)
        }
        fn timer_ticks() -> u64 {
            1
        }
        fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig {
            MockArch::allocate_msi(target, vector)
        }
        unsafe fn switch_context(_old: *mut Self::Context, _new: *const Self::Context) {}
        fn cpu_id() -> CpuId {
            CpuId(0)
        }
        fn disable_irqs() {}
        fn enable_irqs() {}
        fn halt_once() {}
        fn halt_loop() -> ! {
            MockArch::halt_loop()
        }
        fn spin_hint() {}
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TestIoVec {
        base: u64,
        len: usize,
    }

    let _guard = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<128>(32, 4096);
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        None,
    );

    let iov_buf_va = 0x2425_55000u64;
    let rights_va = 0x2425_60000u64;
    let ioctl_va = 0x2425_70000u64;
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockHhdmArch, MockPlatform>(
            SyscallNr::MmapAnon as u64,
            iov_buf_va,
            8192,
            (PROT_R | PROT_W) as u64,
            0x32,
            u64::MAX,
            0,
        ),
        iov_buf_va as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockHhdmArch, MockPlatform>(
            SyscallNr::MmapAnon as u64,
            rights_va,
            4096,
            (PROT_R | PROT_W) as u64,
            0x32,
            u64::MAX,
            0,
        ),
        rights_va as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockHhdmArch, MockPlatform>(
            SyscallNr::MmapAnon as u64,
            ioctl_va,
            4096,
            (PROT_R | PROT_W) as u64,
            0x32,
            u64::MAX,
            0,
        ),
        ioctl_va as isize
    );

    let mut pt = MockPt::active();
    assert!(pt.translate(VirtAddr::new(iov_buf_va)).is_none());
    assert!(pt.translate(VirtAddr::new(iov_buf_va + 4096)).is_none());
    assert!(pt.translate(VirtAddr::new(rights_va)).is_none());
    assert!(pt.translate(VirtAddr::new(ioctl_va)).is_none());

    let mut msg_arena = vec![0u8; 8192];
    let mut iov_arena = vec![0u8; 8192];
    let msg_va = (msg_arena.as_mut_ptr() as u64 + 4095) & !4095;
    let iov_va = (iov_arena.as_mut_ptr() as u64 + 4095) & !4095;
    let iov = TestIoVec {
        base: iov_buf_va,
        len: 8192,
    };
    unsafe {
        core::ptr::write_unaligned(iov_va as *mut TestIoVec, iov);
        core::ptr::write_unaligned(
            msg_va as *mut SocketMsgDesc,
            SocketMsgDesc {
                iov_ptr: iov_va,
                iov_count: 1,
                rights_caps_ptr: rights_va,
                rights_count: 1,
                flags: 0,
                _pad: 0,
            },
        );
    }
    let flags = PageFlags {
        readable: true,
        writable: true,
        executable: false,
        user: true,
        global: false,
        mem_type: kernel_hal::MemoryType::NormalWriteBack,
    };
    pt.map(
        VirtAddr::new(msg_va),
        PhysAddr::new(msg_va),
        flags,
        PageSize::Base,
        &mut fa,
    )
    .unwrap();
    pt.map(
        VirtAddr::new(iov_va),
        PhysAddr::new(iov_va),
        flags,
        PageSize::Base,
        &mut fa,
    )
    .unwrap();

    assert!(prefault_syscall_args::<MockHhdmArch, MockPlatform>(
        SyscallNr::SocketRecvMsg as u64,
        0,
        msg_va,
        0,
        0,
        0,
        0,
    ));
    assert!(pt.translate(VirtAddr::new(iov_buf_va)).is_some());
    assert!(pt.translate(VirtAddr::new(iov_buf_va + 4096)).is_some());
    assert!(pt.translate(VirtAddr::new(rights_va)).is_some());

    // FsIoctl cleanly prefaults pointer args >= 4096 and ignores small integer args (e.g. TCFLSH=2).
    assert!(prefault_syscall_args::<MockHhdmArch, MockPlatform>(
        SyscallNr::FsIoctl as u64,
        0,
        0,
        2,
        0,
        0,
        0,
    ));
    assert!(prefault_syscall_args::<MockHhdmArch, MockPlatform>(
        SyscallNr::FsIoctl as u64,
        0,
        0,
        ioctl_va,
        0,
        0,
        0,
    ));
    assert!(pt.translate(VirtAddr::new(ioctl_va)).is_some());

    // Invalid/unmapped iov.base must return Errno::Fault (-14) cleanly without EL1 abort.
    unsafe {
        core::ptr::write_unaligned(
            iov_va as *mut TestIoVec,
            TestIoVec {
                base: 0x2499_00000,
                len: 4096,
            },
        );
    }
    assert!(!prefault_syscall_args::<MockHhdmArch, MockPlatform>(
        SyscallNr::SocketRecvMsg as u64,
        0,
        msg_va,
        0,
        0,
        0,
        0,
    ));
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockHhdmArch, MockPlatform>(
            SyscallNr::SocketRecvMsg as u64,
            0,
            msg_va,
            0,
            0,
            0,
            0,
        ),
        Errno::Fault as isize
    );

    clear_runtime_test_pointers();
}

#[test]
fn test_process_mm_vma_ops_ring_and_prot_none_upgrade() {
    let _g = TEST_LOCK.lock();
    let (_arena, _hhdm, _fa, _plat) = setup_runtime::<64>(91, 4096);

    let mm = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        let pid = sched
            .spawn_task(128, 10, 1, KernelSchedCtx::empty_const())
            .expect("spawn task");
        let idx = sched.pick_next(0).expect("pick task");
        let mm = Arc::new(SpinLock::new(ProcessMm::new(pid.0, 0x91000)));
        sched.task_mut(idx).unwrap().mm = Some(Arc::clone(&mm));
        mm
    };

    // 1. Reserve PROT_NONE region (simulating musl meta_area), then mprotect a subrange RW.
    let base_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0,
        16384,
        0, // PROT_NONE
        0x22,
        0,
        0,
    );
    assert!(base_va > 0);
    let base_u64 = base_va as u64;
    {
        let mm_g = mm.lock();
        let vma = mm_g.demand_aspace.find_vma(base_u64).unwrap();
        assert_eq!(vma.flags, 0);
    }

    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoProtect as u64,
            base_u64 + 4096,
            4096,
            (PROT_R | PROT_W) as u64,
            1,
            0,
            0,
        ),
        0
    );
    {
        let mm_g = mm.lock();
        assert_eq!(mm_g.demand_aspace.find_vma(base_u64).unwrap().flags, 0);
        assert_eq!(
            mm_g.demand_aspace.find_vma(base_u64 + 4096).unwrap().flags,
            PROT_R | PROT_W
        );
        assert_eq!(mm_g.demand_aspace.find_vma(base_u64 + 8192).unwrap().flags, 0);
    }

    // 2. Unmap tail and perform >16 total ops to verify 16-entry ring wraparound & ordering.
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            base_u64 + 8192,
            8192,
            0,
            0,
            0,
            0,
        ),
        0
    );
    for i in 0..18u64 {
        let addr = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::MmapAnon as u64,
            0,
            4096,
            (PROT_R | PROT_W) as u64,
            0x22,
            0,
            0,
        );
        assert!(addr > 0, "mmap {} failed", i);
    }

    let (ops, len) = mm.lock().snapshot_vma_ops();
    assert_eq!(len, VMA_OP_RING_LEN);
    assert!(ops.iter().all(|&(op, _, _, _, _)| op == VMA_OP_MMAP));

    // Also verify early ops recorded mmap/mprotect/munmap when ring has not wrapped.
    let mut ring_mm = ProcessMm::new(92, 0x92000);
    ring_mm.record_vma_op(VMA_OP_MMAP, 7, 0x101a_2000, 0x4000, 0);
    ring_mm.record_vma_op(VMA_OP_MPROTECT, 7, 0x101a_2000, 0x1000, PROT_R | PROT_W);
    ring_mm.record_vma_op(VMA_OP_MUNMAP, 7, 0x101a_5000, 0x1000, 0);
    let (short_ops, short_len) = ring_mm.snapshot_vma_ops();
    assert_eq!(short_len, 3);
    assert_eq!(short_ops[0], (VMA_OP_MMAP, 7, 0x101a_2000, 0x4000, 0));
    assert_eq!(short_ops[1], (VMA_OP_MPROTECT, 7, 0x101a_2000, 0x1000, PROT_R | PROT_W));
    assert_eq!(short_ops[2], (VMA_OP_MUNMAP, 7, 0x101a_5000, 0x1000, 0));

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    }
    clear_runtime_test_pointers();
}


#[test]
fn fault_handler_register_never_leaks_across_process_mm() {
    let _g = TEST_LOCK.lock();
    let (_arena, _hhdm, _fa, _plat) = setup_runtime::<64>(95, 4096);

    // First set global st.fault_handler as a legacy unscheduled caller (no ProcessMm)
    // to prove Process B (which has its own ProcessMm) NEVER inherits st.fault_handler.
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    }
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FaultHandlerRegister as u64,
            0x777_0000,
            0x778_0000,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        kernel_core::state::active_fault_handler().unwrap().handler_va,
        0x777_0000
    );

    let (idx_a, tid_a, mm_a, idx_b, tid_b) = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        let pid_a = sched
            .spawn_task(100, 4, 1, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_a = sched.pick_next(0).unwrap();
        let tid_a = sched.task(idx_a).unwrap().tid;
        let mm_a = Arc::new(SpinLock::new(ProcessMm::new(pid_a.0, 0xA1000)));
        sched.task_mut(idx_a).unwrap().mm = Some(Arc::clone(&mm_a));

        let pid_b = sched
            .spawn_task(200, 4, 1, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_b = (0..16)
            .find(|&i| sched.task(i).is_some_and(|t| t.pid == pid_b))
            .unwrap();
        let tid_b = sched.task(idx_b).unwrap().tid;
        let mm_b = Arc::new(SpinLock::new(ProcessMm::new(pid_b.0, 0xB1000)));
        sched.task_mut(idx_b).unwrap().mm = Some(mm_b);
        (idx_a, tid_a, mm_a, idx_b, tid_b)
    };

    // Process A (with ProcessMm) registers its own fault handler -> must NOT overwrite global st.fault_handler.
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FaultHandlerRegister as u64,
            0x30d_6d9c,
            0x3a2_6000,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        kernel_core::state::active_fault_handler().unwrap().handler_va,
        0x777_0000
    );
    assert_eq!(mm_a.lock().fault_handler.unwrap().handler_va, 0x30d_6d9c);

    // Switch CPU 0 to Process B (which never called FaultHandlerRegister).
    {
        let mut sched = SCHEDULER.lock();
        sched.block_on_ipc(tid_a, 1).unwrap();
        assert_eq!(sched.pick_next(0), Some(idx_b));
    }

    // Even with global st.fault_handler == 0x777_0000, Process B (own ProcessMm, fault_handler=None)
    // must Terminate cleanly, NEVER jumping to 0x777_0000 or 0x30d_6d9c.
    let res_b = handle_user_page_fault::<MockArch, MockPlatform>(0x8, 0x8, false, true, false);
    assert_eq!(
        res_b,
        UserFaultResolution::Terminate {
            errno: Errno::Fault as isize
        }
    );

    // Switch back to Process A: Process A still hits its own Trampoline.
    {
        let mut sched = SCHEDULER.lock();
        assert_eq!(sched.wake_ipc_waiters(1, 1), 1);
        sched.block_on_ipc(tid_b, 2).unwrap();
        assert_eq!(sched.pick_next(0), Some(idx_a));
    }
    let res_a = handle_user_page_fault::<MockArch, MockPlatform>(0x8, 0x8, false, true, false);
    assert_eq!(
        res_a,
        UserFaultResolution::Trampoline {
            handler_va: 0x30d_6d9c,
            alt_stack_top: 0x3a2_6000,
        }
    );

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    }
    clear_runtime_test_pointers();
}


#[test]
fn file_backed_short_read_does_not_map_zero_page() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);

    let mut payload = vec![0u8; 2 * 4096];
    payload[..4096].fill(0xAA);
    payload[4096..].fill(0xBB);
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.write_file(&mut plat.blk, "short.so", &payload, 0).unwrap();
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let path = b"/short.so";
    let fd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd > 0);
    let va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd as u64,
        0,
        2 * 4096,
        (PROT_R | PROT_X) as u64,
        0,
        0,
    );
    assert!(va > 0);

    // Truncate backing file on disk so offset 4096 yields short read (`Ok(0)` < 4096).
    let trunc_fd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_WRITE | FS_OPEN_TRUNC,
        0,
        0,
        0,
    );
    assert!(trunc_fd > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            trunc_fd as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );

    let res = handle_user_page_fault::<MockArch, MockPlatform>(
        va as u64 + 4096,
        va as u64 + 4096,
        false,
        true,
        false,
    );
    assert_eq!(
        res,
        UserFaultResolution::Terminate {
            errno: Errno::Fault as isize,
        },
        "short/zero file read must fail instead of mapping a zeroed R-X page"
    );
    assert!(
        MockPt::active().translate(VirtAddr::new(va as u64 + 4096)).is_none(),
        "zero-substituted page must never be mapped into user PT"
    );
    clear_runtime_test_pointers();
}

#[test]
fn vmo_protect_prot_w_cows_shared_ro_page_without_mutating_sibling() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);

    let mut payload = vec![0u8; 2 * 4096];
    for p in 0..2 {
        payload[p * 4096..p * 4096 + 4096].fill((0x30 + p) as u8);
    }
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.write_file(&mut plat.blk, "cow_ro.so", &payload, 0).unwrap();
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let (idx_a, tid_a, mm_a, idx_b, tid_b, _mm_b) = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        let pid_a = sched
            .spawn_task(100, 4, 1, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_a = sched.pick_next(0).unwrap();
        let tid_a = sched.task(idx_a).unwrap().tid;
        let pt_a = MockArch::active_page_table()
            .clone_kernel_half(&mut fa)
            .unwrap();
        let mut mm_a_val = ProcessMm::new(pid_a.0, 0xA2000);
        mm_a_val.set_pt::<MockArch>(pt_a);
        let mm_a = Arc::new(SpinLock::new(mm_a_val));
        sched.task_mut(idx_a).unwrap().mm = Some(Arc::clone(&mm_a));

        let pid_b = sched
            .spawn_task(200, 4, 1, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_b = (0..16)
            .find(|&i| sched.task(i).is_some_and(|t| t.pid == pid_b))
            .unwrap();
        let tid_b = sched.task(idx_b).unwrap().tid;
        let pt_b = MockArch::active_page_table()
            .clone_kernel_half(&mut fa)
            .unwrap();
        let mut mm_b_val = ProcessMm::new(pid_b.0, 0xB2000);
        mm_b_val.set_pt::<MockArch>(pt_b);
        let mm_b = Arc::new(SpinLock::new(mm_b_val));
        sched.task_mut(idx_b).unwrap().mm = Some(Arc::clone(&mm_b));
        (idx_a, tid_a, mm_a, idx_b, tid_b, mm_b)
    };

    let path = b"/cow_ro.so";
    mm_a.lock().pt.as_ref().unwrap().activate();
    let fd_a = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd_a > 0);
    let va_a = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd_a as u64,
        0,
        2 * 4096,
        (PROT_R | PROT_X) as u64,
        0,
        0,
    );
    assert!(va_a > 0);
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(
            va_a as u64 + 4096,
            va_a as u64 + 4096,
            false,
            true,
            false,
        ),
        UserFaultResolution::DemandMapped
    );
    let pa_a_before = MockPt::active().translate(VirtAddr::new(va_a as u64 + 4096)).unwrap();

    // Switch to Process B and map+fault the same offset -> must share `pa_a_before`.
    {
        let mut sched = SCHEDULER.lock();
        sched.block_on_ipc(tid_a, 10).unwrap();
        assert_eq!(sched.pick_next(0), Some(idx_b));
    }
    _mm_b.lock().pt.as_ref().unwrap().activate();
    let fd_b = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd_b > 0);
    let va_b = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd_b as u64,
        0,
        2 * 4096,
        (PROT_R | PROT_X) as u64,
        0,
        0,
    );
    assert!(va_b > 0);
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(
            va_b as u64 + 4096,
            va_b as u64 + 4096,
            false,
            true,
            false,
        ),
        UserFaultResolution::DemandMapped
    );
    let pa_b = MockPt::active().translate(VirtAddr::new(va_b as u64 + 4096)).unwrap();
    assert_eq!(pa_b, pa_a_before);
    let snap_shared = demand_telemetry_snapshot();
    assert_eq!(snap_shared.shared_ro_frames, 1);
    assert_eq!(snap_shared.shared_ro_refcount, 2);

    // Switch back to Process A and call `VmoProtect(..., PROT_R | PROT_W, 1)` on page 1.
    {
        let mut sched = SCHEDULER.lock();
        assert_eq!(sched.wake_ipc_waiters(10, 1), 1);
        sched.block_on_ipc(tid_b, 11).unwrap();
        assert_eq!(sched.pick_next(0), Some(idx_a));
    }
    mm_a.lock().pt.as_ref().unwrap().activate();
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoProtect as u64,
            va_a as u64 + 4096,
            4096,
            (PROT_R | PROT_W) as u64,
            1,
            0,
            0,
        ),
        0
    );
    let pa_a_after = MockPt::active().translate(VirtAddr::new(va_a as u64 + 4096)).unwrap();
    assert_ne!(
        pa_a_after, pa_b,
        "VmoProtect(PROT_W) must CoW-detach shared_ro frame into a private frame"
    );
    let copied_byte = unsafe { *((hhdm + pa_a_after.as_u64()) as *const u8) };
    assert_eq!(copied_byte, 0x31);
    let snap_after = demand_telemetry_snapshot();
    assert_eq!(snap_after.shared_ro_refcount, 1);
    // Zero Process A's private page and confirm Process B's shared frame is untouched.
    unsafe { core::ptr::write_bytes((hhdm + pa_a_after.as_u64()) as *mut u8, 0, 4096) };
    let b_byte = unsafe { *((hhdm + pa_b.as_u64()) as *const u8) };
    assert_eq!(b_byte, 0x31);

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    }
    clear_runtime_test_pointers();
}


#[test]
fn proc_mm_unmap_does_not_release_legacy_shared_ro_va_map() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);

    let payload = vec![0x5Au8; 2 * 4096];
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.write_file(&mut plat.blk, "legacy_ro.so", &payload, 0).unwrap();
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let path = b"/legacy_ro.so";
    let fd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd > 0);
    let legacy_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd as u64,
        0,
        2 * 4096,
        (PROT_R | PROT_X) as u64,
        0,
        0,
    );
    assert!(legacy_va > 0);
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(
            legacy_va as u64,
            legacy_va as u64,
            false,
            true,
            false,
        ),
        UserFaultResolution::DemandMapped
    );
    let snap_before = demand_telemetry_snapshot();
    assert_eq!(snap_before.shared_ro_frames, 1);
    assert_eq!(snap_before.shared_ro_refcount, 1);

    // Run a ProcessMm child task that calls VmoUnmap at the same raw VA (`legacy_va`).
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
        let pid_c = sched
            .spawn_task(100, 4, 1, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_c = sched.pick_next(0).unwrap();
        let pt_c = MockArch::active_page_table()
            .clone_kernel_half(&mut fa)
            .unwrap();
        let mut mm_c = ProcessMm::new(pid_c.0, 0xC2000);
        mm_c.set_pt::<MockArch>(pt_c);
        mm_c.pt.as_ref().unwrap().activate();
        sched.task_mut(idx_c).unwrap().mm = Some(Arc::new(SpinLock::new(mm_c)));
    }

    let _ = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoUnmap as u64,
        legacy_va as u64,
        4096,
        0,
        0,
        0,
        0,
    );
    let snap_after = demand_telemetry_snapshot();
    assert_eq!(
        snap_after.shared_ro_frames, 1,
        "ProcessMm unmap must never release legacy shared_ro_va_map entries"
    );
    assert_eq!(snap_after.shared_ro_refcount, 1);

    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(1, 0, 1, false));
    }
    clear_runtime_test_pointers();
}


#[test]
fn vmo_madvise_dontneed_and_free_zero_anon_rw_while_preserving_vma_and_skipping_ro_file_vmo() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);

    let payload = vec![0x7Du8; 4096];
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.write_file(&mut plat.blk, "ro_madvise.so", &payload, 0)
        .unwrap();
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    // 1) Anonymous PROT_R | PROT_W VMA (2 pages), demand-faulted and dirtied with 0xAB.
    let rw_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0,
        2 * 4096,
        (PROT_R | PROT_W) as u64,
        0,
        0,
        0,
    );
    assert!(rw_va > 0);
    let rw_va = rw_va as u64;
    for p in 0..2u64 {
        let va = rw_va + p * 4096;
        assert_eq!(
            handle_user_page_fault::<MockArch, MockPlatform>(va, va, true, false, false),
            UserFaultResolution::DemandMapped
        );
        let pa = MockPt::active().translate(VirtAddr::new(va)).unwrap();
        unsafe { core::ptr::write_bytes((hhdm + pa.as_u64()) as *mut u8, 0xAB, 4096) };
    }

    // 2) Anonymous PROT_R VMA (must NOT be discarded by VmoMadvise).
    let ro_anon_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MmapAnon as u64,
        0,
        4096,
        PROT_R as u64,
        0,
        0,
        0,
    ) as u64;
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(
            ro_anon_va,
            ro_anon_va,
            false,
            false,
            false,
        ),
        UserFaultResolution::DemandMapped
    );
    let ro_anon_pa = MockPt::active().translate(VirtAddr::new(ro_anon_va)).unwrap();

    // 3) File-backed VmoMapFile (must NOT be discarded).
    let path = b"/ro_madvise.so";
    let fd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        path.as_ptr() as u64,
        path.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd > 0);
    let file_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd as u64,
        0,
        4096,
        (PROT_R | PROT_X) as u64,
        0,
        0,
    ) as u64;
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(file_va, file_va, false, true, false),
        UserFaultResolution::DemandMapped
    );
    let file_pa = MockPt::active().translate(VirtAddr::new(file_va)).unwrap();

    // 4) Mapped VMO (`VmoCreate` + `VmoMap`, must NOT be discarded).
    let vmo_cap = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoCreate as u64,
        4096,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(vmo_cap > 0);
    let vmo_va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        vmo_cap as u64,
        0,
        0,
        0,
        0,
        0,
    ) as u64;
    let vmo_pa = MockPt::active().translate(VirtAddr::new(vmo_va)).unwrap();
    unsafe { core::ptr::write_bytes((hhdm + vmo_pa.as_u64()) as *mut u8, 0xCC, 4096) };

    // Validation & no-op hints:
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoMadvise as u64,
            rw_va + 13,
            4096,
            MADV_DONTNEED as u64,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoMadvise as u64,
            rw_va,
            4096,
            MADV_NORMAL as u64,
            0,
            0,
            0,
        ),
        0
    );
    assert!(MockPt::active().translate(VirtAddr::new(rw_va)).is_some());

    // MADV_DONTNEED on page 0 of anon RW: unmaps page 0 with TLB shootdown, keeps page 1 & VMA flags.
    let shootdowns_before = MOCK_TLB_SHOOTDOWNS.load(Ordering::Relaxed);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoMadvise as u64,
            rw_va,
            4096,
            MADV_DONTNEED as u64,
            0,
            0,
            0,
        ),
        0
    );
    assert!(MOCK_TLB_SHOOTDOWNS.load(Ordering::Relaxed) > shootdowns_before);
    assert!(MockPt::active().translate(VirtAddr::new(rw_va)).is_none());
    assert!(MockPt::active().translate(VirtAddr::new(rw_va + 4096)).is_some());
    let preserved_vma = test_find_demand_vma(rw_va).expect("VmoMadvise must preserve VMA");
    assert_eq!(preserved_vma.flags, PROT_R | PROT_W);

    // Re-fault page 0 -> must read back strictly all zeros!
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(rw_va, rw_va, true, false, false),
        UserFaultResolution::DemandMapped
    );
    let new_p0_pa = MockPt::active().translate(VirtAddr::new(rw_va)).unwrap();
    let p0_slice = unsafe { core::slice::from_raw_parts((hhdm + new_p0_pa.as_u64()) as *const u8, 4096) };
    assert!(p0_slice.iter().all(|&b| b == 0));

    // MADV_FREE on page 1 of anon RW: discards and re-faults all zeros too!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoMadvise as u64,
            rw_va + 4096,
            4096,
            MADV_FREE as u64,
            0,
            0,
            0,
        ),
        0
    );
    assert!(MockPt::active().translate(VirtAddr::new(rw_va + 4096)).is_none());
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(
            rw_va + 4096,
            rw_va + 4096,
            true,
            false,
            false,
        ),
        UserFaultResolution::DemandMapped
    );
    let new_p1_pa = MockPt::active().translate(VirtAddr::new(rw_va + 4096)).unwrap();
    let p1_slice = unsafe { core::slice::from_raw_parts((hhdm + new_p1_pa.as_u64()) as *const u8, 4096) };
    assert!(p1_slice.iter().all(|&b| b == 0));

    // MADV_DONTNEED on PROT_R anon, file-backed, and VmoMap must leave all 3 mapped & intact.
    for target_va in [ro_anon_va, file_va, vmo_va] {
        assert_eq!(
            kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
                SyscallNr::VmoMadvise as u64,
                target_va,
                4096,
                MADV_DONTNEED as u64,
                0,
                0,
                0,
            ),
            0
        );
    }
    assert_eq!(MockPt::active().translate(VirtAddr::new(ro_anon_va)), Some(ro_anon_pa));
    assert_eq!(MockPt::active().translate(VirtAddr::new(file_va)), Some(file_pa));
    assert_eq!(MockPt::active().translate(VirtAddr::new(vmo_va)), Some(vmo_pa));
    let vmo_slice = unsafe { core::slice::from_raw_parts((hhdm + vmo_pa.as_u64()) as *const u8, 4096) };
    assert!(vmo_slice.iter().all(|&b| b == 0xCC));

    // VmoUnmap on anon RW issues SMP TLB shootdown before releasing frames.
    let unmap_shootdowns_before = MOCK_TLB_SHOOTDOWNS.load(Ordering::Relaxed);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            rw_va,
            2 * 4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert!(MOCK_TLB_SHOOTDOWNS.load(Ordering::Relaxed) > unmap_shootdowns_before);
    assert!(MockPt::active().translate(VirtAddr::new(rw_va)).is_none());

    clear_runtime_test_pointers();
}

#[test]
fn vmo_map_file_close_and_cap_id_reuse_never_hijacks_lazy_backing_path() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);

    let p1 = vec![0x11u8; 2 * 4096];
    let p2 = vec![0x22u8; 2 * 4096];
    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.write_file(&mut plat.blk, "file_alpha.bin", &p1, 0).unwrap();
    fs.write_file(&mut plat.blk, "file_beta.bin", &p2, 0).unwrap();
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let path1 = b"/file_alpha.bin";
    let fd1 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        path1.as_ptr() as u64,
        path1.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd1 > 0);
    // Multi-page lazy mapping (`2 * 4096` -> deferred demand fault)
    let va1 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd1 as u64,
        0,
        2 * 4096,
        PROT_R as u64,
        0,
        0,
    ) as u64;
    assert!(va1 > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            fd1 as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );

    // Open a second file (likely reusing `fd1`'s CapId slot!) and map it too.
    let path2 = b"/file_beta.bin";
    let fd2 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsOpen as u64,
        path2.as_ptr() as u64,
        path2.len() as u64,
        FS_OPEN_READ,
        0,
        0,
        0,
    );
    assert!(fd2 > 0);
    let va2 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        fd2 as u64,
        0,
        2 * 4096,
        PROT_R as u64,
        0,
        0,
    ) as u64;
    assert!(va2 > 0);

    // Demand-fault both mappings and confirm va1 gets 0x11 and va2 gets 0x22.
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(va1, va1, false, false, false),
        UserFaultResolution::DemandMapped
    );
    assert_eq!(
        handle_user_page_fault::<MockArch, MockPlatform>(va2, va2, false, false, false),
        UserFaultResolution::DemandMapped
    );
    let pa1 = MockPt::active().translate(VirtAddr::new(va1)).unwrap();
    let pa2 = MockPt::active().translate(VirtAddr::new(va2)).unwrap();
    let s1 = unsafe { core::slice::from_raw_parts((hhdm + pa1.as_u64()) as *const u8, 4096) };
    let s2 = unsafe { core::slice::from_raw_parts((hhdm + pa2.as_u64()) as *const u8, 4096) };
    assert!(s1.iter().all(|&b| b == 0x11));
    assert!(s2.iter().all(|&b| b == 0x22));

    clear_runtime_test_pointers();
}

#[test]
fn gfx_create_layer_pins_vmo_and_submit_rejects_non_contiguous_scatter_gather() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<192>(160, 2048);

    let mut odd_frames = Vec::new();
    while let Some(p) = fa.alloc_frame() {
        odd_frames.push(p);
    }
    for (idx, p) in odd_frames.iter().enumerate() {
        if idx % 2 == 0 {
            fa.dealloc_frame(*p);
        }
    }
    assert!(fa.alloc_contiguous(2).is_none());

    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        None,
    );

    let free_before = fa.free_frames();
    let vmo_cap = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoCreate as u64,
        2 * 4096,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(vmo_cap > 0);
    assert_eq!(fa.free_frames(), free_before - 2);

    // 32 * 64 * 4 = 8192 bytes (backed by 2 non-contiguous frames).
    let lid = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::GfxCreateLayer as u64,
        32,
        64,
        vmo_cap as u64,
        0,
        0,
        0,
    );
    assert!(lid > 0);

    // Mapping and unmapping the VMO while the layer holds a reference MUST NOT free its frames.
    let va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        vmo_cap as u64,
        0,
        (PROT_R | PROT_W) as u64,
        0,
        0,
        0,
    );
    assert!(va > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va as u64,
            2 * 4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(test_vmo_page_count(vmo_cap as u64), Some(2));
    assert_eq!(fa.free_frames(), free_before - 2);

    // Activate layer via retained `GFX_OP_LAYER_BEGIN` and verify direct linear writes via
    // `gfx_active_layer` reject non-contiguous scatter-gather VMOs (`Errno::Inval`).
    let begin_cmd = [LoomGfxCmd {
        op: GFX_OP_LAYER_BEGIN,
        x: 0,
        y: 0,
        w: 32,
        h: 64,
        radius: lid as u32,
        color0: 0,
        color1: 0,
    }];
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::GfxSubmit as u64,
            begin_cmd.as_ptr() as u64,
            1,
            0,
            0,
            0,
            0,
        ),
        1
    );
    let cmd = [LoomGfxCmd {
        op: GFX_OP_RECT,
        x: 0,
        y: 0,
        w: 32,
        h: 64,
        radius: 0,
        color0: 0xFFFF_0000,
        color1: 0,
    }];
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::GfxSubmit as u64,
            cmd.as_ptr() as u64,
            1,
            0,
            0,
            0,
            0,
        ),
        Errno::Inval as isize
    );
    let label = b"sg";
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::GfxDrawText as u64,
            0,
            0,
            0xFFFF_FFFF,
            label.as_ptr() as u64,
            label.len() as u64,
            14,
        ),
        Errno::Inval as isize
    );

    // Destroying the layer releases its pin and frees the VMO frames cleanly.
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::GfxDestroyLayer as u64,
            lid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(fa.free_frames(), free_before);

    clear_runtime_test_pointers();
}

#[test]
fn evict_clean_file_page_checked_refuses_shared_ro_page() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, _plat) = setup_runtime::<64>(32, 2048);

    let mut aspace = DemandAddressSpace::new();
    let ro_va = 0x0040_0000u64;
    aspace
        .add_vma(DemandVma::new_aligned(
            ro_va,
            ro_va + DEMAND_PAGE_SIZE,
            0,
            DEMAND_PAGE_SIZE,
            DEMAND_PAGE_SIZE,
            PROT_R | PROT_X,
            901,
        ))
        .unwrap();

    let mut pt = MockPt::active();
    let mut pager = ZramPager::<PortableZramSimd, _>::with_backend(AllocSlabBackend);
    let mut read_fn = |_fid: u32, _off: u64, dst: &mut [u8]| -> Result<usize, i64> {
        dst.fill(0xA7);
        Ok(dst.len())
    };
    let fault_res = resolve_user_fault::<MockArch, _, _, _, _>(
        &mut aspace,
        &mut pt,
        &mut fa,
        hhdm,
        &mut pager,
        ro_va,
        false,
        true,
        &mut read_fn,
    )
    .unwrap();
    let free_after_fault = fa.free_frames();

    // When `is_shared_page == true` (e.g. present in `shared_ro_vas`), eviction must refuse
    // with `Errno::Perm` and leave the shared PTE + physical frame intact.
    assert_eq!(
        evict_clean_file_page_checked::<MockArch, _, _, _>(
            &mut aspace,
            &mut pt,
            &mut fa,
            &mut pager,
            ro_va,
            true,
        ),
        Err(Errno::Perm as i64)
    );
    assert_eq!(pt.translate(VirtAddr::new(ro_va)), Some(fault_res.phys_addr));
    assert_eq!(fa.free_frames(), free_after_fault);
    assert_eq!(aspace.page_backing(ro_va), Some(PageBacking::Resident));

    // When `is_shared_page == false`, clean RO eviction succeeds normally.
    assert_eq!(
        evict_clean_file_page_checked::<MockArch, _, _, _>(
            &mut aspace,
            &mut pt,
            &mut fa,
            &mut pager,
            ro_va,
            false,
        ),
        Ok(fault_res.phys_addr)
    );
    assert!(pt.translate(VirtAddr::new(ro_va)).is_none());
    assert_eq!(fa.free_frames(), free_after_fault + 1);
    assert_eq!(aspace.page_backing(ro_va), Some(PageBacking::CleanFileBacked));

    clear_runtime_test_pointers();
}

#[test]
fn stale_vmo_cap_after_unmap_rejects_map_dma_and_prevents_pfn_aba_double_free() {
    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        None,
    );

    let free_start = fa.free_frames();
    while kernel_core::mm::frame::take_frame_anomaly_detail().is_some() {}

    // 1. Create 8-page VMO #1, map it, then unmap it so its VmoBacking is released & reclaimed.
    let vmo1 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoCreate as u64,
        8 * 4096,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(vmo1 > 0);
    let va1 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        vmo1 as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(va1 > 0);
    assert_eq!(fa.free_frames(), free_start - 8);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va1 as u64,
            8 * 4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(fa.free_frames(), free_start);

    // 2. Create VMO #2 (reusing the same freed physical frames), map it, and write a sentinel.
    let vmo2 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoCreate as u64,
        8 * 4096,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(vmo2 > 0);
    let va2 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        vmo2 as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(va2 > 0);
    let pa2_0 = MockPt::active()
        .translate(VirtAddr::new(va2 as u64))
        .expect("VMO #2 page 0 mapped");
    unsafe {
        core::ptr::write_volatile((hhdm + pa2_0.as_u64()) as *mut u64, 0xCAFE_BABE_1234_5678);
    }

    // 3. Re-using stale `vmo1` handle MUST fail with Errno::NoEnt across VmoMap / VmoPinDma /
    //    GfxCreateLayer / AccelMapVmo without zeroing VMO #2's frames or double-freeing!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoMap as u64,
            vmo1 as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        Errno::NoEnt as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoPinDma as u64,
            vmo1 as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        Errno::NoEnt as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::GfxCreateLayer as u64,
            16,
            16,
            vmo1 as u64,
            0,
            0,
            0,
        ),
        Errno::NoEnt as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::AccelMapVmo as u64,
            vmo1 as u64,
            1,
            0,
            0,
            0,
            0,
        ),
        Errno::NoEnt as isize
    );
    // VMO #2's sentinel data MUST remain untouched.
    assert_eq!(
        unsafe { core::ptr::read_volatile((hhdm + pa2_0.as_u64()) as *const u64) },
        0xCAFE_BABE_1234_5678
    );

    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va2 as u64,
            8 * 4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(fa.free_frames(), free_start);

    // 4. Duplicated CapId over Channel remains valid after VmoPinDma flattening.
    let mut peer_cap_raw = 0u32;
    let chan = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::ChannelCreate as u64,
        &mut peer_cap_raw as *mut u32 as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(chan > 0 && peer_cap_raw != 0);
    let vmo3 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoCreate as u64,
        2 * 4096,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(vmo3 > 0);
    let sent = [runtime_abi::syscall::CapId(vmo3 as u32)];
    let msg = b"vmo";
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::ChannelSend as u64,
            chan as u64,
            msg.as_ptr() as u64,
            msg.len() as u64,
            sent.as_ptr() as u64,
            1,
            0,
        ),
        msg.len() as isize
    );
    let mut rx_msg = [0u8; 8];
    let mut rx_caps = [0u32; 2];
    let mut rx_n = 0u32;
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::ChannelRecv as u64,
            peer_cap_raw as u64,
            rx_msg.as_mut_ptr() as u64,
            rx_msg.len() as u64,
            rx_caps.as_mut_ptr() as u64,
            rx_caps.len() as u64,
            &mut rx_n as *mut u32 as u64,
        ),
        msg.len() as isize
    );
    assert_eq!(rx_n, 1);
    let dup_cap = rx_caps[0];
    let pinned_pa = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoPinDma as u64,
        vmo3 as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(pinned_pa > 0);
    let va3 = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMap as u64,
        dup_cap as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(va3 > 0);
    assert_eq!(
        MockPt::active().translate(VirtAddr::new(va3 as u64)),
        Some(PhysAddr::new(pinned_pa as u64))
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va3 as u64,
            2 * 4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(fa.free_frames(), free_start);
    assert!(kernel_core::mm::frame::take_frame_anomaly_detail().is_none());

    clear_runtime_test_pointers();
}

#[test]
fn memfd_shared_cross_process_unmap_survives_until_last_fd_and_map_close() {
    use runtime_abi::syscall::{
        AF_UNIX, CapId, ChildExtraFdDesc, F_GET_SEALS, FileStat, MAP_SHARED,
        MFD_ALLOW_SEALING, MFD_CLOEXEC, SEEK_END, SEEK_SET, SOCK_STREAM, SocketMsgDesc,
        SpawnExFdsDesc, SpawnFdMap,
    };

    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<256>(220, 4096);
    while kernel_core::mm::frame::take_frame_anomaly_detail().is_some() {}

    let ehdr_sz = core::mem::size_of::<RawEhdr>();
    let phdr_sz = core::mem::size_of::<RawPhdr>();
    let code_off = (ehdr_sz + phdr_sz) as u64;
    let mut child_data = vec![0u8; code_off as usize + 16];
    child_data[code_off as usize..code_off as usize + 4].copy_from_slice(&[0xC3; 4]);
    let child_phdr = RawPhdr {
        p_type: PT_LOAD,
        p_flags: 5,
        p_offset: code_off,
        p_vaddr: 0x0040_0000,
        p_paddr: 0,
        p_filesz: 16,
        p_memsz: 16,
        p_align: 0x1000,
    };
    let child_elf = build_raw_elf(ET_EXEC, EM_X86_64, 0x0040_0000, &[child_phdr], &child_data);

    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.mkdir(&mut plat.blk, "bin").unwrap();
    fs.write_file(&mut plat.blk, "bin/memfd_child", &child_elf, 0)
        .unwrap();

    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let mm_parent = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(2, 0b01, 0b10, false));
        sched.set_preemptive_mode(true);
        let pid_p = sched
            .spawn_task(100, 4, 0b01, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_p = sched.pick_next(0).unwrap();
        let mm = Arc::new(SpinLock::new(ProcessMm::new(pid_p.0, 0)));
        mm.lock().set_pt::<MockArch>(MockPt { id: 1 });
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&mm));
        mm
    };
    let pt_parent = MockPt { id: 1 };
    pt_parent.activate();

    let free_start = fa.free_frames();

    // 1. MemfdCreate(MFD_CLOEXEC | MFD_ALLOW_SEALING) starts at size 0, seals 0, FD_CLOEXEC set.
    let name = b"gecko-shm\0";
    let mfd_a = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MemfdCreate as u64,
        name.as_ptr() as u64,
        (MFD_CLOEXEC | MFD_ALLOW_SEALING) as u64,
        0,
        0,
        0,
        0,
    );
    assert!(mfd_a > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsFcntl as u64,
            mfd_a as u64,
            1, // F_GETFD
            0,
            0,
            0,
            0,
        ),
        1 // FD_CLOEXEC
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsFcntl as u64,
            mfd_a as u64,
            F_GET_SEALS as u64,
            0,
            0,
            0,
            0,
        ),
        0
    );

    // 2. FsTruncate(8192) -> FsStat -> FsWrite -> FsSeek -> FsRead roundtrip.
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsTruncate as u64,
            mfd_a as u64,
            8192,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let mut st = FileStat {
        size_bytes: 0,
        crc32c: 0,
        kind: 0,
    };
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsStat as u64,
            mfd_a as u64,
            0,
            &mut st as *mut FileStat as u64,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(st.size_bytes, 8192);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsSeek as u64,
            mfd_a as u64,
            0,
            SEEK_END as u64,
            0,
            0,
            0,
        ),
        8192
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsSeek as u64,
            mfd_a as u64,
            4096,
            SEEK_SET as u64,
            0,
            0,
            0,
        ),
        4096
    );
    let payload = b"MEMFD_OK";
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsWrite as u64,
            mfd_a as u64,
            payload.as_ptr() as u64,
            payload.len() as u64,
            0,
            0,
            0,
        ),
        payload.len() as isize
    );
    let mut rbuf = [0u8; 8];
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsRead as u64,
            mfd_a as u64,
            rbuf.as_mut_ptr() as u64,
            rbuf.len() as u64,
            4096,
            0,
            0,
        ),
        8
    );
    assert_eq!(&rbuf, payload);

    // 3. Parent maps Memfd via VmoMapFile(MAP_SHARED), writes page 0, then unmaps (`map_refcount == 0`,
    //    `fd_refcount == 1`). Data + backing frames MUST survive unmap!
    let va_a = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        mfd_a as u64,
        0,
        8192,
        (PROT_R | PROT_W) as u64,
        0,
        MAP_SHARED as u64,
    );
    assert!(va_a > 0);
    let pa0 = pt_parent
        .translate(VirtAddr::new(va_a as u64))
        .expect("parent memfd page 0 mapped");
    unsafe {
        core::ptr::write_volatile((hhdm + pa0.as_u64()) as *mut u64, 0x55AA_DEAD_BEEF_1337);
    }
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va_a as u64,
            8192,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 1);

    // 4. Send `mfd_a` over AF_UNIX SCM_RIGHTS and also inherit via TaskSpawnExFds!
    let mut sv = [0u32; 2];
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::SocketPair as u64,
            AF_UNIX as u64,
            SOCK_STREAM as u64,
            0,
            sv.as_mut_ptr() as u64,
            0,
            0,
        ),
        0
    );
    let msg_byte = [0x42u8];
    let tx_iov = [kernel_core::boot::KERNEL_FAULT_SENTINEL as u64; 0];
    let _ = tx_iov;
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TestIoVec {
        base: u64,
        len: usize,
    }
    let iov = TestIoVec {
        base: msg_byte.as_ptr() as u64,
        len: 1,
    };
    let send_caps = [mfd_a as u32];
    let tx_desc = SocketMsgDesc {
        iov_ptr: &iov as *const TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: send_caps.as_ptr() as u64,
        rights_count: 1,
        flags: 0,
        _pad: 0,
    };
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::SocketSendMsg as u64,
            sv[0] as u64,
            &tx_desc as *const SocketMsgDesc as u64,
            0,
            0,
            0,
            0,
        ),
        1
    );

    // Close parent's original handle BEFORE receiver dequeues `mfd_b`!
    // In-flight SCM_RIGHTS ref MUST keep backing alive!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            mfd_a as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 1);

    let mut rx_byte = [0u8; 1];
    let mut rx_iov = TestIoVec {
        base: rx_byte.as_mut_ptr() as u64,
        len: 1,
    };
    let mut rx_caps = [0u32; 2];
    let mut rx_desc = SocketMsgDesc {
        iov_ptr: &mut rx_iov as *mut TestIoVec as u64,
        iov_count: 1,
        rights_caps_ptr: rx_caps.as_mut_ptr() as u64,
        rights_count: 2,
        flags: 0,
        _pad: 0,
    };
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::SocketRecvMsg as u64,
            sv[1] as u64,
            &mut rx_desc as *mut SocketMsgDesc as u64,
            0,
            0,
            0,
            0,
        ),
        1
    );
    assert_eq!(rx_desc.rights_count, 1);
    let mfd_b = rx_caps[0];

    // Spawn child inheriting `mfd_b` as fd=3 via TaskSpawnExFds!
    let cpath = b"/bin/memfd_child";
    let extra = [SpawnFdMap {
        child_fd: 3,
        cap_id: mfd_b,
    }];
    let spawn_desc = SpawnExFdsDesc {
        base: SpawnExDesc {
            path_ptr: cpath.as_ptr() as u64,
            path_len: cpath.len() as u64,
            argv_ptr: cpath.as_ptr() as u64,
            argv_len: cpath.len() as u64,
            envp_ptr: 0,
            envp_len: 0,
            stdin_h: 0,
            stdout_h: 0,
            stderr_h: 0,
        },
        extra_ptr: extra.as_ptr() as u64,
        extra_count: 1,
    };
    let child_pid = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::TaskSpawnExFds as u64,
        &spawn_desc as *const SpawnExFdsDesc as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_pid > 1);
    let child_mm = {
        let sched = SCHEDULER.lock();
        let idx_c = sched.find_by_pid(Pid(child_pid as u32)).unwrap();
        sched.task(idx_c).unwrap().mm.as_ref().map(Arc::clone).unwrap()
    };

    // Close `mfd_b` in parent + close socketpair -> ONLY child's inherited FD holds it now!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            mfd_b as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let _ = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsClose as u64,
        sv[0] as u64,
        0,
        0,
        0,
        0,
        0,
    );
    let _ = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsClose as u64,
        sv[1] as u64,
        0,
        0,
        0,
        0,
        0,
    );

    // Switch CPU 0 to child's context & query TaskGetExtraFds, map MAP_SHARED, verify data!
    {
        let mut sched = SCHEDULER.lock();
        let idx_p = sched.current_task(0).unwrap();
        sched.task_mut(idx_p).unwrap().pid = Pid(child_pid as u32);
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&child_mm));
    }
    child_mm.lock().pt.as_ref().unwrap().activate();
    let mut got_extra = [ChildExtraFdDesc {
        child_fd: 0,
        cap_id: 0,
        kind: 0,
        _pad: 0,
    }; 1];
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::TaskGetExtraFds as u64,
            got_extra.as_mut_ptr() as u64,
            core::mem::size_of::<ChildExtraFdDesc>() as u64,
            0,
            0,
            0,
            0,
        ),
        1
    );
    let mfd_c = got_extra[0].cap_id;
    let va_c = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        mfd_c as u64,
        0,
        8192,
        (PROT_R | PROT_W) as u64,
        0,
        MAP_SHARED as u64,
    );
    assert!(va_c > 0);
    let child_pa0 = MockPt::active()
        .translate(VirtAddr::new(va_c as u64))
        .expect("child memfd page 0 mapped");
    assert_eq!(child_pa0, pa0);
    assert_eq!(
        unsafe { core::ptr::read_volatile((hhdm + child_pa0.as_u64()) as *const u64) },
        0x55AA_DEAD_BEEF_1337
    );

    // Close `mfd_c` FD WHILE child mapping is still active -> frames stay alive until child exits/reaps!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            mfd_c as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 1);

    // Restore parent context, mark child exited, TaskWait reaps child's mapping & reclaims 100% frames!
    {
        let mut sched = SCHEDULER.lock();
        let idx_p = sched.current_task(0).unwrap();
        sched.task_mut(idx_p).unwrap().pid = Pid(1);
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&mm_parent));
    }
    pt_parent.activate();
    assert!(record_child_exit(child_pid as u32, 0));
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::TaskWait as u64,
            child_pid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 0);
    assert_eq!(fa.free_frames(), free_start);
    assert!(kernel_core::mm::frame::take_frame_anomaly_detail().is_none());

    let _ = CapId(0);
    clear_runtime_test_pointers();
}

#[test]
fn memfd_seals_dup_ro_map_private_map_fixed_and_hint_va() {
    use runtime_abi::syscall::{
        DF_F_DUPFD_CLOEXEC_RO, F_ADD_SEALS, F_GET_SEALS, F_SEAL_GROW, F_SEAL_SEAL, F_SEAL_SHRINK,
        F_SEAL_WRITE, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, MFD_ALLOW_SEALING,
    };

    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<160>(128, 2048);
    while kernel_core::mm::frame::take_frame_anomaly_detail().is_some() {}
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        None,
    );
    let free_start = fa.free_frames();

    // 1. Without MFD_ALLOW_SEALING, F_SEAL_SEAL is pre-applied and F_ADD_SEALS returns EPERM.
    let unsealable = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MemfdCreate as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(unsealable > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsFcntl as u64,
            unsealable as u64,
            F_GET_SEALS as u64,
            0,
            0,
            0,
            0,
        ),
        F_SEAL_SEAL as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsFcntl as u64,
            unsealable as u64,
            F_ADD_SEALS as u64,
            F_SEAL_WRITE as u64,
            0,
            0,
            0,
        ),
        Errno::Perm as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            unsealable as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );

    // 2. With MFD_ALLOW_SEALING: write + DF_F_DUPFD_CLOEXEC_RO + MAP_FIXED + non-fixed hint_va.
    let mfd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MemfdCreate as u64,
        0,
        MFD_ALLOW_SEALING as u64,
        0,
        0,
        0,
        0,
    );
    assert!(mfd > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsTruncate as u64,
            mfd as u64,
            4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsWrite as u64,
            mfd as u64,
            b"SEAL_TEST".as_ptr() as u64,
            9,
            0,
            0,
            0,
        ),
        9
    );

    // DF_F_DUPFD_CLOEXEC_RO returns a RO FD: F_GETFD == 1, FsWrite & FsTruncate & MAP_SHARED RW fail!
    let ro_fd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsFcntl as u64,
        mfd as u64,
        DF_F_DUPFD_CLOEXEC_RO as u64,
        0,
        0,
        0,
        0,
    );
    assert!(ro_fd > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsFcntl as u64,
            ro_fd as u64,
            1, // F_GETFD
            0,
            0,
            0,
            0,
        ),
        1
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsTruncate as u64,
            ro_fd as u64,
            8192,
            0,
            0,
            0,
            0,
        ),
        Errno::Perm as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoMapFile as u64,
            ro_fd as u64,
            0,
            4096,
            (PROT_R | PROT_W) as u64,
            0,
            MAP_SHARED as u64,
        ),
        Errno::Perm as isize
    );

    // Non-fixed `hint_va != 0` succeeds at exact VA when free; falls back to bump when busy.
    let hint = 0x3400_0000u64;
    let va_hint = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        mfd as u64,
        0,
        4096,
        (PROT_R | PROT_W) as u64,
        hint,
        MAP_SHARED as u64,
    );
    assert_eq!(va_hint, hint as isize);

    // F_SEAL_WRITE MUST fail with EBUSY while RW MAP_SHARED mapping is active!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsFcntl as u64,
            mfd as u64,
            F_ADD_SEALS as u64,
            F_SEAL_WRITE as u64,
            0,
            0,
            0,
        ),
        Errno::Busy as isize
    );

    // Non-MAP_FIXED same busy hint_va falls back cleanly to a free region instead of EBUSY.
    let va_fallback = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        ro_fd as u64,
        0,
        4096,
        PROT_R as u64,
        hint,
        MAP_SHARED as u64,
    );
    assert!(va_fallback > 0 && va_fallback != hint as isize);

    // MAP_FIXED over `hint` replaces existing mapping cleanly!
    let va_fixed = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        ro_fd as u64,
        0,
        4096,
        PROT_R as u64,
        hint,
        (MAP_SHARED | MAP_FIXED) as u64,
    );
    assert_eq!(va_fixed, hint as isize);

    // Now no writable MAP_SHARED exists -> F_ADD_SEALS(WRITE|GROW|SHRINK|SEAL) succeeds!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsFcntl as u64,
            mfd as u64,
            F_ADD_SEALS as u64,
            (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) as u64,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsTruncate as u64,
            mfd as u64,
            8192,
            0,
            0,
            0,
            0,
        ),
        Errno::Perm as isize
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoMapFile as u64,
            mfd as u64,
            0,
            4096,
            (PROT_R | PROT_W) as u64,
            0,
            MAP_SHARED as u64,
        ),
        Errno::Perm as isize
    );

    // MAP_PRIVATE RW still succeeds on sealed memfd and writes do NOT mutate shared backing!
    let va_priv = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        ro_fd as u64,
        0,
        4096,
        (PROT_R | PROT_W) as u64,
        0,
        MAP_PRIVATE as u64,
    );
    assert!(va_priv > 0);
    let pa_priv = MockPt::active().translate(VirtAddr::new(va_priv as u64)).unwrap();
    let pa_shared = MockPt::active().translate(VirtAddr::new(hint)).unwrap();
    assert_ne!(pa_priv, pa_shared);
    unsafe {
        core::ptr::write_bytes((hhdm + pa_priv.as_u64()) as *mut u8, 0x77, 9);
    }
    let mut check = [0u8; 9];
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsRead as u64,
            ro_fd as u64,
            check.as_mut_ptr() as u64,
            9,
            u64::MAX,
            0,
            0,
        ),
        9
    );
    assert_eq!(&check, b"SEAL_TEST");

    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            hint,
            4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va_fallback as u64,
            4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::VmoUnmap as u64,
            va_priv as u64,
            4096,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            ro_fd as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            mfd as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(fa.free_frames(), free_start);
    assert!(kernel_core::mm::frame::take_frame_anomaly_detail().is_none());

    clear_runtime_test_pointers();
}

#[test]
fn memfd_reap_on_child_exit_and_scm_rights_error_rollback() {
    use runtime_abi::syscall::{AF_UNIX, SOCK_STREAM, SocketMsgDesc};

    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<256>(220, 4096);
    while kernel_core::mm::frame::take_frame_anomaly_detail().is_some() {}

    let ehdr_sz = core::mem::size_of::<RawEhdr>();
    let phdr_sz = core::mem::size_of::<RawPhdr>();
    let code_off = (ehdr_sz + phdr_sz) as u64;
    let mut child_data = vec![0u8; code_off as usize + 16];
    child_data[code_off as usize..code_off as usize + 4].copy_from_slice(&[0xC3; 4]);
    let child_phdr = RawPhdr {
        p_type: PT_LOAD,
        p_flags: 5,
        p_offset: code_off,
        p_vaddr: 0x0040_0000,
        p_paddr: 0,
        p_filesz: 16,
        p_memsz: 16,
        p_align: 0x1000,
    };
    let child_elf = build_raw_elf(ET_EXEC, EM_X86_64, 0x0040_0000, &[child_phdr], &child_data);

    let mut fs = DinoFs::format(&mut plat.blk, 2).unwrap();
    fs.mkdir(&mut plat.blk, "bin").unwrap();
    fs.write_file(&mut plat.blk, "bin/leak_child", &child_elf, 0)
        .unwrap();

    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        Some(fs),
    );

    let mm_parent = {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::new_for_cores(2, 0b01, 0b10, false));
        sched.set_preemptive_mode(true);
        let pid_p = sched
            .spawn_task(100, 4, 0b01, KernelSchedCtx::empty_const())
            .unwrap();
        let idx_p = sched.pick_next(0).unwrap();
        let mm = Arc::new(SpinLock::new(ProcessMm::new(pid_p.0, 0)));
        mm.lock().set_pt::<MockArch>(MockPt { id: 1 });
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&mm));
        mm
    };
    let pt_parent = MockPt { id: 1 };
    pt_parent.activate();
    let free_start = fa.free_frames();

    // 1. SCM_RIGHTS rollback with [valid_memfd, bad_cap]: must fail BadCap without double-releasing!
    let mfd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MemfdCreate as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(mfd > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsWrite as u64,
            mfd as u64,
            b"OK".as_ptr() as u64,
            2,
            0,
            0,
            0,
        ),
        2
    );
    let mut sv = [0u32; 2];
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::SocketPair as u64,
            AF_UNIX as u64,
            SOCK_STREAM as u64,
            0,
            sv.as_mut_ptr() as u64,
            0,
            0,
        ),
        0
    );
    let bad_caps = [mfd as u32, 0xDEAD_BEEFu32];
    let tx_desc = SocketMsgDesc {
        iov_ptr: 0,
        iov_count: 0,
        rights_caps_ptr: bad_caps.as_ptr() as u64,
        rights_count: 2,
        flags: 0,
        _pad: 0,
    };
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::SocketSendMsg as u64,
            sv[0] as u64,
            &tx_desc as *const SocketMsgDesc as u64,
            0,
            0,
            0,
            0,
        ),
        Errno::BadCap as isize
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 1);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            mfd as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    let _ = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsClose as u64,
        sv[0] as u64,
        0,
        0,
        0,
        0,
        0,
    );
    let _ = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::FsClose as u64,
        sv[1] as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 0);

    // 2. Child creates & populates Memfd then exits WITHOUT closing FD -> TaskWait reaps & reclaims!
    let cpath = b"/bin/leak_child";
    let desc = SpawnExDesc {
        path_ptr: cpath.as_ptr() as u64,
        path_len: cpath.len() as u64,
        argv_ptr: cpath.as_ptr() as u64,
        argv_len: cpath.len() as u64,
        envp_ptr: 0,
        envp_len: 0,
        stdin_h: 0,
        stdout_h: 0,
        stderr_h: 0,
    };
    let child_pid = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::TaskSpawnEx as u64,
        &desc as *const SpawnExDesc as u64,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_pid > 1);
    let child_mm = {
        let sched = SCHEDULER.lock();
        let idx_c = sched.find_by_pid(Pid(child_pid as u32)).unwrap();
        sched.task(idx_c).unwrap().mm.as_ref().map(Arc::clone).unwrap()
    };
    {
        let mut sched = SCHEDULER.lock();
        let idx_p = sched.current_task(0).unwrap();
        sched.task_mut(idx_p).unwrap().pid = Pid(child_pid as u32);
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&child_mm));
    }
    child_mm.lock().pt.as_ref().unwrap().activate();

    let child_mfd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MemfdCreate as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(child_mfd > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsWrite as u64,
            child_mfd as u64,
            b"CHILD_UNCLOSED".as_ptr() as u64,
            14,
            0,
            0,
            0,
        ),
        14
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 1);

    {
        let mut sched = SCHEDULER.lock();
        let idx_p = sched.current_task(0).unwrap();
        sched.task_mut(idx_p).unwrap().pid = Pid(1);
        sched.task_mut(idx_p).unwrap().mm = Some(Arc::clone(&mm_parent));
    }
    pt_parent.activate();
    assert!(record_child_exit(child_pid as u32, 9));
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::TaskWait as u64,
            child_pid as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        9
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 0);
    assert_eq!(fa.free_frames(), free_start);
    assert!(kernel_core::mm::frame::take_frame_anomaly_detail().is_none());

    clear_runtime_test_pointers();
}

#[test]
fn memfd_map_rolls_back_ptes_frames_and_map_refcount_when_add_vma_fails() {
    use kernel_core::demand_elf::DemandAddressSpace;
    use runtime_abi::syscall::MAP_SHARED;

    let _g = TEST_LOCK.lock();
    let (_arena, hhdm, mut fa, mut plat) = setup_runtime::<128>(128, 2048);
    while kernel_core::mm::frame::take_frame_anomaly_detail().is_some() {}
    configure_runtime_for_test(
        (&mut plat as *mut MockPlatform) as usize,
        (&mut fa as *mut BitmapFrameAllocator) as usize,
        hhdm,
        None,
    );
    let free_start = fa.free_frames();

    let mfd = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::MemfdCreate as u64,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert!(mfd > 0);
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsTruncate as u64,
            mfd as u64,
            4096,
            0,
            0,
            0,
            0,
        ),
        0
    );

    // Fill `demand_aspace` to `max_vmas_limit()` with alternating protections so VMAs don't coalesce.
    let limit = DemandAddressSpace::max_vmas_limit();
    for i in 0..limit {
        let prot = if (i & 1) == 0 { PROT_R } else { PROT_R | PROT_W };
        let va = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::MmapAnon as u64,
            0,
            4096,
            prot as u64,
            0,
            0,
            0,
        );
        assert!(va > 0, "fill VMA {} failed", i);
    }

    let hint = 0x5000_0000u64;
    let res = kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
        SyscallNr::VmoMapFile as u64,
        mfd as u64,
        0,
        4096,
        (PROT_R | PROT_W) as u64,
        hint,
        MAP_SHARED as u64,
    );
    assert_eq!(res, Errno::NoMem as isize);
    assert!(
        MockPt::active().translate(VirtAddr::new(hint)).is_none(),
        "failed add_vma must unmap newly mapped memfd PTEs"
    );
    assert_eq!(
        fa.free_frames(),
        free_start,
        "failed add_vma must roll back and dealloc newly allocated memfd frames"
    );

    // map_refcount MUST have been decremented back to 0 so closing `mfd` reclaims immediately!
    assert_eq!(
        kernel_trap_and_syscall_entry::<MockArch, MockPlatform>(
            SyscallNr::FsClose as u64,
            mfd as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        0
    );
    assert_eq!(demand_telemetry_snapshot().active_vmo_backings, 0);
    assert_eq!(fa.free_frames(), free_start);

    clear_runtime_test_pointers();
}

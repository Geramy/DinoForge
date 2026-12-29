//! Extracted core demand-ELF unit tests (`Test 5`–`Test 7` from former `src/tests.rs`).

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_core::demand_elf::{
    DEMAND_PAGE_SIZE, DemandAddressSpace, DemandVma, map_demand_fault_page,
    parse_elf64_to_demand_vmas, resolve_demand_page_fault,
};
use kernel_core::mm::frame::BitmapFrameAllocator;
use kernel_core::sync::SpinLock;
use kernel_core::user_elf::{EM_X86_64, PT_LOAD, PT_TLS, USER_VA_MAX};
use kernel_hal::{
    Arch, CpuId, FrameAllocator, HalError, MsiConfig, PageFlags, PageSize, PageTable, PhysAddr,
    SyscallHandler, TaskContext, TimerInfo, VirtAddr, VmRegions,
};
use runtime_abi::syscall::{Errno, PROT_R, PROT_W, PROT_X};
use runtime_abi::{MemoryKind, MemoryRegion};

static MOCK_PT_STORAGE: SpinLock<Vec<(u64, PhysAddr)>> = SpinLock::new(Vec::new());
static MOCK_TICKS: AtomicU64 = AtomicU64::new(0);

struct MockCtx;
impl TaskContext for MockCtx {
    fn empty() -> Self {
        Self
    }
    fn new_kernel_thread(_: fn(usize) -> !, _: usize, _: u64) -> Self {
        Self
    }
}

struct MockPt;
impl PageTable for MockPt {
    const LEVELS: usize = 4;

    fn map(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        _flags: PageFlags,
        _size: PageSize,
        _alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let mut tbl = MOCK_PT_STORAGE.lock();
        if tbl.iter().any(|(v, _)| *v == va.as_u64()) {
            return Err(HalError::AlreadyMapped);
        }
        tbl.push((va.as_u64(), pa));
        Ok(())
    }

    fn unmap(&mut self, va: VirtAddr) -> Result<PhysAddr, HalError> {
        let mut tbl = MOCK_PT_STORAGE.lock();
        let pos = tbl
            .iter()
            .position(|(v, _)| *v == va.as_u64())
            .ok_or(HalError::NotMapped)?;
        Ok(tbl.remove(pos).1)
    }

    fn translate(&self, va: VirtAddr) -> Option<PhysAddr> {
        MOCK_PT_STORAGE
            .lock()
            .iter()
            .find(|(v, _)| *v == va.as_u64())
            .map(|(_, pa)| *pa)
    }

    fn clone_kernel_half(&self, _alloc: &mut impl FrameAllocator) -> Result<Self, HalError> {
        Ok(Self)
    }

    fn activate(&self) {}
    fn flush_page_local(_va: VirtAddr) {}
    fn flush_all_local() {}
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
        MockPt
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
    unsafe fn enter_userspace(_entry_va: u64, _user_sp: u64) -> isize {
        0
    }
    fn exit_userspace(_exit_code: isize) -> ! {
        loop {}
    }
    fn timer_ticks() -> u64 {
        MOCK_TICKS.load(Ordering::Relaxed)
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
    fn halt_once() {
        MOCK_TICKS.fetch_add(1, Ordering::Relaxed);
    }
    fn halt_loop() -> ! {
        loop {}
    }
    fn spin_hint() {}
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TestElf64Ehdr {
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
struct TestElf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

fn build_elf_headers_only(machine: u16, entry: u64, phdrs: &[TestElf64Phdr]) -> Vec<u8> {
    let ehdr_size = core::mem::size_of::<TestElf64Ehdr>();
    let phdr_size = core::mem::size_of::<TestElf64Phdr>();
    let mut out = vec![0u8; ehdr_size + phdrs.len() * phdr_size];
    let mut e_ident = [0u8; 16];
    e_ident[0..4].copy_from_slice(b"\x7fELF");
    e_ident[4] = 2;
    e_ident[5] = 1;
    let ehdr = TestElf64Ehdr {
        e_ident,
        e_type: 2,
        e_machine: machine,
        e_version: 1,
        e_entry: entry,
        e_phoff: ehdr_size as u64,
        e_shoff: 0,
        e_flags: 0,
        e_ehsize: ehdr_size as u16,
        e_phentsize: phdr_size as u16,
        e_phnum: phdrs.len() as u16,
        e_shentsize: 0,
        e_shnum: 0,
        e_shstrndx: 0,
    };
    unsafe {
        core::ptr::write_unaligned(out.as_mut_ptr() as *mut TestElf64Ehdr, ehdr);
        for (i, &ph) in phdrs.iter().enumerate() {
            core::ptr::write_unaligned(
                out.as_mut_ptr().add(ehdr_size + i * phdr_size) as *mut TestElf64Phdr,
                ph,
            );
        }
    }
    out
}

#[test]
fn demand_elf_parses_headers_only_and_faults_text_and_bss_on_demand() {
    const PF_X: u32 = 1;
    const PF_W: u32 = 2;
    const PF_R: u32 = 4;

    let ph_text = TestElf64Phdr {
        p_type: PT_LOAD,
        p_flags: PF_R | PF_X,
        p_offset: 0x1000,
        p_vaddr: 0x0040_0000,
        p_paddr: 0,
        p_filesz: 16 * 4096,
        p_memsz: 16 * 4096,
        p_align: 4096,
    };
    let ph_data_bss = TestElf64Phdr {
        p_type: PT_LOAD,
        p_flags: PF_R | PF_W,
        p_offset: 0x1_1000,
        p_vaddr: 0x0060_0000,
        p_paddr: 0,
        p_filesz: 4096 + 1024,
        p_memsz: 3 * 4096,
        p_align: 4096,
    };
    let ph_tls = TestElf64Phdr {
        p_type: PT_TLS,
        p_flags: PF_R,
        p_offset: 0x1_1000,
        p_vaddr: 0x0060_0000,
        p_paddr: 0,
        p_filesz: 64,
        p_memsz: 128,
        p_align: 16,
    };

    let hdr_bytes = build_elf_headers_only(EM_X86_64, 0x0040_0080, &[ph_text, ph_data_bss, ph_tls]);
    let mut plan = parse_elf64_to_demand_vmas(&hdr_bytes, 77).expect("header-only ELF must parse");

    assert_eq!(plan.entry_va, 0x0040_0080);
    assert_eq!(plan.machine, EM_X86_64);
    assert_eq!(plan.load_segment_count, 2);
    assert_eq!(plan.address_space.vma_count(), 2);
    assert_eq!(plan.address_space.total_mapped_bytes, 19 * DEMAND_PAGE_SIZE);
    assert_eq!(plan.address_space.demand_pages_faulted, 0);
    assert_eq!(plan.address_space.demand_bytes_saved, 19 * DEMAND_PAGE_SIZE);
    assert!(plan.tls_template.is_some());

    let mut read_calls = Vec::<(u32, u64, usize)>::new();
    let make_byte = |off: u64| ((off.wrapping_mul(13) ^ 0xA5) & 0xFF) as u8;

    let text_page = resolve_demand_page_fault(
        &mut plan.address_space,
        0x0040_2123,
        false,
        |file_id, file_off, dst| {
            read_calls.push((file_id, file_off, dst.len()));
            for (i, b) in dst.iter_mut().enumerate() {
                *b = make_byte(file_off + i as u64);
            }
            Ok(dst.len())
        },
    )
    .expect(".text read/exec fault must succeed");

    assert_eq!(text_page.page_va, 0x0040_2000);
    assert_eq!(text_page.flags, PROT_R | PROT_X);
    assert!(text_page.page_flags.readable);
    assert!(!text_page.page_flags.writable);
    assert!(text_page.page_flags.executable);
    assert!(text_page.page_flags.user);
    assert_eq!(text_page.bytes_read_from_file, 4096);
    assert_eq!(text_page.bytes_zero_filled, 0);
    assert_eq!(read_calls.len(), 1);
    assert_eq!(read_calls[0], (77, 0x3000, 4096));
    assert_eq!(text_page.frame_data[0], make_byte(0x3000));
    assert_eq!(text_page.frame_data[4095], make_byte(0x3FFF));
    assert_eq!(plan.address_space.demand_pages_faulted, 1);
    assert_eq!(plan.address_space.demand_bytes_saved, 18 * DEMAND_PAGE_SIZE);

    let mixed_page = resolve_demand_page_fault(
        &mut plan.address_space,
        0x0060_1500,
        true,
        |file_id, file_off, dst| {
            read_calls.push((file_id, file_off, dst.len()));
            dst.fill(0xCC);
            Ok(dst.len())
        },
    )
    .expect(".data/.bss write fault must succeed");

    assert_eq!(mixed_page.page_va, 0x0060_1000);
    assert_eq!(mixed_page.flags, PROT_R | PROT_W);
    assert!(mixed_page.page_flags.writable && !mixed_page.page_flags.executable);
    assert_eq!(mixed_page.bytes_read_from_file, 1024);
    assert_eq!(mixed_page.bytes_zero_filled, 3072);
    assert!(mixed_page.frame_data[..1024].iter().all(|&b| b == 0xCC));
    assert!(mixed_page.frame_data[1024..].iter().all(|&b| b == 0x00));
    assert_eq!(read_calls.len(), 2);
    assert_eq!(read_calls[1], (77, 0x1_2000, 1024));

    let bss_page = resolve_demand_page_fault(
        &mut plan.address_space,
        0x0060_2FFF,
        true,
        |_file_id, _file_off, _dst| {
            panic!("pure .bss page fault must not read from backing file");
        },
    )
    .expect("pure .bss write fault must succeed");

    assert_eq!(bss_page.page_va, 0x0060_2000);
    assert_eq!(bss_page.bytes_read_from_file, 0);
    assert_eq!(bss_page.bytes_zero_filled, 4096);
    assert!(bss_page.frame_data.iter().all(|&b| b == 0));
    assert_eq!(plan.address_space.demand_pages_faulted, 3);
    assert_eq!(plan.address_space.demand_bytes_saved, 16 * DEMAND_PAGE_SIZE);
}

#[test]
fn demand_elf_enforces_strict_wx_and_rejects_text_writes_and_unmapped_faults() {
    const PF_X: u32 = 1;
    const PF_W: u32 = 2;
    const PF_R: u32 = 4;

    let evil_wx_ph = TestElf64Phdr {
        p_type: PT_LOAD,
        p_flags: PF_R | PF_W | PF_X,
        p_offset: 0x1000,
        p_vaddr: 0x0040_0000,
        p_paddr: 0,
        p_filesz: 4096,
        p_memsz: 4096,
        p_align: 4096,
    };
    let evil_elf = build_elf_headers_only(EM_X86_64, 0x0040_0000, &[evil_wx_ph]);
    assert_eq!(
        parse_elf64_to_demand_vmas(&evil_elf, 1).unwrap_err(),
        Errno::Perm as i64
    );

    let mut aspace = DemandAddressSpace::new();
    let wx_vma = DemandVma::new_aligned(
        0x0040_0000,
        0x0040_1000,
        0,
        4096,
        4096,
        PROT_R | PROT_W | PROT_X,
        1,
    );
    assert_eq!(aspace.add_vma(wx_vma), Err(Errno::Perm as i64));

    let rx_vma = DemandVma::new_aligned(
        0x0040_0000,
        0x0040_2000,
        0,
        8192,
        8192,
        PROT_R | PROT_X,
        1,
    );
    aspace.add_vma(rx_vma).unwrap();

    let overlap_vma = DemandVma::new_aligned(
        0x0040_1000,
        0x0040_3000,
        0,
        4096,
        4096,
        PROT_R | PROT_W,
        2,
    );
    assert_eq!(aspace.add_vma(overlap_vma), Err(Errno::Busy as i64));

    assert_eq!(
        resolve_demand_page_fault(&mut aspace, 0x0040_0010, true, |_, _, _| Ok(0)),
        Err(Errno::Perm as i64)
    );
    assert_eq!(aspace.demand_pages_faulted, 0);

    assert_eq!(
        resolve_demand_page_fault(&mut aspace, 0x0090_0000, false, |_, _, _| Ok(0)),
        Err(Errno::Fault as i64)
    );

    let kernel_vma = DemandVma::new_aligned(
        USER_VA_MAX,
        USER_VA_MAX + 4096,
        0,
        4096,
        4096,
        PROT_R,
        3,
    );
    assert_eq!(aspace.add_vma(kernel_vma), Err(Errno::Inval as i64));
}

#[test]
fn map_demand_fault_page_installs_into_page_table_with_exact_payload() {
    MOCK_PT_STORAGE.lock().clear();

    #[repr(align(4096))]
    struct Arena([u8; 8 * 4096]);
    let mut arena = alloc::boxed::Box::new(Arena([0u8; 8 * 4096]));
    let hhdm = arena.0.as_mut_ptr() as u64;
    let regions = [MemoryRegion {
        base: 4096,
        len: 6 * 4096,
        kind: MemoryKind::Usable,
        _pad: 0,
    }];
    let mut alloc = unsafe { BitmapFrameAllocator::init(&regions, hhdm, 4096).unwrap() };

    let mut aspace = DemandAddressSpace::new();
    aspace
        .add_vma(DemandVma::new_aligned(
            0x0080_0000,
            0x0080_1000,
            0,
            16,
            4096,
            PROT_R | PROT_W,
            5,
        ))
        .unwrap();

    let faulted = resolve_demand_page_fault(&mut aspace, 0x0080_0004, true, |_, _, dst| {
        dst.copy_from_slice(b"DINOFORGE_DEMAND");
        Ok(16)
    })
    .unwrap();

    let mut pt = MockPt;
    let pa = map_demand_fault_page::<MockArch, _>(&mut pt, &mut alloc, hhdm, &faulted).unwrap();
    assert_eq!(pt.translate(VirtAddr::new(0x0080_0000)), Some(pa));
    let off = pa.as_u64() as usize;
    assert_eq!(&arena.0[off..off + 16], b"DINOFORGE_DEMAND");
    assert!(arena.0[off + 16..off + 4096].iter().all(|&b| b == 0));
}

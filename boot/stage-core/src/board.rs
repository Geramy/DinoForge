//! Arch-neutral CRTP `PlatformBootBoard` trait and platform-independent boot types.

use kernel_crypto_pki::ValidityClock;
use runtime_abi::{EarlyUartKind, FirmwareTableKind, FramebufferInfo, MemoryKind};

use crate::config::BootStageConfig;
use crate::paging::{PageTableBuilder, PageTableDialect};
use crate::pki_verify::{BOOT_MONOTONIC_FLOOR_UNIX, BootVerifyOutcome};

/// Default higher-half direct map offset shared across x86_64, AArch64, and RISC-V Sv48.
pub const DEFAULT_HHDM_OFFSET: u64 = 0xffff_8000_0000_0000;

/// Default 4 KiB page size.
pub const DEFAULT_PAGE_SIZE: u64 = 4096;

/// Physical buffer slice returned by [`PlatformBootBoard::load_boot_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysSlice {
    pub phys_addr: u64,
    pub len: usize,
}

impl PhysSlice {
    pub const fn new(phys_addr: u64, len: usize) -> Self {
        Self { phys_addr, len }
    }
}

/// Canonical boot artifact identifiers requested by `BootStageCore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFileId {
    MachineManifest,
    BootPolicy,
    KernelImage,
    KernelSignature,
    Initrd,
    Binpack,
    SysConfigPrimary,
    SysConfigLkg,
    SysConfigPubKey,
    BootState,
}

impl BootFileId {
    /// Standard UEFI ESP relative path (`\EFI\DINOFORGE\...`).
    pub const fn esp_path(self) -> &'static str {
        match self {
            Self::MachineManifest => "\\EFI\\DINOFORGE\\MACHINE.TOML",
            Self::BootPolicy => "\\EFI\\DINOFORGE\\BOOT.POLICY",
            Self::KernelImage => "\\EFI\\DINOFORGE\\KERNEL.ELF",
            Self::KernelSignature => "\\EFI\\DINOFORGE\\KERNEL.SIG",
            Self::Initrd => "\\EFI\\DINOFORGE\\INIT.ELF",
            Self::Binpack => "\\EFI\\DINOFORGE\\BINFS.PACK",
            Self::SysConfigPrimary => "\\EFI\\DINOFORGE\\SYSCONFIG.BIN",
            Self::SysConfigLkg => "\\EFI\\DINOFORGE\\SYSCONFIG.LKG",
            Self::SysConfigPubKey => "\\EFI\\DINOFORGE\\SYSCONFIG.PUB",
            Self::BootState => "\\EFI\\DINOFORGE\\BOOT.STATE",
        }
    }

    /// Standard POSIX/FAT32 relative path (`EFI/DINOFORGE/...`).
    pub const fn posix_path(self) -> &'static str {
        match self {
            Self::MachineManifest => "EFI/DINOFORGE/MACHINE.TOML",
            Self::BootPolicy => "EFI/DINOFORGE/BOOT.POLICY",
            Self::KernelImage => "EFI/DINOFORGE/KERNEL.ELF",
            Self::KernelSignature => "EFI/DINOFORGE/KERNEL.SIG",
            Self::Initrd => "EFI/DINOFORGE/INIT.ELF",
            Self::Binpack => "EFI/DINOFORGE/BINFS.PACK",
            Self::SysConfigPrimary => "EFI/DINOFORGE/SYSCONFIG.BIN",
            Self::SysConfigLkg => "EFI/DINOFORGE/SYSCONFIG.LKG",
            Self::SysConfigPubKey => "EFI/DINOFORGE/SYSCONFIG.PUB",
            Self::BootState => "EFI/DINOFORGE/BOOT.STATE",
        }
    }
}

/// Platform memory descriptor passed from [`PlatformBootBoard`] to `BootStageCore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardMemoryRegion {
    pub base: u64,
    pub len: u64,
    pub kind: MemoryKind,
    /// True if usable/reclaimable OS RAM (counted toward `usable_ram_bytes`).
    pub is_usable_ram: bool,
    /// True if backed by physical RAM (conventional, loader, runtime, ACPI, persistent).
    pub is_ram_backed: bool,
    /// True if MMIO / device register aperture requiring device-memory page attributes.
    pub is_mmio: bool,
}

impl BoardMemoryRegion {
    pub const fn empty() -> Self {
        Self {
            base: 0,
            len: 0,
            kind: MemoryKind::Reserved,
            is_usable_ram: false,
            is_ram_backed: false,
            is_mmio: false,
        }
    }
}

/// Kernel handoff jump parameters constructed by `BootStageCore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelJumpArgs {
    /// Primary page-table root physical address (PML4 on x86_64, TTBR0 on AArch64, SATP root on RISC-V).
    pub root_phys: u64,
    /// Secondary page-table root physical address (TTBR1 on AArch64, 0 on x86_64 and RISC-V).
    pub high_root_phys: u64,
    /// 16-byte-aligned higher-half kernel stack top virtual address.
    pub stack_top_virt: u64,
    /// Higher-half virtual address of `runtime_abi::BootInfo`.
    pub boot_info_virt: u64,
    /// Physical address of `runtime_abi::BootInfo`.
    pub boot_info_phys: u64,
    /// Higher-half kernel ELF64 entry point (`e_entry`).
    pub entry_virt: u64,
}

/// CRTP board abstraction implemented by UEFI, bare-metal/DTB, and host-test boot boards.
///
/// Implementations supply architecture-specific constants, page allocation, storage loading,
/// hardware fingerprinting, and the final page-table switch + kernel jump without exposing any
/// `#[cfg(target_arch)]` or `dyn` dispatch inside `boot-stage-core`.
pub trait PlatformBootBoard: Sized {
    /// Profile-driven hardware & controller configuration generated from `profiles/*.toml`.
    fn board_config(&self) -> &BootStageConfig {
        &BootStageConfig::DEFAULT
    }

    /// Expected ELF64 `e_machine` constant (`EM_X86_64=62`, `EM_AARCH64=183`, `EM_RISCV=243`).
    fn elf_machine(&self) -> u16;

    /// 4-level page-table dialect used to construct page tables for the target CPU.
    fn paging_dialect(&self) -> PageTableDialect;

    /// Higher-half direct map virtual offset.
    fn hhdm_offset(&self) -> u64 {
        DEFAULT_HHDM_OFFSET
    }

    /// Base hardware page size in bytes (4096).
    fn page_size(&self) -> u64 {
        DEFAULT_PAGE_SIZE
    }

    /// Early UART physical/port base and controller type for kernel early console.
    fn early_uart(&self) -> (u64, EarlyUartKind);

    /// Emits a boot diagnostic message to the board's serial/debug console.
    fn log_str(&mut self, msg: &str);

    /// Computes the 32-byte BLAKE3 hardware fingerprint for this machine.
    fn compute_hw_fingerprint(&mut self) -> [u8; 32];

    /// Computes or returns the 16-byte boot volume GUID / UUID.
    fn boot_volume_guid(&mut self) -> [u8; 16] {
        [0u8; 16]
    }

    /// Returns the firmware system table kind and physical address (ACPI RSDP or Device Tree).
    fn firmware_table(&mut self) -> (FirmwareTableKind, u64) {
        (FirmwareTableKind::None, 0)
    }

    /// Returns the active linear framebuffer descriptor, if graphics output is configured.
    fn framebuffer(&mut self) -> Option<FramebufferInfo> {
        None
    }

    /// Returns the X.509 certificate validity clock for Tier-0 verified boot.
    fn validity_clock(&self) -> ValidityClock {
        ValidityClock::MonotonicFloor(BOOT_MONOTONIC_FLOOR_UNIX)
    }

    /// Invoked when `MACHINE.TOML` hardware fingerprint verification fails.
    ///
    /// Returning `Ok(true)` indicates the board chainloaded recovery (e.g. `REFORGE.EFI`) and
    /// `BootStageCore` should stop booting the primary kernel.
    fn on_fingerprint_mismatch(&mut self) -> Result<bool, &'static str> {
        Ok(false)
    }

    /// Allocates `num_pages` contiguous, zeroed 4 KiB physical pages and returns the base physical address.
    fn alloc_zeroed_pages(&mut self, num_pages: usize) -> Result<u64, &'static str>;

    /// Translates a bootloader-accessible physical address into a host/identity pointer.
    ///
    /// # Safety
    /// Caller must ensure `phys` belongs to a valid bootloader-mapped or allocated physical range.
    unsafe fn phys_to_ptr(&self, phys: u64) -> *mut u8 {
        phys as *mut u8
    }

    /// Cleans data cache lines to Point of Unification (PoU) for freshly loaded executable code.
    fn clean_dcache_pou(&mut self, _phys: u64, _len: usize) {}

    /// Loads an artifact into bootloader-accessible memory.
    ///
    /// Returns `Ok(None)` when an optional artifact is absent.
    fn load_boot_file(&mut self, file: BootFileId) -> Result<Option<PhysSlice>, &'static str>;

    /// Writes `BOOT.STATE` (or equivalent dirty-boot counter) on a best-effort basis.
    fn write_boot_state(&mut self, _data: &[u8]) -> bool {
        false
    }

    /// Captures the current platform memory map into `out`, returning the number of regions written.
    fn memory_map_snapshot(&mut self, out: &mut [BoardMemoryRegion]) -> Result<usize, &'static str>;

    /// Finalizes firmware boot services (e.g. UEFI `ExitBootServices`) and writes the final
    /// post-exit memory map into `out`, returning the number of regions written.
    fn exit_boot_services_and_final_map(
        &mut self,
        out: &mut [BoardMemoryRegion],
    ) -> Result<usize, &'static str>;

    /// Number of 4 KiB pages reserved for the bootloader page-table `FramePool`.
    fn page_table_pool_pages(&self) -> usize {
        256
    }

    /// Number of 4 KiB pages allocated for the initial kernel stack (256 KiB).
    fn kernel_stack_pages(&self) -> usize {
        64
    }

    /// Minimum physical address span mapped into identity + HHDM windows.
    fn min_hhdm_phys_limit(&self) -> u64 {
        4u64 * 1024 * 1024 * 1024
    }

    /// Maximum physical RAM/MMIO cap for automatic HHDM window sizing.
    fn max_hhdm_phys_limit(&self) -> u64 {
        64u64 * 1024 * 1024 * 1024
    }

    /// Optional physical base address of a 64 KiB (`BOOT_LOG_HANDOFF_PAGES`) `DFBLOG01` early
    /// boot-log ring to map read-only (`R--`) at `BOOT_LOG_HANDOFF_VADDR` for the kernel.
    fn early_boot_log_phys(&self) -> Option<u64> {
        None
    }

    /// Optional physical base address of a 64 KiB (`DRAM_OPP_HANDOFF_PAGES`) CRC32-sealed
    /// `DFEMC001` `DramOppTable` to map read-only (`R--`, NX) at `DRAM_OPP_HANDOFF_VADDR`.
    fn dram_opp_handoff_phys(&self) -> Option<u64> {
        None
    }

    /// Optional hook to stage additional read-only handoff pages (such as `SYSCONFIG.BIN`)
    /// before HHDM and final `ExitBootServices`.
    fn stage_platform_handoffs(
        &mut self,
        _pt: &mut PageTableBuilder,
        _usable_ram_bytes: u64,
        _verify_outcome: &BootVerifyOutcome,
    ) -> Result<(), &'static str> {
        Ok(())
    }

    /// Activates the built page tables, switches to the higher-half stack, and jumps to
    /// `_start(boot_info_virt)`.
    fn jump_to_kernel(&mut self, args: &KernelJumpArgs) -> Result<(), &'static str>;
}

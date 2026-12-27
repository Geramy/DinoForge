use core::fmt;
use runtime_abi::{BootInfo, FingerprintMode};

use crate::addr::{CpuId, HalError, PhysAddr};
use crate::crc::crc32c_sw;
use crate::memory::{PageTable, VmRegions};

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IrqToken(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsiConfig {
    pub address: u64,
    pub data: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerInfo {
    pub irq_chip_name: &'static str,
    pub timer_name: &'static str,
    pub tick_hz: u32,
    pub ticks_per_ms: u64,
}

/// Architecture-independent task execution context (GPRs + FPU/SIMD state).
pub trait TaskContext: Sized {
    fn empty() -> Self;
    fn new_kernel_thread(entry: fn(usize) -> !, arg: usize, stack_top: u64) -> Self;
}

pub type SyscallHandler = extern "C" fn(u64, u64, u64, u64, u64, u64, u64) -> isize;

/// Zero-cost static-dispatch ISA boundary. Only one implementation is compiled per machine.
pub trait Arch {
    const NAME: &'static str;
    /// Compile-time base page size (4096 on x86_64/riscv64/generic aarch64, 16384 on Apple Silicon).
    const PAGE_SIZE: usize;
    const CACHE_LINE: usize;
    /// Minimum alignment (64B) for AVX-512 / 4xNEON / RVV-512 widest-vector & DMA buffers.
    const VECTOR_ALIGN: usize = 64;
    const HHDM_OFFSET: u64;
    const KERNEL_BASE: u64;
    /// ABI stack pointer offset on Ring-3/EL0/U-mode entry (`8` for SysV x86_64, `0` for AArch64/RISC-V).
    const USER_STACK_ENTRY_OFFSET: u64 = 0;

    type PageTable: PageTable;
    type Context: TaskContext;

    /// Hardware-accelerated CRC32C (SSE4.2 on x86_64, ARMv8 CRC32CX on aarch64, bitwise default).
    fn crc32c(data: &[u8]) -> u32 {
        crc32c_sw(data)
    }

    /// Active widest SIMD memory move width in bytes (`64` = AVX-512 / 4xNEON, `32` = AVX2, `16` = SSE2).
    fn simd_move_width_bytes() -> usize {
        8
    }

    /// Human-readable name of the active widest SIMD memory engine (e.g. `"avx512-64B"`, `"neon-64B-4xq"`).
    fn simd_move_engine_name() -> &'static str {
        "scalar-8B"
    }

    /// Widest-width hardware vectorized non-overlapping copy (defaults to max CPU vector width).
    /// # Safety
    /// `dst` and `src` must be valid for `len` bytes and non-overlapping.
    unsafe fn fast_copy(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { core::ptr::copy_nonoverlapping(src, dst, len) };
    }

    /// Widest-width hardware vectorized overlapping move (defaults to max CPU vector width).
    /// # Safety
    /// `dst` and `src` must be valid for `len` bytes.
    unsafe fn fast_move(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { core::ptr::copy(src, dst, len) };
    }

    /// Widest-width hardware vectorized zero-fill (defaults to max CPU vector width).
    /// # Safety
    /// `dst` must be valid for `len` writable bytes.
    unsafe fn fast_zero(dst: *mut u8, len: usize) {
        unsafe { core::ptr::write_bytes(dst, 0, len) };
    }

    /// Widest-width non-temporal streaming copy (`vmovntdq` / `stnp`) for DMA & framebuffer staging.
    /// Avoids polluting L1/L2 CPU caches during large memory transfers.
    /// # Safety
    /// `dst` and `src` must be valid for `len` bytes and non-overlapping.
    unsafe fn fast_stream_copy(dst: *mut u8, src: *const u8, len: usize) {
        unsafe { Self::fast_copy(dst, src, len) };
    }

    /// Arch-specific early setup (enables SIMD/XSAVE/FP state before general kernel execution).
    fn early_init();
    fn vm_regions() -> VmRegions;
    fn active_page_table() -> Self::PageTable;
    fn clear_lower_half(pt: &mut Self::PageTable);
    fn init_traps_and_timer(tick_hz: u32) -> TimerInfo;
    fn init_syscalls(handler: SyscallHandler);
    /// # Safety
    /// `entry_va` and `user_sp` must be mapped user-accessible in the active page table.
    unsafe fn enter_userspace(entry_va: u64, user_sp: u64) -> isize;
    fn exit_userspace(exit_code: isize) -> !;
    fn timer_ticks() -> u64;
    /// Registers an optional preemption/scheduler callback invoked on every hardware timer tick.
    fn register_timer_hook(_hook: fn()) {}
    /// Broadcasts a cross-CPU TLB shootdown IPI (defaults to local TLB flush on UP / unsupported targets).
    fn flush_tlb_shootdown_ipi() {
        Self::PageTable::flush_all_local();
    }
    fn allocate_msi(target: CpuId, vector: u8) -> MsiConfig;
    /// # Safety
    /// Both `old` and `new` must point to valid, aligned `Self::Context` instances with valid stacks.
    unsafe fn switch_context(old: *mut Self::Context, new: *const Self::Context);
    fn cpu_id() -> CpuId;
    /// Sets the hardware user-mode Thread-Local Storage base (`IA32_FS_BASE` / `TPIDR_EL0` / `tp`).
    fn set_user_tls(_base: u64) {}
    /// Reads the hardware user-mode Thread-Local Storage base (`IA32_FS_BASE` / `TPIDR_EL0` / `tp`).
    fn get_user_tls() -> u64 {
        0
    }
    /// Brings up a secondary CPU core / hart at the given physical entry address.
    fn start_secondary_core(_core_id: CpuId, _entry_phys: u64) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
    fn disable_irqs();
    fn enable_irqs();
    fn halt_once();
    fn halt_loop() -> !;
    fn spin_hint();
}

pub trait IrqController {
    fn enable_irq(&mut self, irq: u32);
    fn disable_irq(&mut self, irq: u32);
    fn acknowledge(&mut self) -> Option<IrqToken>;
    fn end_of_interrupt(&mut self, token: IrqToken);
    fn allocate_msi(&mut self, target: CpuId) -> Result<MsiConfig, HalError>;
    fn send_ipi(&mut self, target: CpuId, vector: u8);
}

/// Hardware IOMMU abstraction (Intel VT-d, AMD-Vi, ARM SMMU, Apple DART).
pub trait Iommu {
    fn map_dma(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError>;
    fn unmap_dma(&mut self, domain_id: u32, iova: u64, len: usize) -> Result<(), HalError>;
    fn flush_iotlb(&mut self, domain_id: u32);
}

pub trait MonotonicClock {
    fn now_ticks(&self) -> u64;
    fn ticks_per_sec(&self) -> u64;
    fn now_ns(&self) -> u64 {
        let freq = self.ticks_per_sec();
        if freq == 0 {
            return 0;
        }
        ((self.now_ticks() as u128 * 1_000_000_000u128) / freq as u128) as u64
    }
}

pub trait CpuTimer {
    fn arm_oneshot_ns(&mut self, delta_ns: u64);
    fn disarm(&mut self);
}

pub trait ConsoleWriter {
    fn write_str(&mut self, s: &str);
}

/// Compile-time machine constants generated into `machine_cfg` from `machine.toml`.
pub trait PlatformInfo {
    const MACHINE_ID: &'static str;
    const TARGET_CPU: &'static str;
    const NUM_CORES: usize;
    const PAGE_SIZE: usize;
    const CACHE_LINE_BYTES: usize;
    const PAGING_LEVELS: usize;
    const DMA_COHERENT: bool;
    const FINGERPRINT_MODE: FingerprintMode;
    const KERNEL_CORES_MASK: u64;
    const USER_CORES_MASK: u64;
    const ALLOW_EXCLUSIVE_PINNING: bool;
    const REBAR_SPARSE_APERTURE: bool;
    const VIRTUAL_MMIO_BRIDGE: bool;
    const ROOT_FS: &'static str;
    const VPP_ENABLED: bool;
    const PROTOCOL_STUDIO_ENABLED: bool;
    const LOOM_ENABLED: bool;
}

/// Concrete machine device bundle generated by `forge/codegen` (zero `dyn` vtables).
pub trait PlatformDevices {
    type Info: PlatformInfo;
    type BootBlock: BlockDevice;

    fn init(boot_info: &BootInfo) -> Self;
    fn write_console(&mut self, s: &str);
    fn read_console_byte(&mut self) -> Option<u8> {
        None
    }
    fn boot_block_mut(&mut self) -> Option<&mut Self::BootBlock> {
        None
    }
    fn net_mac(&self) -> Option<[u8; 6]> {
        None
    }
    fn net_tx_frame(&mut self, _frame: &[u8]) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
    fn net_rx_poll(&mut self, _out: &mut [u8]) -> Result<Option<usize>, HalError> {
        Ok(None)
    }
    fn device_table(&self) -> &'static [runtime_abi::syscall::DeviceRecord] {
        &[]
    }
}

/// Block device trait used by storage drivers (`virtio-blk`, `nvme`) and `DinoFS`.
pub trait BlockDevice {
    fn sector_size(&self) -> u32;
    fn sector_count(&self) -> u64;
    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError>;
    fn write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError>;
    fn flush(&mut self) -> Result<(), HalError> {
        Ok(())
    }
}

/// Null block device used when a machine manifest defines no fixed block controller.
pub struct NullBlockDevice;

impl BlockDevice for NullBlockDevice {
    fn sector_size(&self) -> u32 {
        0
    }
    fn sector_count(&self) -> u64 {
        0
    }
    fn read_sector(&mut self, _lba: u64, _buf: &mut [u8]) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
    fn write_sector(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }
}

/// Zero-cost 8-bit register bus trait keeping x86 PIO strictly inside `kernel/arch/x86_64`.
pub trait RegBus8 {
    fn read8(&self, offset: u64) -> u8;
    fn write8(&self, offset: u64, val: u8);
}

/// Universal MMIO 8-bit register bus (ARM64, RISC-V, modern x86_64 MMIO devices).
#[derive(Clone, Copy)]
pub struct MmioBus8 {
    base: u64,
}

impl MmioBus8 {
    pub const fn new(base: u64) -> Self {
        Self { base }
    }
}

impl RegBus8 for MmioBus8 {
    #[inline]
    fn read8(&self, offset: u64) -> u8 {
        unsafe { core::ptr::read_volatile((self.base + offset) as *const u8) }
    }

    #[inline]
    fn write8(&self, offset: u64, val: u8) {
        unsafe { core::ptr::write_volatile((self.base + offset) as *mut u8, val) };
    }
}

/// `core::fmt::Write` adapter over any static `PlatformDevices`.
pub struct PlatformConsole<'a, P: PlatformDevices>(pub &'a mut P);

impl<P: PlatformDevices> fmt::Write for PlatformConsole<'_, P> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.write_console(s);
        Ok(())
    }
}

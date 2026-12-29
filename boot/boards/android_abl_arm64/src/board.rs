//! `AndroidAblBoard`: CRTP `PlatformBootBoard` leaf for Qualcomm ABL / `fastboot boot` v4.

use boot_stage_core::{
    BoardMemoryRegion, BootFileId, BootStageConfig, DEFAULT_HHDM_OFFSET, EM_AARCH64,
    KernelJumpArgs, PageTableDialect, PhysSlice, PlatformBootBoard, derive_hw_fingerprint,
};
use runtime_abi::{EarlyUartKind, FirmwareTableKind, FramebufferInfo, MemoryKind, PixelFormat};

use crate::fdt::{AblDeviceTree, FdtError, parse_abl_fdt, parse_abl_fdt_from_ptr};
use crate::mmio::{AndroidUartKind, EarlySerialConsole, MmioRegion, MockUartSink};
use crate::paging::clean_dcache_pou_range;
use crate::payload::ParsedStubPayload;

/// CRTP `PlatformBootBoard` implementation for Android ABL (`x0 = dtb_phys`) targets.
pub struct AndroidAblBoard<'a> {
    config: &'static BootStageConfig,
    pub dtb_phys: u64,
    pub fdt: AblDeviceTree,
    pub console: EarlySerialConsole,
    pub mock_uart: Option<MockUartSink>,
    pub payload: Option<ParsedStubPayload<'a>>,
    alloc_base_phys: u64,
    alloc_next_phys: u64,
    alloc_end_phys: u64,
    virt_bias: i64,
    pub simulate_jump: bool,
    pub last_jump: Option<KernelJumpArgs>,
}

impl<'a> AndroidAblBoard<'a> {
    /// Initializes from live ABL-passed `x0` DTB pointer and a bare-metal physical page arena.
    ///
    /// # Safety
    /// `dtb_phys` must point to a valid FDT blob and `[arena_phys, arena_phys + arena_bytes)`
    /// must be identity-mapped writable RAM.
    pub unsafe fn from_dtb_ptr(
        dtb_phys: u64,
        config: &'static BootStageConfig,
        payload: Option<ParsedStubPayload<'a>>,
        arena_phys: u64,
        arena_bytes: usize,
    ) -> Result<Self, FdtError> {
        let fdt = unsafe { parse_abl_fdt_from_ptr(dtb_phys)? };
        Ok(Self::build(
            config,
            dtb_phys,
            fdt,
            payload,
            arena_phys,
            arena_bytes,
            0,
            true,
            false,
        ))
    }

    /// Initializes from an in-memory DTB + host test arena (detached MMIO + simulated jump).
    pub fn from_host_test(
        dtb_bytes: &[u8],
        emulated_dtb_phys: u64,
        config: &'static BootStageConfig,
        payload: Option<ParsedStubPayload<'a>>,
        arena_buf: &mut [u8],
        emulated_arena_phys: u64,
    ) -> Result<Self, FdtError> {
        let fdt = parse_abl_fdt(dtb_bytes)?;
        let bias = (arena_buf.as_mut_ptr() as i128 - emulated_arena_phys as i128) as i64;
        let mut board = Self::build(
            config,
            emulated_dtb_phys,
            fdt,
            payload,
            emulated_arena_phys,
            arena_buf.len() & !0xfff,
            bias,
            false,
            true,
        );
        board.mock_uart = Some(MockUartSink::new());
        Ok(board)
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        config: &'static BootStageConfig,
        dtb_phys: u64,
        fdt: AblDeviceTree,
        payload: Option<ParsedStubPayload<'a>>,
        arena_phys: u64,
        arena_bytes: usize,
        virt_bias: i64,
        attach_live_mmio: bool,
        simulate_jump: bool,
    ) -> Self {
        let console = match fdt.uart_mmio {
            Some(region) if attach_live_mmio => EarlySerialConsole::new(region, fdt.uart_kind),
            _ => EarlySerialConsole::new(MmioRegion::detached(), AndroidUartKind::None),
        };
        Self {
            config,
            dtb_phys,
            fdt,
            console,
            mock_uart: None,
            payload,
            alloc_base_phys: arena_phys,
            alloc_next_phys: arena_phys,
            alloc_end_phys: arena_phys.saturating_add(arena_bytes as u64),
            virt_bias,
            simulate_jump,
            last_jump: None,
        }
    }

    pub fn detach_mmio_for_test(&mut self) {
        self.console.region = MmioRegion::detached();
    }

    fn stage_bytes_in_arena(&mut self, bytes: &[u8]) -> Result<PhysSlice, &'static str> {
        let pages = bytes.len().max(1).div_ceil(4096);
        let phys = self.alloc_zeroed_pages(pages)?;
        unsafe {
            let dst = self.phys_to_ptr(phys);
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        }
        Ok(PhysSlice::new(phys, bytes.len()))
    }

    fn fb_from_config(&self) -> Option<FramebufferInfo> {
        let d = &self.config.display;
        if !d.enabled || d.framebuffer_base == 0 || d.width == 0 || d.height == 0 {
            return None;
        }
        let bpp = (d.bpp.max(16) / 8) as u32;
        let stride_pixels = if d.stride_pixels > 0 {
            d.stride_pixels
        } else {
            d.width
        };
        Some(FramebufferInfo {
            phys_base: d.framebuffer_base,
            virt_base: DEFAULT_HHDM_OFFSET.saturating_add(d.framebuffer_base),
            size_bytes: (stride_pixels as u64)
                .saturating_mul(bpp as u64)
                .saturating_mul(d.height as u64),
            width: d.width,
            height: d.height,
            stride_pixels,
            pixel_format: PixelFormat::Bgr888,
        })
    }
}

impl<'a> PlatformBootBoard for AndroidAblBoard<'a> {
    fn board_config(&self) -> &BootStageConfig {
        self.config
    }

    fn elf_machine(&self) -> u16 {
        EM_AARCH64
    }

    fn paging_dialect(&self) -> PageTableDialect {
        PageTableDialect::AArch64
    }

    fn early_uart(&self) -> (u64, EarlyUartKind) {
        match self.fdt.uart_mmio.and_then(|m| m.base) {
            Some(base) => (base, self.fdt.uart_kind.to_abi()),
            None => (0, EarlyUartKind::None),
        }
    }

    fn log_str(&mut self, msg: &str) {
        let mock = self.mock_uart.as_mut();
        self.console.write_str(msg, mock);
    }

    fn compute_hw_fingerprint(&mut self) -> [u8; 32] {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let midr: u64;
            unsafe { core::arch::asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack)) };
            return derive_hw_fingerprint("aarch64", &midr.to_le_bytes());
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        derive_hw_fingerprint("aarch64-abl", self.config.profile_id.as_bytes())
    }

    fn firmware_table(&mut self) -> (FirmwareTableKind, u64) {
        (FirmwareTableKind::DeviceTree, self.dtb_phys)
    }

    fn framebuffer(&mut self) -> Option<FramebufferInfo> {
        self.fdt
            .framebuffer
            .map(|f| f.to_framebuffer_info(DEFAULT_HHDM_OFFSET))
            .or_else(|| self.fb_from_config())
    }

    fn alloc_zeroed_pages(&mut self, num_pages: usize) -> Result<u64, &'static str> {
        let bytes = (num_pages as u64)
            .checked_mul(4096)
            .ok_or("allocation size overflow")?;
        let next = self
            .alloc_next_phys
            .checked_add(bytes)
            .ok_or("arena address overflow")?;
        if next > self.alloc_end_phys {
            return Err("AndroidAblBoard physical arena exhausted");
        }
        let phys = self.alloc_next_phys;
        self.alloc_next_phys = next;
        unsafe { core::ptr::write_bytes(self.phys_to_ptr(phys), 0, bytes as usize) };
        Ok(phys)
    }

    unsafe fn phys_to_ptr(&self, phys: u64) -> *mut u8 {
        if phys >= self.alloc_base_phys && phys < self.alloc_end_phys {
            ((phys as i128 + self.virt_bias as i128) as u64) as *mut u8
        } else {
            phys as *mut u8
        }
    }

    fn clean_dcache_pou(&mut self, phys: u64, len: usize) {
        let ptr = unsafe { self.phys_to_ptr(phys) } as u64;
        clean_dcache_pou_range(ptr, len);
    }

    fn load_boot_file(&mut self, file: BootFileId) -> Result<Option<PhysSlice>, &'static str> {
        let Some(p) = self.payload else {
            return Ok(None);
        };
        match file {
            BootFileId::KernelImage => self.stage_bytes_in_arena(p.kernel_elf).map(Some),
            BootFileId::KernelSignature => match p.kernel_sig {
                Some(b) => self.stage_bytes_in_arena(b).map(Some),
                None => Ok(None),
            },
            BootFileId::Initrd => match p.init_elf {
                Some(b) => self.stage_bytes_in_arena(b).map(Some),
                None => match (self.fdt.chosen.initrd_start, self.fdt.chosen.initrd_size()) {
                    (Some(base), Some(sz)) if sz > 0 => Ok(Some(PhysSlice::new(base, sz as usize))),
                    _ => Ok(None),
                },
            },
            BootFileId::Binpack => match p.binfs_pack {
                Some(b) => self.stage_bytes_in_arena(b).map(Some),
                None => match (self.fdt.chosen.initrd_start, self.fdt.chosen.initrd_size()) {
                    (Some(base), Some(sz)) if sz > 0 => Ok(Some(PhysSlice::new(base, sz as usize))),
                    _ => Ok(None),
                },
            },
            BootFileId::SysConfigPrimary => match p.sysconfig {
                Some(b) => self.stage_bytes_in_arena(b).map(Some),
                None => Ok(None),
            },
            BootFileId::BootPolicy => match p.boot_policy {
                Some(b) => self.stage_bytes_in_arena(b).map(Some),
                None => Ok(None),
            },
            BootFileId::MachineManifest
            | BootFileId::SysConfigLkg
            | BootFileId::SysConfigPubKey
            | BootFileId::BootState => Ok(None),
        }
    }

    fn memory_map_snapshot(&mut self, out: &mut [BoardMemoryRegion]) -> Result<usize, &'static str> {
        let mut n = 0usize;
        for r in self.fdt.memory_slice() {
            if n >= out.len() {
                break;
            }
            out[n] = BoardMemoryRegion {
                base: r.base,
                len: r.size,
                kind: MemoryKind::Usable,
                is_usable_ram: true,
                is_ram_backed: true,
                is_mmio: false,
            };
            n += 1;
        }
        if n == 0 && self.config.memory_training.enabled && self.config.memory_training.max_size_mib > 0 {
            out[n] = BoardMemoryRegion {
                base: self.config.memory_training.dram_base,
                len: (self.config.memory_training.max_size_mib as u64) * 1024 * 1024,
                kind: MemoryKind::Usable,
                is_usable_ram: true,
                is_ram_backed: true,
                is_mmio: false,
            };
            n += 1;
        }
        for r in self.fdt.reserved_slice() {
            if n >= out.len() {
                break;
            }
            out[n] = BoardMemoryRegion {
                base: r.base,
                len: r.size,
                kind: MemoryKind::Reserved,
                is_usable_ram: false,
                is_ram_backed: true,
                is_mmio: false,
            };
            n += 1;
        }
        if let Some(uart) = self.fdt.uart_mmio
            && let Some(base) = uart.base
            && n < out.len()
        {
            out[n] = BoardMemoryRegion {
                base,
                len: uart.size.max(4096),
                kind: MemoryKind::Mmio,
                is_usable_ram: false,
                is_ram_backed: false,
                is_mmio: true,
            };
            n += 1;
        }
        if let Some(fb) = self.framebuffer()
            && n < out.len()
        {
            out[n] = BoardMemoryRegion {
                base: fb.phys_base,
                len: fb.size_bytes.max(4096),
                kind: MemoryKind::Framebuffer,
                is_usable_ram: false,
                is_ram_backed: false,
                is_mmio: false,
            };
            n += 1;
        }
        Ok(n)
    }

    fn exit_boot_services_and_final_map(
        &mut self,
        out: &mut [BoardMemoryRegion],
    ) -> Result<usize, &'static str> {
        self.memory_map_snapshot(out)
    }

    fn jump_to_kernel(&mut self, args: &KernelJumpArgs) -> Result<(), &'static str> {
        self.last_jump = Some(*args);
        if self.simulate_jump {
            return Ok(());
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        unsafe {
            crate::paging::jump_to_kernel(
                args.root_phys,
                args.high_root_phys,
                args.stack_top_virt,
                args.boot_info_virt,
                args.entry_virt,
            );
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        Err("live AArch64 kernel jump unavailable on host target")
    }
}

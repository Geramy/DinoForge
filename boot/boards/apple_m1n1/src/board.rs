//! `AppleM1n1Board`: CRTP `PlatformBootBoard` leaf for Apple Silicon `m1n1` / ADT chainload.

use boot_stage_core::{
    BoardMemoryRegion, BootFileId, BootStageConfig, BootVerifyOutcome, DEFAULT_HHDM_OFFSET,
    EM_AARCH64, KernelJumpArgs, PageTableBuilder, PageTableDialect, PhysSlice, PlatformBootBoard,
    RamdiskTarView, derive_hw_fingerprint,
};
use runtime_abi::{EarlyUartKind, FirmwareTableKind, FramebufferInfo, MemoryKind, PixelFormat};

use crate::adt::{AdtError, AdtMemoryRange, AppleBootArgs, ParsedAdt};
use crate::adt_parse::parse_adt;
use crate::devices::{AicEarlyController, DartEarlyController, DcpSimpleFbHandoff};
use crate::mmio::{AppleS5lUart, MockMmioBank};
use crate::paging::clean_dcache_pou_range;

/// Apple Silicon `m1n1` / ADT chainload board implementing [`PlatformBootBoard`].
pub struct AppleM1n1Board<'a> {
    config: &'static BootStageConfig,
    pub adt_phys: u64,
    pub adt: ParsedAdt,
    pub uart: AppleS5lUart,
    pub aic: Option<AicEarlyController>,
    pub dcp_fb: Option<DcpSimpleFbHandoff>,
    pub ramdisk: Option<RamdiskTarView<'a>>,
    pub kernel_elf: Option<&'a [u8]>,
    pub kernel_sig: Option<&'a [u8]>,
    pub mock_uart: Option<MockMmioBank>,
    pub mock_aic: Option<MockMmioBank>,
    pub mock_dart: Option<MockMmioBank>,
    alloc_base_phys: u64,
    alloc_next_phys: u64,
    alloc_end_phys: u64,
    virt_bias: i64,
    pub simulate_jump: bool,
    pub last_jump: Option<KernelJumpArgs>,
    pub darts_probed: usize,
}

impl<'a> AppleM1n1Board<'a> {
    /// Initializes from `AppleBootArgs` + raw ADT slice + live physical page arena.
    pub fn from_boot_args_and_adt(
        config: &'static BootStageConfig,
        boot_args: Option<&AppleBootArgs>,
        adt_bytes: &[u8],
        adt_phys: u64,
        arena_phys: u64,
        arena_bytes: usize,
        attach_live_mmio: bool,
    ) -> Result<Self, AdtError> {
        let adt = Self::parse_combined_adt(boot_args, adt_bytes)?;
        Ok(Self::build(
            config,
            adt,
            adt_phys,
            arena_phys,
            arena_bytes,
            0,
            attach_live_mmio,
            false,
        ))
    }

    /// Initializes in detached host-test mode backed by an arena byte slice.
    pub fn from_host_test(
        config: &'static BootStageConfig,
        boot_args: Option<&AppleBootArgs>,
        adt_bytes: &[u8],
        adt_phys: u64,
        arena_buf: &mut [u8],
        emulated_arena_phys: u64,
    ) -> Result<Self, AdtError> {
        let adt = Self::parse_combined_adt(boot_args, adt_bytes)?;
        let bias = (arena_buf.as_mut_ptr() as i128 - emulated_arena_phys as i128) as i64;
        let mut board = Self::build(
            config,
            adt,
            adt_phys,
            emulated_arena_phys,
            arena_buf.len() & !0xfff,
            bias,
            false,
            true,
        );
        board.mock_uart = Some(MockMmioBank::new());
        board.mock_aic = Some(MockMmioBank::new());
        board.mock_dart = Some(MockMmioBank::new());
        Ok(board)
    }

    fn parse_combined_adt(
        boot_args: Option<&AppleBootArgs>,
        adt_bytes: &[u8],
    ) -> Result<ParsedAdt, AdtError> {
        let mut adt = parse_adt(adt_bytes)?;
        if let Some(ba) = boot_args {
            if adt.memory_range_count == 0 && ba.mem_size > 0 {
                adt.memory_ranges[0] = AdtMemoryRange {
                    base: ba.phys_base,
                    size: ba.mem_size,
                };
                adt.memory_range_count = 1;
            }
            if let Some(video_fb) = ba.video.to_simple_fb() {
                adt.simple_fb = Some(video_fb);
            }
        }
        Ok(adt)
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        config: &'static BootStageConfig,
        adt: ParsedAdt,
        adt_phys: u64,
        arena_phys: u64,
        arena_bytes: usize,
        virt_bias: i64,
        attach_live_mmio: bool,
        simulate_jump: bool,
    ) -> Self {
        let uart = AppleS5lUart::new(if attach_live_mmio { adt.uart0 } else { None });
        let aic = adt
            .aic
            .map(|desc| AicEarlyController::new(desc, attach_live_mmio));
        let dcp_fb = adt.simple_fb.map(|simple_fb| DcpSimpleFbHandoff {
            simple_fb,
            dcp_mailbox: if attach_live_mmio { adt.dcp_mailbox } else { None },
        });
        Self {
            config,
            adt_phys,
            adt,
            uart,
            aic,
            dcp_fb,
            ramdisk: None,
            kernel_elf: None,
            kernel_sig: None,
            mock_uart: None,
            mock_aic: None,
            mock_dart: None,
            alloc_base_phys: arena_phys,
            alloc_next_phys: arena_phys,
            alloc_end_phys: arena_phys.saturating_add(arena_bytes as u64),
            virt_bias,
            simulate_jump,
            last_jump: None,
            darts_probed: 0,
        }
    }

    pub fn with_ramdisk(mut self, tar_bytes: &'a [u8]) -> Self {
        self.ramdisk = Some(RamdiskTarView::new(tar_bytes));
        self
    }

    pub fn with_kernel(mut self, kernel_elf: &'a [u8], kernel_sig: Option<&'a [u8]>) -> Self {
        self.kernel_elf = Some(kernel_elf);
        self.kernel_sig = kernel_sig;
        self
    }

    pub fn detach_mmio_for_test(&mut self) {
        self.uart.mmio = None;
        if let Some(ref mut aic) = self.aic {
            aic.detach();
        }
        if let Some(ref mut fb) = self.dcp_fb {
            fb.dcp_mailbox = None;
        }
    }

    fn stage_bytes(&mut self, bytes: &[u8]) -> Result<PhysSlice, &'static str> {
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
        let stride_pixels = if d.stride_pixels > 0 { d.stride_pixels } else { d.width };
        Some(FramebufferInfo {
            phys_base: d.framebuffer_base,
            virt_base: DEFAULT_HHDM_OFFSET.saturating_add(d.framebuffer_base),
            size_bytes: (stride_pixels as u64).saturating_mul(bpp as u64).saturating_mul(d.height as u64),
            width: d.width,
            height: d.height,
            stride_pixels,
            pixel_format: PixelFormat::Bgr888,
        })
    }
}

impl<'a> PlatformBootBoard for AppleM1n1Board<'a> {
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
        match self.adt.uart0.and_then(|m| m.base) {
            Some(base) => (base, EarlyUartKind::Ns16550Mmio),
            None => (0, EarlyUartKind::None),
        }
    }

    fn log_str(&mut self, msg: &str) {
        let mock = self.mock_uart.as_mut();
        self.uart.write_str(msg, mock);
    }

    fn compute_hw_fingerprint(&mut self) -> [u8; 32] {
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let midr: u64;
            unsafe { core::arch::asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack)) };
            return derive_hw_fingerprint("aarch64-apple", &midr.to_le_bytes());
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        derive_hw_fingerprint("aarch64-apple", self.config.profile_id.as_bytes())
    }

    fn firmware_table(&mut self) -> (FirmwareTableKind, u64) {
        (FirmwareTableKind::DeviceTree, self.adt_phys)
    }

    fn framebuffer(&mut self) -> Option<FramebufferInfo> {
        self.dcp_fb
            .as_ref()
            .map(|fb| fb.to_abi(DEFAULT_HHDM_OFFSET))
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
            return Err("AppleM1n1Board physical arena exhausted");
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
        if matches!(file, BootFileId::KernelImage)
            && let Some(k) = self.kernel_elf
        {
            return self.stage_bytes(k).map(Some);
        }
        if matches!(file, BootFileId::KernelSignature)
            && let Some(sig) = self.kernel_sig
        {
            return self.stage_bytes(sig).map(Some);
        }
        if let Some(tar) = self.ramdisk
            && let Some(hit) = tar.load_boot_file(self, file)?
        {
            return Ok(Some(hit));
        }
        if matches!(file, BootFileId::Initrd | BootFileId::Binpack)
            && let Some(r) = self.adt.initrd_range
            && r.size > 0
        {
            return Ok(Some(PhysSlice::new(r.base, r.size as usize)));
        }
        Ok(None)
    }

    fn memory_map_snapshot(&mut self, out: &mut [BoardMemoryRegion]) -> Result<usize, &'static str> {
        let mut n = 0usize;
        let push = |out: &mut [BoardMemoryRegion], n: &mut usize, base, len, kind, ram, mmio| {
            if *n < out.len() {
                out[*n] = BoardMemoryRegion { base, len, kind, is_usable_ram: ram, is_ram_backed: ram, is_mmio: mmio };
                *n += 1;
            }
        };
        for r in self.adt.memory_slice() {
            push(out, &mut n, r.base, r.size, MemoryKind::Usable, true, false);
        }
        if let Some(ref aic) = self.aic && let Some(base) = aic.desc.mmio.base {
            push(out, &mut n, base, aic.desc.mmio.size.max(4096), MemoryKind::Mmio, false, true);
        }
        for d in self.adt.darts_slice() {
            if let Some(base) = d.mmio.base {
                push(out, &mut n, base, d.mmio.size.max(4096), MemoryKind::Mmio, false, true);
            }
        }
        if let Some(fb) = self.framebuffer() {
            push(out, &mut n, fb.phys_base, fb.size_bytes.max(4096), MemoryKind::Framebuffer, false, false);
        }
        Ok(n)
    }

    fn exit_boot_services_and_final_map(
        &mut self,
        out: &mut [BoardMemoryRegion],
    ) -> Result<usize, &'static str> {
        self.memory_map_snapshot(out)
    }

    fn stage_platform_handoffs(
        &mut self,
        _pt: &mut PageTableBuilder,
        _usable_ram_bytes: u64,
        _verify_outcome: &BootVerifyOutcome,
    ) -> Result<(), &'static str> {
        if let Some(ref aic) = self.aic {
            let _ = aic.init_early(self.mock_aic.as_mut());
        }
        let attach_live = !self.simulate_jump;
        let mut probed = 0usize;
        for desc in self.adt.darts_slice() {
            let ctrl = DartEarlyController::new(*desc, attach_live);
            let _ = ctrl.probe_and_flush(self.mock_dart.as_mut());
            probed += 1;
        }
        self.darts_probed = probed;
        Ok(())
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
                false,
            );
        }
        #[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
        Err("live AArch64 kernel jump unavailable on host target")
    }
}

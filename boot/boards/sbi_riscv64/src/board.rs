//! `SbiRiscv64Board`: CRTP `PlatformBootBoard` leaf for RISC-V OpenSBI (`a0 = hartid`, `a1 = dtb_ptr`).

use boot_stage_core::{
    BoardMemoryRegion, BootFileId, BootStageConfig, BootVerifyOutcome, DEFAULT_HHDM_OFFSET,
    EM_RISCV, KernelJumpArgs, PageTableBuilder, PageTableDialect, PhysSlice, PlatformBootBoard,
    RamdiskTarView, derive_hw_fingerprint,
};
use runtime_abi::{EarlyUartKind, FirmwareTableKind, FramebufferInfo, MemoryKind, PixelFormat};

use crate::fdt::{FdtError, RiscvDeviceTree, parse_riscv_fdt, parse_riscv_fdt_from_ptr};
use crate::mmio::{MockMmioBank, Ns16550Uart, PlicEarly};
use crate::sbi::{MockSbiState, sbi_console_write_str, sbi_hart_start};

/// RISC-V 64-bit OpenSBI boot board (`a0 = hartid`, `a1 = dtb_ptr`) implementing [`PlatformBootBoard`].
pub struct SbiRiscv64Board<'a> {
    config: &'static BootStageConfig,
    pub boot_hartid: usize,
    pub dtb_phys: u64,
    pub fdt: RiscvDeviceTree,
    pub uart: Ns16550Uart,
    pub plic: PlicEarly,
    pub ramdisk: Option<RamdiskTarView<'a>>,
    pub kernel_elf: Option<&'a [u8]>,
    pub kernel_sig: Option<&'a [u8]>,
    pub mock_sbi: Option<MockSbiState>,
    pub mock_uart: Option<MockMmioBank>,
    pub mock_plic: Option<MockMmioBank>,
    alloc_base_phys: u64,
    alloc_next_phys: u64,
    alloc_end_phys: u64,
    virt_bias: i64,
    pub simulate_jump: bool,
    pub last_jump: Option<KernelJumpArgs>,
}

impl<'a> SbiRiscv64Board<'a> {
    /// Initializes from OpenSBI boot registers `(a0 = hartid, a1 = dtb_ptr)` and live arena.
    ///
    /// # Safety
    /// `dtb_phys` must point to a valid mapped FDT blob and `[arena_phys, arena_phys + arena_bytes)`
    /// must be identity-mapped writable RAM.
    pub unsafe fn from_opensbi_ptr(
        config: &'static BootStageConfig,
        hartid: usize,
        dtb_phys: u64,
        arena_phys: u64,
        arena_bytes: usize,
        attach_live_mmio: bool,
    ) -> Result<Self, FdtError> {
        let fdt = unsafe { parse_riscv_fdt_from_ptr(dtb_phys, DEFAULT_HHDM_OFFSET)? };
        Ok(Self::build(
            config,
            hartid,
            dtb_phys,
            fdt,
            arena_phys,
            arena_bytes,
            0,
            attach_live_mmio,
            false,
        ))
    }

    /// Initializes in detached host-test mode backed by an in-memory DTB + arena slice.
    pub fn from_host_test(
        config: &'static BootStageConfig,
        hartid: usize,
        dtb_bytes: &[u8],
        emulated_dtb_phys: u64,
        arena_buf: &mut [u8],
        emulated_arena_phys: u64,
    ) -> Result<Self, FdtError> {
        let fdt = parse_riscv_fdt(dtb_bytes, DEFAULT_HHDM_OFFSET)?;
        let bias = (arena_buf.as_mut_ptr() as i128 - emulated_arena_phys as i128) as i64;
        let mut board = Self::build(
            config,
            hartid,
            emulated_dtb_phys,
            fdt,
            emulated_arena_phys,
            arena_buf.len() & !0xfff,
            bias,
            false,
            true,
        );
        board.mock_sbi = Some(MockSbiState::new());
        board.mock_uart = Some(MockMmioBank::new());
        board.mock_plic = Some(MockMmioBank::new());
        Ok(board)
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        config: &'static BootStageConfig,
        hartid: usize,
        dtb_phys: u64,
        fdt: RiscvDeviceTree,
        arena_phys: u64,
        arena_bytes: usize,
        virt_bias: i64,
        attach_live_mmio: bool,
        simulate_jump: bool,
    ) -> Self {
        let uart = Ns16550Uart::new(
            if attach_live_mmio { fdt.uart } else { None },
            fdt.uart_reg_shift,
        );
        let plic = PlicEarly::new(if attach_live_mmio { fdt.plic } else { None });
        Self {
            config,
            boot_hartid: hartid,
            dtb_phys,
            fdt,
            uart,
            plic,
            ramdisk: None,
            kernel_elf: None,
            kernel_sig: None,
            mock_sbi: None,
            mock_uart: None,
            mock_plic: None,
            alloc_base_phys: arena_phys,
            alloc_next_phys: arena_phys,
            alloc_end_phys: arena_phys.saturating_add(arena_bytes as u64),
            virt_bias,
            simulate_jump,
            last_jump: None,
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
        self.plic.mmio = None;
    }

    /// Starts secondary harts via OpenSBI HSM (`hart_start`).
    pub fn wake_secondary_harts(&mut self, entry_phys: u64, opaque: u64) -> usize {
        let mut woken = 0usize;
        for hart in 0..self.fdt.cpu_count {
            if hart == self.boot_hartid {
                continue;
            }
            if sbi_hart_start(hart, entry_phys, opaque, self.mock_sbi.as_mut()).is_ok() {
                woken += 1;
            }
        }
        woken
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

impl<'a> PlatformBootBoard for SbiRiscv64Board<'a> {
    fn board_config(&self) -> &BootStageConfig {
        self.config
    }

    fn elf_machine(&self) -> u16 {
        EM_RISCV
    }

    fn paging_dialect(&self) -> PageTableDialect {
        PageTableDialect::Riscv64Sv48
    }

    fn early_uart(&self) -> (u64, EarlyUartKind) {
        match self.fdt.uart.and_then(|u| u.base) {
            Some(base) => (base, EarlyUartKind::Ns16550Mmio),
            None => (0, EarlyUartKind::None),
        }
    }

    fn log_str(&mut self, msg: &str) {
        sbi_console_write_str(msg, self.mock_sbi.as_mut());
        if self.uart.mmio.is_some() || self.mock_uart.is_some() {
            self.uart.write_str(msg, self.mock_uart.as_mut());
        }
    }

    fn compute_hw_fingerprint(&mut self) -> [u8; 32] {
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        {
            let satp: u64;
            unsafe { core::arch::asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack)) };
            return derive_hw_fingerprint("riscv64", &satp.to_le_bytes());
        }
        #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
        derive_hw_fingerprint("riscv64-sbi", self.config.profile_id.as_bytes())
    }

    fn firmware_table(&mut self) -> (FirmwareTableKind, u64) {
        (FirmwareTableKind::DeviceTree, self.dtb_phys)
    }

    fn framebuffer(&mut self) -> Option<FramebufferInfo> {
        self.fdt.framebuffer.or_else(|| self.fb_from_config())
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
            return Err("SbiRiscv64Board physical arena exhausted");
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
            && let (Some(base), Some(sz)) = (self.fdt.initrd_start, self.fdt.initrd_size())
            && sz > 0
        {
            return Ok(Some(PhysSlice::new(base, sz as usize)));
        }
        Ok(None)
    }

    fn memory_map_snapshot(&mut self, out: &mut [BoardMemoryRegion]) -> Result<usize, &'static str> {
        let mut n = 0usize;
        let push = |out: &mut [BoardMemoryRegion], n: &mut usize, r: BoardMemoryRegion| {
            if *n < out.len() {
                out[*n] = r;
                *n += 1;
            }
        };
        for r in self.fdt.memory_slice() {
            push(out, &mut n, BoardMemoryRegion {
                base: r.base,
                len: r.size,
                kind: MemoryKind::Usable,
                is_usable_ram: true,
                is_ram_backed: true,
                is_mmio: false,
            });
        }
        for r in self.fdt.reserved_slice() {
            push(out, &mut n, BoardMemoryRegion {
                base: r.base,
                len: r.size,
                kind: MemoryKind::Reserved,
                is_usable_ram: false,
                is_ram_backed: true,
                is_mmio: false,
            });
        }
        if let Some(uart) = self.fdt.uart
            && let Some(base) = uart.base
        {
            push(out, &mut n, BoardMemoryRegion {
                base,
                len: uart.size.max(4096),
                kind: MemoryKind::Mmio,
                is_usable_ram: false,
                is_ram_backed: false,
                is_mmio: true,
            });
        }
        if let Some(plic) = self.fdt.plic
            && let Some(base) = plic.base
        {
            push(out, &mut n, BoardMemoryRegion {
                base,
                len: plic.size.max(4096),
                kind: MemoryKind::Mmio,
                is_usable_ram: false,
                is_ram_backed: false,
                is_mmio: true,
            });
        }
        if let Some(fb) = self.framebuffer() {
            push(out, &mut n, BoardMemoryRegion {
                base: fb.phys_base,
                len: fb.size_bytes.max(4096),
                kind: MemoryKind::Framebuffer,
                is_usable_ram: false,
                is_ram_backed: false,
                is_mmio: false,
            });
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
        self.plic
            .mask_all_and_zero_threshold(self.mock_plic.as_mut());
        Ok(())
    }

    fn jump_to_kernel(&mut self, args: &KernelJumpArgs) -> Result<(), &'static str> {
        self.last_jump = Some(*args);
        if self.simulate_jump {
            return Ok(());
        }
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        unsafe {
            crate::paging::jump_to_kernel(
                args.root_phys,
                args.stack_top_virt,
                args.boot_info_virt,
                args.entry_virt,
            );
        }
        #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
        Err("live RISC-V Sv48 kernel jump unavailable on host target")
    }
}

//! `BootStageCore<B: PlatformBootBoard>` orchestration of the DinoBoot pipeline.

use alloc::{format, vec};

use runtime_abi::{BootInfo, FingerprintMode, MemoryRegion};

use crate::board::{
    BoardMemoryRegion, BootFileId, KernelJumpArgs, PhysSlice, PlatformBootBoard,
};
use crate::config::BootStageConfig;
use crate::elf_load::{ElfLoadLayout, load_elf64_segments};
use crate::handoff::{
    BootInfoParams, build_and_write_boot_info, jump_to_kernel_entry, stage_boot_log_handoff,
    stage_dram_opp_handoff, stage_verify_handoff, write_exit_memory_map,
};
use crate::paging::{FramePool, PageTableBuilder, map_hhdm_and_framebuffer};
use crate::pki_verify::{
    BootVerifyOutcome, BootVerifyPolicy, BootVerifyStatus, parse_boot_policy, verify_kernel_image,
};

const MAX_BOARD_MMAP_ENTRIES: usize = 512;
const REGIONS_HANDOFF_PAGES: usize = 8;

/// Result of running [`BootStageCore::boot`].
#[derive(Debug, Clone)]
pub enum BootStageOutcome {
    /// Board chainloaded a recovery binary (e.g. `REFORGE.EFI`) on fingerprint mismatch.
    ChainloadedRecovery,
    /// Kernel verified, mapped, and control transferred to `_start(boot_info)`.
    JumpedToKernel(BootExitSummary),
}

/// Summary captured when transferring control to the kernel.
#[derive(Debug, Clone)]
pub struct BootExitSummary {
    pub boot_info: BootInfo,
    pub verify_outcome: BootVerifyOutcome,
    pub jump_args: KernelJumpArgs,
    pub kernel_layout: ElfLoadLayout,
}

/// Arch-neutral DinoBoot stage-core driver parameterized over [`PlatformBootBoard`].
pub struct BootStageCore<B: PlatformBootBoard> {
    board: B,
}

impl<B: PlatformBootBoard> BootStageCore<B> {
    pub const fn new(board: B) -> Self {
        Self { board }
    }

    pub fn board(&self) -> &B {
        &self.board
    }

    pub fn board_mut(&mut self) -> &mut B {
        &mut self.board
    }

    pub fn config(&self) -> &BootStageConfig {
        self.board.board_config()
    }

    pub fn into_board(self) -> B {
        self.board
    }

    /// Executes the full DinoBoot stage pipeline: hardware fingerprint check, Tier-0 PKI
    /// verification, ELF64 `PT_LOAD` mapping, HHDM/MMIO/FB mapping, BootServices exit,
    /// `BootInfo` population, and jump to `_start(boot_info)`.
    pub fn boot(&mut self) -> Result<BootStageOutcome, &'static str> {
        let profile_id = self.board.board_config().profile_id;
        self.board.log_str("[boot] DinoBoot stage-core starting (profile=");
        self.board.log_str(profile_id);
        self.board.log_str(")...\n");

        let hw_fp = self.board.compute_hw_fingerprint();
        let boot_volume_guid = self.board.boot_volume_guid();

        let machine_slice = self.board.load_boot_file(BootFileId::MachineManifest)?;
        let (fp_mode, fp_matched) = match machine_slice {
            Some(s) => {
                let bytes = unsafe { self.slice_of(s) };
                let (mode, expected) = parse_manifest_fingerprint(bytes);
                let matched = match (mode, expected) {
                    (FingerprintMode::Off, _) | (_, None) => true,
                    (_, Some(exp)) => exp == hw_fp,
                };
                if !matched {
                    self.board.log_str(
                        "[boot] WARN: hardware fingerprint mismatch — invoking recovery hook...\n",
                    );
                    if self.board.on_fingerprint_mismatch()? {
                        return Ok(BootStageOutcome::ChainloadedRecovery);
                    }
                    self.board.log_str(
                        "[boot] WARN: recovery unavailable/declined — continuing kernel boot\n",
                    );
                }
                (mode, matched)
            }
            None => (FingerprintMode::Off, true),
        };

        let policy_slice = self.board.load_boot_file(BootFileId::BootPolicy)?;
        let verify_policy = {
            let policy_bytes = policy_slice.map(|s| unsafe { self.slice_of(s) });
            let machine_bytes = machine_slice.map(|s| unsafe { self.slice_of(s) });
            parse_boot_policy(policy_bytes, machine_bytes)
        };

        let kernel_slice = self
            .board
            .load_boot_file(BootFileId::KernelImage)?
            .ok_or("missing KERNEL.ELF boot artifact")?;
        let sig_slice = self.board.load_boot_file(BootFileId::KernelSignature)?;

        self.board.log_str("[boot/pki] policy=");
        self.board.log_str(match verify_policy {
            BootVerifyPolicy::Enforcing => "enforcing",
            BootVerifyPolicy::UnlockedDev => "unlocked_dev",
        });
        self.board.log_str(if policy_slice.is_some() {
            " BOOT.POLICY=present"
        } else {
            " BOOT.POLICY=absent"
        });
        self.board.log_str(if sig_slice.is_some() {
            " KERNEL.SIG=present\n"
        } else {
            " KERNEL.SIG=absent\n"
        });

        let verification = {
            let raw_elf = unsafe { self.slice_of(kernel_slice) };
            let detached_sig = sig_slice.map(|s| unsafe { self.slice_of(s) });
            let clock = self.board.validity_clock();
            verify_kernel_image(raw_elf, detached_sig, verify_policy, clock)
                .map(|(verified_bytes, outcome)| (verified_bytes.as_ptr(), verified_bytes.len(), outcome))
                .map_err(|err| format!("{err}"))
        };
        let (elf_ptr, elf_len, verify_outcome) = match verification {
            Ok(result) => result,
            Err(error) => {
                self.board.log_str("[boot/pki] rejection: ");
                self.board.log_str(&error);
                self.board.log_str("\n");
                return Err("Tier-0 verified boot rejected kernel image");
            }
        };

        match verify_outcome.status {
            BootVerifyStatus::Verified => {
                self.board
                    .log_str("[boot/pki] Verified Tier-0 kernel signature -> status=Verified\n");
            }
            BootVerifyStatus::UnlockedDev => {
                self.board.log_str(
                    "[boot/pki] UnlockedDev mode: unsigned kernel -> status=UnlockedDev (UNVERIFIED)\n",
                );
            }
        }

        let initrd = self.board.load_boot_file(BootFileId::Initrd)?;
        let binpack = self.board.load_boot_file(BootFileId::Binpack)?;

        let fb = self.board.framebuffer();
        let fw_table = self.board.firmware_table();
        let hhdm_offset = self.board.hhdm_offset();
        let page_size = self.board.page_size();
        let early_uart = self.board.early_uart();

        let pool_pages = self.board.page_table_pool_pages();
        let pt_pool_phys = self.board.alloc_zeroed_pages(pool_pages)?;
        let pt_pool_host = unsafe { self.board.phys_to_ptr(pt_pool_phys) };
        let pool = unsafe { FramePool::new(pt_pool_phys, pt_pool_host, pool_pages) };
        let mut pt = PageTableBuilder::new(self.board.paging_dialect(), pool)?;

        let elf_bytes = unsafe { core::slice::from_raw_parts(elf_ptr, elf_len) };
        let kernel_layout = load_elf64_segments(&mut self.board, &mut pt, elf_bytes)?;

        let stack_pages = self.board.kernel_stack_pages();
        let stack_phys = self.board.alloc_zeroed_pages(stack_pages)?;
        let stack_top_virt =
            (hhdm_offset + stack_phys + (stack_pages as u64) * page_size) & !15;
        let boot_info_phys = self.board.alloc_zeroed_pages(1)?;
        let regions_phys = self.board.alloc_zeroed_pages(REGIONS_HANDOFF_PAGES)?;
        let max_regions = (REGIONS_HANDOFF_PAGES * (page_size as usize))
            / core::mem::size_of::<MemoryRegion>();

        let mut mmap_buf = vec![BoardMemoryRegion::empty(); MAX_BOARD_MMAP_ENTRIES];
        let snap_count = self.board.memory_map_snapshot(&mut mmap_buf)?;
        let snap = &mmap_buf[..snap_count];

        let mut usable_ram_bytes = 0u64;
        let mut max_phys = self.board.min_hhdm_phys_limit();
        let max_cap = self.board.max_hhdm_phys_limit();
        for r in snap {
            if r.is_usable_ram {
                usable_ram_bytes = usable_ram_bytes.saturating_add(r.len);
            }
            let end = r.base.saturating_add(r.len);
            if end > max_phys && end <= max_cap {
                max_phys = end;
            }
        }
        if let Some(ref fb_info) = fb {
            max_phys = max_phys.max(fb_info.phys_base.saturating_add(fb_info.size_bytes));
        }
        max_phys = (max_phys + 0x1f_ffff) & !0x1f_ffff;

        self.board
            .stage_platform_handoffs(&mut pt, usable_ram_bytes, &verify_outcome)?;
        stage_verify_handoff(&mut self.board, &mut pt, &verify_outcome)?;
        let has_boot_log_handoff = stage_boot_log_handoff(&self.board, &mut pt)?;
        let has_dram_opp_handoff = stage_dram_opp_handoff(&self.board, &mut pt)?;
        map_hhdm_and_framebuffer(&mut pt, hhdm_offset, max_phys, fb.as_ref(), snap)?;

        self.board
            .log_str("[boot] Page tables built (identity + HHDM + higher-half ELF). Exiting firmware...\n");
        let final_count = self
            .board
            .exit_boot_services_and_final_map(&mut mmap_buf)?;
        let written = write_exit_memory_map(
            &self.board,
            regions_phys,
            max_regions,
            &mmap_buf[..final_count],
        );

        let boot_info_virt = hhdm_offset + boot_info_phys;
        let boot_info = build_and_write_boot_info(
            &self.board,
            boot_info_phys,
            &BootInfoParams {
                hw_fingerprint: hw_fp,
                fingerprint_mode: fp_mode,
                fingerprint_matched: fp_matched,
                verify_outcome: &verify_outcome,
                page_size,
                hhdm_offset,
                kernel_layout,
                memory_map_virt: hhdm_offset + regions_phys,
                memory_map_len: written,
                firmware_table: fw_table,
                framebuffer: fb,
                boot_volume_guid,
                initrd,
                binpack,
                early_uart,
                has_boot_log_handoff,
                has_dram_opp_handoff,
            },
        )?;

        let roots = pt.roots();
        let jump_args = KernelJumpArgs {
            root_phys: roots.primary_root,
            high_root_phys: roots.secondary_root,
            stack_top_virt,
            boot_info_virt,
            boot_info_phys,
            entry_virt: kernel_layout.entry_virt,
        };

        self.board
            .log_str("[boot] Jumping into higher-half kernel _start...\n");
        jump_to_kernel_entry(&mut self.board, &jump_args)?;

        Ok(BootStageOutcome::JumpedToKernel(BootExitSummary {
            boot_info,
            verify_outcome,
            jump_args,
            kernel_layout,
        }))
    }

    unsafe fn slice_of(&self, s: PhysSlice) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.board.phys_to_ptr(s.phys_addr), s.len) }
    }
}

/// Computes a 32-byte BLAKE3 digest of `data`.
pub fn blake3_digest(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Derives the deterministic 32-byte hardware fingerprint from an arch label and raw CPU ID bytes.
pub fn derive_hw_fingerprint(arch_label: &str, cpu_identity: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"dinoforge-hw-v1:");
    hasher.update(arch_label.as_bytes());
    hasher.update(b":");
    hasher.update(cpu_identity);
    *hasher.finalize().as_bytes()
}

/// Derives a deterministic 16-byte boot volume GUID from platform volume/device-path identity bytes.
pub fn derive_boot_volume_guid(identity_chunks: &[&[u8]]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"dinoforge-boot-volume-guid-v1:");
    for chunk in identity_chunks {
        hasher.update(chunk);
    }
    let digest = hasher.finalize();
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&digest.as_bytes()[..16]);
    guid[6] = (guid[6] & 0x0F) | 0x50;
    guid[8] = (guid[8] & 0x3F) | 0x80;
    guid
}

/// Parses `fingerprint_mode` and `fingerprint_blake3` from `MACHINE.TOML`.
pub fn parse_manifest_fingerprint(toml_bytes: &[u8]) -> (FingerprintMode, Option<[u8; 32]>) {
    let Ok(text) = core::str::from_utf8(toml_bytes) else {
        return (FingerprintMode::Off, None);
    };
    let mut mode = FingerprintMode::Off;
    let mut expected: Option<[u8; 32]> = None;

    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("fingerprint_mode") {
            if rest.contains("\"relaxed\"") {
                mode = FingerprintMode::Relaxed;
            } else if rest.contains("\"strict\"") {
                mode = FingerprintMode::Strict;
            } else {
                mode = FingerprintMode::Off;
            }
        } else if let Some(rest) = t.strip_prefix("fingerprint_blake3")
            && let Some(q1) = rest.find('"')
            && let Some(q2) = rest[q1 + 1..].find('"')
        {
            let hex = &rest[q1 + 1..q1 + 1 + q2];
            if hex.len() == 64 {
                let mut out = [0u8; 32];
                let mut ok = true;
                for i in 0..32 {
                    let hi = hex_nib(hex.as_bytes()[i * 2]);
                    let lo = hex_nib(hex.as_bytes()[i * 2 + 1]);
                    match (hi, lo) {
                        (Some(h), Some(l)) => out[i] = (h << 4) | l,
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    expected = Some(out);
                }
            }
        }
    }
    (mode, expected)
}

fn hex_nib(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

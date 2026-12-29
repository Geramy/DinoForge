use runtime_abi::syscall::SyscallNr;

use super::{EM_AARCH64, EM_RISCV, EM_X86_64};

/// Bitmask indices for well-known 1:1 hardware device literals discovered in `.rodata`.
pub const DEV_HINT_GPU0: u32 = 1 << 0;
pub const DEV_HINT_NET0: u32 = 1 << 1;
pub const DEV_HINT_NVME0: u32 = 1 << 2;
pub const DEV_HINT_BLK0: u32 = 1 << 3;
pub const DEV_HINT_NPU0: u32 = 1 << 4;
pub const DEV_HINT_TOUCH0: u32 = 1 << 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticAuditReport {
    pub elf_machine: u16,
    /// Bit `n` is set if syscall `n` (`0..128`) was statically resolved at a syscall site.
    pub syscall_bitmap: u128,
    pub syscall_sites: u16,
    pub unresolved_sites: u16,
    pub needs_fs: bool,
    pub needs_net: bool,
    pub needs_gpu_dma: bool,
    pub needs_display_input: bool,
    pub needs_core_pin: bool,
    pub needs_exec: bool,
    pub needs_security: bool,
    pub needs_perm_api: bool,
    pub dev_hints_mask: u32,
    pub touches_user_files: bool,
    pub touches_system_config: bool,
    pub touches_service_data: bool,
    pub touches_volumes: bool,
    pub risk_score: u8,
}

impl StaticAuditReport {
    pub const fn empty(elf_machine: u16) -> Self {
        Self {
            elf_machine,
            syscall_bitmap: 0,
            syscall_sites: 0,
            unresolved_sites: 0,
            needs_fs: false,
            needs_net: false,
            needs_gpu_dma: false,
            needs_display_input: false,
            needs_core_pin: false,
            needs_exec: false,
            needs_security: false,
            needs_perm_api: false,
            dev_hints_mask: 0,
            touches_user_files: false,
            touches_system_config: false,
            touches_service_data: false,
            touches_volumes: false,
            risk_score: 0,
        }
    }

    pub const fn arch_name(&self) -> &'static str {
        match self.elf_machine {
            EM_X86_64 => "x86_64",
            EM_AARCH64 => "aarch64",
            EM_RISCV => "riscv64",
            _ => "unknown",
        }
    }

    #[inline]
    pub const fn has_syscall(&self, nr: SyscallNr) -> bool {
        let bit = nr as u32;
        bit < 128 && ((self.syscall_bitmap & (1u128 << bit)) != 0)
    }

    #[inline]
    pub(super) fn record_syscall(&mut self, nr: u64) {
        if nr < 128 {
            self.syscall_bitmap |= 1u128 << nr;
        }
    }

    pub(super) fn finalize(&mut self) {
        let bits = self.syscall_bitmap;
        let has = |nr: SyscallNr| {
            let bit = nr as u32;
            bit < 128 && ((bits & (1u128 << bit)) != 0)
        };
        self.needs_fs = has(SyscallNr::FsOpen)
            || has(SyscallNr::FsRead)
            || has(SyscallNr::FsWrite)
            || has(SyscallNr::FsMkdir)
            || has(SyscallNr::FsUnlink)
            || has(SyscallNr::FsRename)
            || has(SyscallNr::FsClone)
            || has(SyscallNr::FsSnapshot)
            || has(SyscallNr::FsSeek)
            || has(SyscallNr::FsTruncate)
            || has(SyscallNr::FsGetCwd)
            || has(SyscallNr::FsChdir);
        self.needs_net = has(SyscallNr::NetDhcp)
            || has(SyscallNr::NetPing)
            || has(SyscallNr::NetTcpExchange)
            || has(SyscallNr::NetSocket)
            || has(SyscallNr::NetConnect)
            || has(SyscallNr::NetSend)
            || has(SyscallNr::NetRecv)
            || has(SyscallNr::NetDnsLookup);
        self.needs_gpu_dma = has(SyscallNr::DmaMap)
            || has(SyscallNr::DmaRemap)
            || has(SyscallNr::DmaFileToGpu)
            || has(SyscallNr::AccelQuery)
            || has(SyscallNr::AccelMapVmo)
            || has(SyscallNr::AccelSubmit);
        self.needs_display_input = has(SyscallNr::GfxInfo)
            || has(SyscallNr::GfxSubmit)
            || has(SyscallNr::GfxDrawText)
            || has(SyscallNr::InputPoll);
        self.needs_core_pin = has(SyscallNr::CoreLeaseAcquire);
        self.needs_exec = has(SyscallNr::TaskSpawn) || has(SyscallNr::TaskSpawnEx);
        self.needs_security = has(SyscallNr::SecUnlockUser)
            || has(SyscallNr::SecLockVault)
            || has(SyscallNr::SecAttest);
        self.needs_perm_api = has(SyscallNr::PermRequest)
            || has(SyscallNr::PermCheck)
            || has(SyscallNr::PermRevokeApp);

        let mut score = 0u16;
        if self.needs_fs {
            score += 10;
        }
        if self.needs_net {
            score += 20;
        }
        if self.needs_gpu_dma {
            score += 15;
        }
        if self.needs_core_pin {
            score += 10;
        }
        if self.needs_exec {
            score += 25;
        }
        if self.needs_security {
            score += 30;
        }
        if self.touches_system_config {
            score += 15;
        }
        if self.touches_service_data {
            score += 25;
        }
        if self.unresolved_sites > 0 {
            score += 15;
        }
        self.risk_score = score.min(100) as u8;
    }
}

/// Scans non-executable `.rodata`/data bytes for well-known 1:1 hardware device literals
/// and DinoFS path prefixes.
pub fn scan_rodata_literals(data: &[u8], report: &mut StaticAuditReport) {
    if contains_subslice(data, b"gpu0") {
        report.dev_hints_mask |= DEV_HINT_GPU0;
    }
    if contains_subslice(data, b"net0") || contains_subslice(data, b"eth0") {
        report.dev_hints_mask |= DEV_HINT_NET0;
    }
    if contains_subslice(data, b"nvme0") {
        report.dev_hints_mask |= DEV_HINT_NVME0;
    }
    if contains_subslice(data, b"blk0") {
        report.dev_hints_mask |= DEV_HINT_BLK0;
    }
    if contains_subslice(data, b"npu0") {
        report.dev_hints_mask |= DEV_HINT_NPU0;
    }
    if contains_subslice(data, b"touch0") {
        report.dev_hints_mask |= DEV_HINT_TOUCH0;
    }

    if contains_subslice(data, b"users/") {
        report.touches_user_files = true;
    }
    if contains_subslice(data, b"config/") {
        report.touches_system_config = true;
    }
    if contains_subslice(data, b"data/services/") {
        report.touches_service_data = true;
    }
    if contains_subslice(data, b"volumes/") {
        report.touches_volumes = true;
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

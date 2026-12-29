use alloc::vec::Vec;
use runtime_abi::elf_sig::{BootVerifyStatus, ElfVerifyPolicy, TrustTier};
use runtime_abi::syscall::Errno;

use crate::user_elf::{
    AT_BASE, AT_DINO_BOOT_CAP, AT_DINO_BOOT_STATUS, AT_DINO_TRUST_TIER, AT_DINO_VERIFY_POLICY,
    AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_FLAGS, AT_GID, AT_NULL, AT_PAGESZ, AT_PHDR, AT_PHENT,
    AT_PHNUM, AT_RANDOM, AT_UID,
};

/// Parameters for constructing a SysV initial user stack with `argc`, `argv`, `envp`, and `auxv`.
pub struct SysvStackConfig<'a> {
    pub stack_top_va: u64,
    pub exec_path: &'a str,
    pub argv: &'a [&'a str],
    pub envp: &'a [&'a str],
    pub phdr_va: u64,
    pub phent_size: u16,
    pub phdr_count: u16,
    pub page_size: u64,
    pub interp_base: u64,
    pub main_entry_va: u64,
    pub uid: u64,
    pub gid: u64,
    pub boot_cap: u64,
    pub trust_tier: TrustTier,
    pub verify_policy: ElfVerifyPolicy,
    pub boot_status: BootVerifyStatus,
    pub random_seed: [u8; 16],
    /// `0` for `PT_INTERP` / SysV psABI (`sp % 16 == 0`), or `A::USER_STACK_ENTRY_OFFSET` for
    /// static bare-metal Rust `_start`.
    pub entry_sp_offset: u64,
}

/// Builds a SysV initial user stack inside mapped stack frames via `write_user_bytes(va, bytes)`
/// and returns the initial user `SP`.
pub fn build_sysv_initial_stack<W>(
    cfg: &SysvStackConfig<'_>,
    mut write_user_bytes: W,
) -> Result<u64, i64>
where
    W: FnMut(u64, &[u8]) -> Result<(), i64>,
{
    let mut cursor = cfg.stack_top_va & !15;

    let mut push_bytes = |bytes: &[u8]| -> Result<u64, i64> {
        cursor = cursor
            .checked_sub(bytes.len() as u64)
            .ok_or(Errno::Inval as i64)?;
        write_user_bytes(cursor, bytes)?;
        Ok(cursor)
    };

    let random_va = push_bytes(&cfg.random_seed)?;

    let mut execfn_bytes = Vec::with_capacity(cfg.exec_path.len() + 1);
    execfn_bytes.extend_from_slice(cfg.exec_path.as_bytes());
    execfn_bytes.push(0);
    let execfn_va = push_bytes(&execfn_bytes)?;

    let mut env_ptrs = Vec::with_capacity(cfg.envp.len());
    for &e in cfg.envp.iter().rev() {
        let mut buf = Vec::with_capacity(e.len() + 1);
        buf.extend_from_slice(e.as_bytes());
        buf.push(0);
        env_ptrs.push(push_bytes(&buf)?);
    }
    env_ptrs.reverse();

    let mut arg_ptrs = Vec::with_capacity(cfg.argv.len().max(1));
    if cfg.argv.is_empty() {
        arg_ptrs.push(execfn_va);
    } else {
        for &a in cfg.argv.iter().rev() {
            let mut buf = Vec::with_capacity(a.len() + 1);
            buf.extend_from_slice(a.as_bytes());
            buf.push(0);
            arg_ptrs.push(push_bytes(&buf)?);
        }
        arg_ptrs.reverse();
    }

    let auxv_pairs: [(u64, u64); 18] = [
        (AT_PHDR, cfg.phdr_va),
        (AT_PHENT, cfg.phent_size as u64),
        (AT_PHNUM, cfg.phdr_count as u64),
        (AT_PAGESZ, cfg.page_size),
        (AT_BASE, cfg.interp_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, cfg.main_entry_va),
        (AT_UID, cfg.uid),
        (AT_EUID, cfg.uid),
        (AT_GID, cfg.gid),
        (AT_EGID, cfg.gid),
        (AT_RANDOM, random_va),
        (AT_EXECFN, execfn_va),
        (AT_DINO_BOOT_CAP, cfg.boot_cap),
        (AT_DINO_TRUST_TIER, cfg.trust_tier as u64),
        (AT_DINO_VERIFY_POLICY, cfg.verify_policy as u64),
        (AT_DINO_BOOT_STATUS, cfg.boot_status as u64),
        (AT_NULL, 0),
    ];

    let total_words = 1 + arg_ptrs.len() + 1 + env_ptrs.len() + 1 + auxv_pairs.len() * 2;
    let table_bytes = (total_words * 8) as u64;
    let sp_base = (cursor.saturating_sub(table_bytes)) & !15;

    let mut table = Vec::with_capacity(total_words * 8);
    table.extend_from_slice(&(arg_ptrs.len() as u64).to_le_bytes());
    for p in &arg_ptrs {
        table.extend_from_slice(&p.to_le_bytes());
    }
    table.extend_from_slice(&0u64.to_le_bytes());
    for p in &env_ptrs {
        table.extend_from_slice(&p.to_le_bytes());
    }
    table.extend_from_slice(&0u64.to_le_bytes());
    for &(k, v) in &auxv_pairs {
        table.extend_from_slice(&k.to_le_bytes());
        table.extend_from_slice(&v.to_le_bytes());
    }

    write_user_bytes(sp_base, &table)?;
    Ok(sp_base.saturating_sub(cfg.entry_sp_offset))
}

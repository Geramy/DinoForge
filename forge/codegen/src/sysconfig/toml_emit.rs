//! `/etc/dinoforge/sysconfig.toml` formatter from validated `SysConfigBlob`.

use super::blob::{MIB, build_sysconfig_blob_for_ram, resolve_profile_ram_bytes};
use anyhow::Result;
use forge_manifest::MachineManifest;
use std::fmt::Write as _;

/// Emits hardware-profile-scaled `/etc/dinoforge/sysconfig.toml` defaults for `manifest`.
pub fn emit_sysconfig_toml(manifest: &MachineManifest) -> Result<String> {
    let ram_bytes = resolve_profile_ram_bytes(manifest);
    emit_sysconfig_toml_for_ram(manifest, ram_bytes)
}

/// Emits hardware-profile-scaled `/etc/dinoforge/sysconfig.toml` defaults for an explicit `ram_bytes`.
pub fn emit_sysconfig_toml_for_ram(manifest: &MachineManifest, ram_bytes: u64) -> Result<String> {
    let blob = build_sysconfig_blob_for_ram(manifest, ram_bytes)?;
    let sha_hex = format_hex_32(&blob.header.payload_sha256);

    let mut out = String::new();
    writeln!(
        out,
        "# Auto-generated /etc/dinoforge/sysconfig.toml by `forge/codegen`"
    )?;
    writeln!(
        out,
        "# Machine: {} (arch={}, form_factor={}, cores={}, page_size={}B, target_ram={} MiB)",
        manifest.machine.id,
        manifest.machine.arch.as_str(),
        manifest.machine.form_factor.as_str(),
        manifest.cpu.cores,
        manifest.cpu.page_size,
        ram_bytes / MIB,
    )?;
    writeln!(out)?;
    writeln!(out, "[meta]")?;
    writeln!(out, "machine_id = {:?}", manifest.machine.id)?;
    writeln!(
        out,
        "form_factor = {:?}",
        manifest.machine.form_factor.as_str()
    )?;
    writeln!(out, "abi_version = {}", blob.header.abi_version)?;
    writeln!(out, "generation = {}", blob.header.generation)?;
    writeln!(out, "flags = {}", blob.header.flags)?;
    writeln!(out, "target_ram_bytes = {}", ram_bytes)?;
    writeln!(out, "min_ram_bytes = {}", blob.header.min_ram_bytes)?;
    writeln!(
        out,
        "estimated_ram_bytes = {}",
        blob.header.estimated_ram_bytes
    )?;
    writeln!(out, "payload_sha256 = {:?}", sha_hex)?;
    writeln!(out)?;

    writeln!(out, "[net]")?;
    writeln!(out, "max_sockets = {}", blob.net.max_sockets)?;
    writeln!(out, "tcp_rx_buf_bytes = {}", blob.net.tcp_rx_buf_bytes)?;
    writeln!(out, "tcp_tx_buf_bytes = {}", blob.net.tcp_tx_buf_bytes)?;
    writeln!(out, "rx_batch_limit = {}", blob.net.rx_batch_limit)?;
    writeln!(out, "ooo_seg_limit = {}", blob.net.ooo_seg_limit)?;
    writeln!(out, "udp_rx_buf_bytes = {}", blob.net.udp_rx_buf_bytes)?;
    writeln!(out, "arp_cache_entries = {}", blob.net.arp_cache_entries)?;
    writeln!(out, "dns_cache_entries = {}", blob.net.dns_cache_entries)?;
    writeln!(out, "vpp_ring_slots = {}", blob.net.vpp_ring_slots)?;
    writeln!(out, "vpp_enabled = {}", blob.net.vpp_enabled != 0)?;
    writeln!(out, "tcp_ecn_enabled = {}", blob.net.tcp_ecn_enabled != 0)?;
    writeln!(out)?;

    writeln!(out, "[mm]")?;
    writeln!(out, "mmap_min_addr = {}", blob.mm.mmap_min_addr)?;
    writeln!(out, "zram_enabled = {}", blob.mm.zram_enabled != 0)?;
    writeln!(out, "zram_max_pct = {}", blob.mm.zram_max_pct)?;
    writeln!(out, "swap_batch_kb = {}", blob.mm.swap_batch_kb)?;
    writeln!(out, "user_stack_kb = {}", blob.mm.user_stack_kb)?;
    writeln!(out, "kernel_stack_kb = {}", blob.mm.kernel_stack_kb)?;
    writeln!(out, "max_vmo_count = {}", blob.mm.max_vmo_count)?;
    writeln!(
        out,
        "reclaim_watermark_pct = {}",
        blob.mm.reclaim_watermark_pct
    )?;
    writeln!(out, "dirty_ratio_pct = {}", blob.mm.dirty_ratio_pct)?;
    writeln!(
        out,
        "page_alloc_reserve_kb = {}",
        blob.mm.page_alloc_reserve_kb
    )?;
    writeln!(
        out,
        "hugepages_enabled = {}",
        blob.mm.hugepages_enabled != 0
    )?;
    writeln!(out, "oom_kill_enabled = {}", blob.mm.oom_kill_enabled != 0)?;
    writeln!(out)?;

    writeln!(out, "[sched]")?;
    writeln!(out, "grace_window_ns = {}", blob.sched.grace_window_ns)?;
    writeln!(out, "max_threads = {}", blob.sched.max_threads)?;
    writeln!(out, "max_tasks = {}", blob.sched.max_tasks)?;
    writeln!(out, "timeslice_us = {}", blob.sched.timeslice_us)?;
    writeln!(
        out,
        "min_granularity_us = {}",
        blob.sched.min_granularity_us
    )?;
    writeln!(out, "wakeup_latency_us = {}", blob.sched.wakeup_latency_us)?;
    writeln!(
        out,
        "runqueue_depth_limit = {}",
        blob.sched.runqueue_depth_limit
    )?;
    writeln!(out, "rt_bandwidth_pct = {}", blob.sched.rt_bandwidth_pct)?;
    writeln!(out, "preempt_enabled = {}", blob.sched.preempt_enabled != 0)?;
    writeln!(
        out,
        "idle_halt_enabled = {}",
        blob.sched.idle_halt_enabled != 0
    )?;
    writeln!(out)?;

    writeln!(out, "[fs]")?;
    writeln!(out, "max_open_fds = {}", blob.fs.max_open_fds)?;
    writeln!(out, "dcache_entries = {}", blob.fs.dcache_entries)?;
    writeln!(out, "page_cache_mb = {}", blob.fs.page_cache_mb)?;
    writeln!(
        out,
        "inode_cache_entries = {}",
        blob.fs.inode_cache_entries
    )?;
    writeln!(out, "journal_buffer_kb = {}", blob.fs.journal_buffer_kb)?;
    writeln!(out, "readahead_kb = {}", blob.fs.readahead_kb)?;
    writeln!(out, "max_mounts = {}", blob.fs.max_mounts)?;
    writeln!(out, "fbe_required = {}", blob.fs.fbe_required != 0)?;
    writeln!(
        out,
        "aead_verify_reads = {}",
        blob.fs.aead_verify_reads != 0
    )?;
    writeln!(out)?;

    writeln!(out, "[security]")?;
    writeln!(out, "enforce_wx = {}", blob.security.enforce_wx != 0)?;
    writeln!(
        out,
        "enforce_sandbox_consent = {}",
        blob.security.enforce_sandbox_consent != 0
    )?;
    writeln!(out, "enforce_iommu = {}", blob.security.enforce_iommu != 0)?;
    writeln!(
        out,
        "allow_unsigned_blob = {}",
        blob.security.allow_unsigned_blob != 0
    )?;
    writeln!(out, "enforce_kaslr = {}", blob.security.enforce_kaslr != 0)?;
    writeln!(
        out,
        "enforce_smep_smap_pan = {}",
        blob.security.enforce_smep_smap_pan != 0
    )?;
    writeln!(
        out,
        "enforce_fbe_vault_zeroize = {}",
        blob.security.enforce_fbe_vault_zeroize != 0
    )?;
    writeln!(
        out,
        "enforce_measured_boot = {}",
        blob.security.enforce_measured_boot != 0
    )?;
    writeln!(out, "kptr_restrict = {}", blob.security.kptr_restrict != 0)?;
    writeln!(
        out,
        "dmesg_restrict = {}",
        blob.security.dmesg_restrict != 0
    )?;
    writeln!(
        out,
        "min_aslr_entropy_bits = {}",
        blob.security.min_aslr_entropy_bits
    )?;
    writeln!(
        out,
        "max_pending_consents = {}",
        blob.security.max_pending_consents
    )?;

    Ok(out)
}

fn format_hex_32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

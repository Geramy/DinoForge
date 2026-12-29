//! Hardware-profile-scaled binary `SysConfigBlob` construction and RAM budget sizing.

use anyhow::{Result, bail};
use forge_manifest::{FormFactorCfg, MachineManifest};
use runtime_abi::sysconfig::{
    FsSysConfig, MmSysConfig, NetSysConfig, SYSCONFIG_ABI_VERSION, SYSCONFIG_FLAG_RELEASE,
    SYSCONFIG_MAGIC, SchedSysConfig, SecuritySysConfig, SysConfigBlob, SysConfigHeader,
};

pub(super) const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// Resolves the baseline physical RAM size (in bytes) for a hardware profile manifest.
pub fn resolve_profile_ram_bytes(manifest: &MachineManifest) -> u64 {
    match manifest.machine.id.as_str() {
        "qemu-x86_64" | "qemu-aarch64" | "qemu-riscv64" => 2 * GIB,
        "nintendo-switch-1" | "android-arm64-phone" => 4 * GIB,
        "moto-edge70-fusion" => 8 * GIB,
        "samsung-s25-ultra-sm-s938w" => 12 * GIB,
        "apple-m5-max" | "amd-strix-halo-395" => 64 * GIB,
        _ => {
            let cores = manifest.cpu.cores;
            let numa = manifest.memory.numa_nodes.max(1) as u64;
            let base = match manifest.machine.form_factor {
                FormFactorCfg::Desktop => {
                    if cores >= 24 {
                        64 * GIB
                    } else if cores >= 16 {
                        32 * GIB
                    } else if cores >= 8 {
                        16 * GIB
                    } else {
                        4 * GIB
                    }
                }
                FormFactorCfg::Phone | FormFactorCfg::Tablet => {
                    if cores >= 8 {
                        8 * GIB
                    } else {
                        4 * GIB
                    }
                }
                FormFactorCfg::Auto => {
                    if cores >= 16 {
                        32 * GIB
                    } else if cores >= 8 {
                        8 * GIB
                    } else {
                        2 * GIB
                    }
                }
            };
            base.saturating_mul(numa)
        }
    }
}

/// Builds and validates a hardware-profile-scaled [`SysConfigBlob`] using [`resolve_profile_ram_bytes`].
pub fn build_sysconfig_blob(manifest: &MachineManifest) -> Result<SysConfigBlob> {
    let ram_bytes = resolve_profile_ram_bytes(manifest);
    build_sysconfig_blob_for_ram(manifest, ram_bytes)
}

/// Builds and validates a hardware-profile-scaled [`SysConfigBlob`] for an explicit physical `ram_bytes` budget.
pub fn build_sysconfig_blob_for_ram(
    manifest: &MachineManifest,
    ram_bytes: u64,
) -> Result<SysConfigBlob> {
    let ram_mib = ram_bytes / MIB;
    let cores = manifest.cpu.cores.max(1) as u32;
    let page_size = manifest.cpu.page_size.max(4096) as u64;

    let net = build_net_cfg(manifest, ram_mib, cores);
    let mm = build_mm_cfg(manifest, ram_mib, page_size);
    let sched = build_sched_cfg(manifest, ram_mib, cores);
    let fs = build_fs_cfg(ram_mib);

    let min_ram_bytes = if ram_mib <= 2048 {
        512 * MIB
    } else {
        ram_bytes / 2
    };

    let mut blob = SysConfigBlob {
        header: SysConfigHeader {
            magic: SYSCONFIG_MAGIC,
            abi_version: SYSCONFIG_ABI_VERSION,
            struct_size: core::mem::size_of::<SysConfigBlob>() as u32,
            generation: 1,
            flags: SYSCONFIG_FLAG_RELEASE,
            _pad0: 0,
            min_ram_bytes,
            estimated_ram_bytes: 0,
            payload_sha256: [0; 32],
            ed25519_sig: [0; 64],
            profile_id: [0; 32],
            _reserved: [0; 2],
        },
        net,
        mm,
        sched,
        fs,
        security: SecuritySysConfig {
            enforce_wx: 1,
            enforce_sandbox_consent: 1,
            enforce_iommu: 1,
            allow_unsigned_blob: 0,
            enforce_kaslr: 1,
            enforce_smep_smap_pan: 1,
            enforce_fbe_vault_zeroize: 1,
            enforce_measured_boot: 1,
            kptr_restrict: 1,
            dmesg_restrict: 1,
            _pad0: [0; 2],
            min_aslr_entropy_bits: 32,
            max_pending_consents: 64,
            _reserved: 0,
        },
        _tail_pad: [0; 8],
    };

    blob.set_profile_id(manifest.machine.id.as_bytes());
    blob.seal_payload_sha256();
    if blob.header.min_ram_bytes < blob.header.estimated_ram_bytes {
        blob.header.min_ram_bytes = blob.header.estimated_ram_bytes;
    }

    if let Err(err) = blob.validate_bounds_and_ram_with_release(ram_bytes, true) {
        bail!(
            "generated sysconfig for '{}' ({} MiB) failed validation: {:?}",
            manifest.machine.id,
            ram_mib,
            err
        );
    }

    Ok(blob)
}

fn build_net_cfg(manifest: &MachineManifest, ram_mib: u64, cores: u32) -> NetSysConfig {
    let (
        max_sockets,
        tcp_rx_buf_bytes,
        tcp_tx_buf_bytes,
        ooo_seg_limit,
        udp_rx_buf_bytes,
        arp_cache_entries,
        dns_cache_entries,
        vpp_ring_slots,
    ) = if ram_mib <= 2048 {
        (128, 128 * 1024, 64 * 1024, 32, 64 * 1024, 128, 128, 256)
    } else if ram_mib <= 4096 {
        (256, 256 * 1024, 64 * 1024, 64, 64 * 1024, 256, 256, 512)
    } else if ram_mib <= 8192 {
        (512, 256 * 1024, 128 * 1024, 128, 128 * 1024, 512, 256, 1024)
    } else if ram_mib <= 16_384 {
        (768, 512 * 1024, 128 * 1024, 256, 128 * 1024, 512, 512, 2048)
    } else if ram_mib <= 32_768 {
        (2048, 1024 * 1024, 256 * 1024, 512, 512 * 1024, 2048, 1024, 4096)
    } else {
        (4096, 1024 * 1024, 256 * 1024, 1024, 512 * 1024, 2048, 2048, 8192)
    };

    NetSysConfig {
        max_sockets,
        tcp_rx_buf_bytes,
        tcp_tx_buf_bytes,
        rx_batch_limit: (cores * 16).clamp(32, 512),
        ooo_seg_limit,
        udp_rx_buf_bytes,
        arp_cache_entries,
        dns_cache_entries,
        vpp_ring_slots,
        vpp_enabled: manifest.network.vpp_enabled as u8,
        tcp_ecn_enabled: 1,
        _pad: [0; 2],
    }
}

fn build_mm_cfg(manifest: &MachineManifest, ram_mib: u64, page_size: u64) -> MmSysConfig {
    let (
        zram_max_pct,
        swap_batch_kb,
        user_stack_kb,
        kernel_stack_kb,
        max_vmo_count,
        reclaim_watermark_pct,
        dirty_ratio_pct,
        page_alloc_reserve_kb,
    ) = if ram_mib <= 2048 {
        (50, 64, 512, 32, 4096, 15, 20, 16 * 1024)
    } else if ram_mib <= 4096 {
        (40, 128, 1024, 32, 8192, 15, 20, 32 * 1024)
    } else if ram_mib <= 8192 {
        (35, 256, 2048, 48, 16_384, 12, 20, 64 * 1024)
    } else if ram_mib <= 16_384 {
        (30, 256, 2048, 48, 32_768, 12, 25, 96 * 1024)
    } else if ram_mib <= 32_768 {
        (20, 512, 4096, 64, 131_072, 10, 25, 192 * 1024)
    } else {
        (15, 1024, 4096, 64, 262_144, 10, 25, 256 * 1024)
    };

    let page_kb = (page_size / 1024) as u32;
    MmSysConfig {
        mmap_min_addr: (page_size * 4).clamp(65_536, 1_048_576),
        zram_max_pct,
        swap_batch_kb: swap_batch_kb.max(page_kb * 4),
        user_stack_kb,
        kernel_stack_kb,
        max_vmo_count,
        reclaim_watermark_pct,
        dirty_ratio_pct,
        page_alloc_reserve_kb,
        zram_enabled: 1,
        hugepages_enabled: (!manifest.cpu.hugepages.is_empty()) as u8,
        oom_kill_enabled: 1,
        _pad0: 0,
        _reserved: 0,
    }
}

fn build_sched_cfg(manifest: &MachineManifest, ram_mib: u64, cores: u32) -> SchedSysConfig {
    let (grace_window_ns, max_threads, timeslice_us, min_granularity_us, wakeup_latency_us) =
        if ram_mib <= 2048 {
            (4_000_000, 256, 10_000, 1000, 2000)
        } else if ram_mib <= 4096 {
            (3_000_000, 512, 8_000, 1000, 2000)
        } else if ram_mib <= 8192 {
            (2_000_000, 1024, 6_000, 750, 1500)
        } else if ram_mib <= 16_384 {
            (1_500_000, 2048, 5_000, 750, 1500)
        } else {
            (1_000_000, 8192, 4_000, 500, 1000)
        };
    let rt_bandwidth_pct = match manifest.machine.form_factor {
        FormFactorCfg::Phone | FormFactorCfg::Tablet => 85,
        FormFactorCfg::Desktop | FormFactorCfg::Auto => 80,
    };
    SchedSysConfig {
        grace_window_ns,
        max_threads,
        max_tasks: max_threads / 2,
        timeslice_us,
        min_granularity_us,
        wakeup_latency_us,
        runqueue_depth_limit: (cores * 64).clamp(256, 8192),
        rt_bandwidth_pct,
        preempt_enabled: 1,
        idle_halt_enabled: 1,
        _pad: [0; 2],
    }
}

fn build_fs_cfg(ram_mib: u64) -> FsSysConfig {
    let (max_open_fds, dcache_entries, page_cache_mb, journal_buffer_kb, readahead_kb, max_mounts) =
        if ram_mib <= 2048 {
            (1024, 4096, 128, 1024, 128, 64)
        } else if ram_mib <= 4096 {
            (2048, 8192, 256, 2048, 256, 64)
        } else if ram_mib <= 8192 {
            (4096, 16_384, 512, 4096, 512, 128)
        } else if ram_mib <= 16_384 {
            (8192, 32_768, 1024, 8192, 512, 128)
        } else if ram_mib <= 32_768 {
            (32_768, 131_072, 4096, 16_384, 1024, 256)
        } else {
            (65_536, 262_144, 8192, 32_768, 2048, 256)
        };
    FsSysConfig {
        max_open_fds,
        dcache_entries,
        page_cache_mb,
        inode_cache_entries: dcache_entries / 2,
        journal_buffer_kb,
        readahead_kb,
        max_mounts,
        fbe_required: 1,
        aead_verify_reads: 1,
        _pad: [0; 2],
    }
}

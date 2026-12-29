use super::types::{
    FsSysConfig, MM_MMAP_MIN_ADDR_MIN, MmSysConfig, NetSysConfig, SEC_MAX_PENDING_CONSENTS_MAX,
    SEC_MAX_PENDING_CONSENTS_MIN, SEC_MIN_ASLR_ENTROPY_BITS_MAX, SEC_MIN_ASLR_ENTROPY_BITS_MIN,
    SYSCONFIG_ABI_VERSION, SYSCONFIG_BASE_KERNEL_FOOTPRINT_BYTES, SYSCONFIG_FLAG_DEV_UNSIGNED_OK,
    SYSCONFIG_FLAG_RELEASE, SYSCONFIG_MAGIC, SchedSysConfig, SecuritySysConfig, SysConfigBlob,
    SysConfigError, SysConfigHeader,
};

impl SysConfigBlob {
    /// Returns a conservative 2 GiB baseline configuration with all security invariants enforced.
    pub const fn baseline_2g() -> Self {
        let mut blob = Self {
            header: SysConfigHeader {
                magic: SYSCONFIG_MAGIC,
                abi_version: SYSCONFIG_ABI_VERSION,
                struct_size: core::mem::size_of::<Self>() as u32,
                generation: 1,
                flags: SYSCONFIG_FLAG_RELEASE,
                _pad0: 0,
                min_ram_bytes: 512 * 1024 * 1024,
                estimated_ram_bytes: 0,
                payload_sha256: [0; 32],
                ed25519_sig: [0; 64],
                profile_id: [0; 32],
                _reserved: [0; 2],
            },
            net: NetSysConfig {
                max_sockets: 128,
                tcp_rx_buf_bytes: 128 * 1024,
                tcp_tx_buf_bytes: 64 * 1024,
                rx_batch_limit: 32,
                ooo_seg_limit: 32,
                udp_rx_buf_bytes: 64 * 1024,
                arp_cache_entries: 128,
                dns_cache_entries: 128,
                vpp_ring_slots: 256,
                vpp_enabled: 1,
                tcp_ecn_enabled: 1,
                _pad: [0; 2],
            },
            mm: MmSysConfig {
                mmap_min_addr: 65_536,
                zram_max_pct: 50,
                swap_batch_kb: 64,
                user_stack_kb: 512,
                kernel_stack_kb: 32,
                max_vmo_count: 4096,
                reclaim_watermark_pct: 15,
                dirty_ratio_pct: 20,
                page_alloc_reserve_kb: 16 * 1024,
                zram_enabled: 1,
                hugepages_enabled: 1,
                oom_kill_enabled: 1,
                _pad0: 0,
                _reserved: 0,
            },
            sched: SchedSysConfig {
                grace_window_ns: 4_000_000,
                max_threads: 256,
                max_tasks: 128,
                timeslice_us: 10_000,
                min_granularity_us: 1_000,
                wakeup_latency_us: 2_000,
                runqueue_depth_limit: 256,
                rt_bandwidth_pct: 80,
                preempt_enabled: 1,
                idle_halt_enabled: 1,
                _pad: [0; 2],
            },
            fs: FsSysConfig {
                max_open_fds: 1024,
                dcache_entries: 4096,
                page_cache_mb: 128,
                inode_cache_entries: 2048,
                journal_buffer_kb: 1024,
                readahead_kb: 128,
                max_mounts: 64,
                fbe_required: 1,
                aead_verify_reads: 1,
                _pad: [0; 2],
            },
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
        blob.header.estimated_ram_bytes = blob.estimate_ram_bytes();
        blob
    }

    /// Returns a baseline configuration scaled for the detected physical RAM capacity.
    pub const fn baseline_for_ram(ram_bytes: u64) -> Self {
        let mut blob = Self::baseline_2g();
        if ram_bytes >= 3 * 1024 * 1024 * 1024 {
            blob.sched.max_tasks = 1024;
            blob.sched.max_threads = 2048;
            blob.sched.runqueue_depth_limit = 512;
            blob.fs.max_open_fds = 4096;
            blob.net.max_sockets = 512;
            blob.mm.max_vmo_count = 8192;
            blob.header.estimated_ram_bytes = blob.estimate_ram_bytes();
            blob
        } else if ram_bytes >= 1536 * 1024 * 1024 {
            blob.sched.max_tasks = 512;
            blob.sched.max_threads = 1024;
            blob.sched.runqueue_depth_limit = 256;
            blob.fs.max_open_fds = 2048;
            blob.net.max_sockets = 256;
            blob.header.estimated_ram_bytes = blob.estimate_ram_bytes();
            blob
        } else if ram_bytes >= 512 * 1024 * 1024 {
            blob
        } else {
            blob.header.min_ram_bytes = 256 * 1024 * 1024;
            blob.net.max_sockets = 64;
            blob.net.tcp_rx_buf_bytes = 64 * 1024;
            blob.net.tcp_tx_buf_bytes = 32 * 1024;
            blob.mm.user_stack_kb = 256;
            blob.mm.max_vmo_count = 1024;
            blob.mm.page_alloc_reserve_kb = 8 * 1024;
            blob.sched.max_tasks = 64;
            blob.sched.max_threads = 128;
            blob.sched.runqueue_depth_limit = 128;
            blob.fs.max_open_fds = 512;
            blob.fs.dcache_entries = 1024;
            blob.fs.page_cache_mb = 32;
            blob.fs.inode_cache_entries = 512;
            blob.header.estimated_ram_bytes = blob.estimate_ram_bytes();
            blob
        }
    }

    /// Compile-time / `#![no_std]` RAM-cost formula evaluator (in bytes).
    pub const fn estimate_ram_bytes(&self) -> u64 {
        let net_socket_bytes = (self.net.max_sockets as u64).saturating_mul(
            (self.net.tcp_rx_buf_bytes as u64)
                .saturating_add(self.net.tcp_tx_buf_bytes as u64)
                .saturating_add(1024),
        );
        let net_ring_bytes = (self.net.vpp_ring_slots as u64)
            .saturating_mul(2048)
            .saturating_add((self.net.ooo_seg_limit as u64).saturating_mul(2048))
            .saturating_add((self.net.arp_cache_entries as u64).saturating_mul(128))
            .saturating_add((self.net.dns_cache_entries as u64).saturating_mul(512))
            .saturating_add(self.net.udp_rx_buf_bytes as u64);

        let initial_ustack_kb = self.mm.user_stack_kb / 8;
        let initial_ustack_kb = if initial_ustack_kb < 16 { 16 } else { initial_ustack_kb };
        let per_thread_bytes = ((self.mm.kernel_stack_kb as u64)
            .saturating_add(initial_ustack_kb as u64))
        .saturating_mul(1024)
        .saturating_add(4096);
        let sched_bytes = (self.sched.max_threads as u64)
            .saturating_mul(per_thread_bytes)
            .saturating_add((self.sched.max_tasks as u64).saturating_mul(16 * 1024));

        let mm_bytes = (self.mm.page_alloc_reserve_kb as u64)
            .saturating_mul(1024)
            .saturating_add((self.mm.max_vmo_count as u64).saturating_mul(256))
            .saturating_add((self.mm.swap_batch_kb as u64).saturating_mul(1024 * 4));

        let fs_bytes = (self.fs.page_cache_mb as u64)
            .saturating_mul(1024 * 1024)
            .saturating_add((self.fs.dcache_entries as u64).saturating_mul(256))
            .saturating_add((self.fs.inode_cache_entries as u64).saturating_mul(512))
            .saturating_add((self.fs.max_open_fds as u64).saturating_mul(256))
            .saturating_add((self.fs.journal_buffer_kb as u64).saturating_mul(1024))
            .saturating_add((self.fs.readahead_kb as u64).saturating_mul(1024));

        SYSCONFIG_BASE_KERNEL_FOOTPRINT_BYTES
            .saturating_add(net_socket_bytes)
            .saturating_add(net_ring_bytes)
            .saturating_add(sched_bytes)
            .saturating_add(mm_bytes)
            .saturating_add(fs_bytes)
    }

    pub const fn validate_security(&self) -> Result<(), SysConfigError> {
        self.validate_security_with_release(!cfg!(debug_assertions))
    }

    pub const fn validate_security_with_release(
        &self,
        release_build: bool,
    ) -> Result<(), SysConfigError> {
        if self.security.enforce_wx != 1 {
            return Err(SysConfigError::SecurityDowngrade("enforce_wx must be true"));
        }
        if self.security.enforce_sandbox_consent != 1 {
            return Err(SysConfigError::SecurityDowngrade("enforce_sandbox_consent must be true"));
        }
        if self.security.enforce_iommu != 1 {
            return Err(SysConfigError::SecurityDowngrade("enforce_iommu must be true"));
        }
        if self.security.enforce_kaslr != 1 {
            return Err(SysConfigError::SecurityDowngrade("enforce_kaslr must be true"));
        }
        if self.security.enforce_smep_smap_pan != 1 {
            return Err(SysConfigError::SecurityDowngrade("enforce_smep_smap_pan must be true"));
        }
        if self.security.enforce_fbe_vault_zeroize != 1 {
            return Err(SysConfigError::SecurityDowngrade("enforce_fbe_vault_zeroize must be true"));
        }
        if self.security.enforce_measured_boot != 1 {
            return Err(SysConfigError::SecurityDowngrade("enforce_measured_boot must be true"));
        }
        if self.security.kptr_restrict != 1 {
            return Err(SysConfigError::SecurityDowngrade("kptr_restrict must be true"));
        }
        if self.security.dmesg_restrict > 1 {
            return Err(SysConfigError::InvalidBoolean("security.dmesg_restrict"));
        }
        if self.security.min_aslr_entropy_bits < SEC_MIN_ASLR_ENTROPY_BITS_MIN
            || self.security.min_aslr_entropy_bits > SEC_MIN_ASLR_ENTROPY_BITS_MAX
        {
            return Err(SysConfigError::SecurityDowngrade("min_aslr_entropy_bits out of secure range"));
        }
        if self.security.max_pending_consents < SEC_MAX_PENDING_CONSENTS_MIN
            || self.security.max_pending_consents > SEC_MAX_PENDING_CONSENTS_MAX
        {
            return Err(SysConfigError::OutOfBounds("security.max_pending_consents"));
        }

        let dev_unsigned_allowed = !release_build
            && (self.header.flags & SYSCONFIG_FLAG_RELEASE) == 0
            && (self.header.flags & SYSCONFIG_FLAG_DEV_UNSIGNED_OK) != 0;
        if self.security.allow_unsigned_blob > 1 {
            return Err(SysConfigError::InvalidBoolean("security.allow_unsigned_blob"));
        }
        if self.security.allow_unsigned_blob != 0 && !dev_unsigned_allowed {
            return Err(SysConfigError::SecurityDowngrade(
                "allow_unsigned_blob forbidden in release/enforced mode",
            ));
        }
        if self.mm.mmap_min_addr < MM_MMAP_MIN_ADDR_MIN {
            return Err(SysConfigError::SecurityDowngrade("mm.mmap_min_addr below minimum guard"));
        }
        if self.fs.fbe_required != 1 {
            return Err(SysConfigError::SecurityDowngrade("fs.fbe_required must be true"));
        }
        if self.fs.aead_verify_reads != 1 {
            return Err(SysConfigError::SecurityDowngrade("fs.aead_verify_reads must be true"));
        }
        Ok(())
    }

    pub const fn validate_upgrade_from(&self, current: &Self) -> Result<(), SysConfigError> {
        if self.header.generation < current.header.generation {
            return Err(SysConfigError::GenerationRollback);
        }
        if self.security.min_aslr_entropy_bits < current.security.min_aslr_entropy_bits {
            return Err(SysConfigError::SecurityDowngrade("cannot lower min_aslr_entropy_bits"));
        }
        if self.mm.mmap_min_addr < current.mm.mmap_min_addr {
            return Err(SysConfigError::SecurityDowngrade("cannot lower mm.mmap_min_addr"));
        }
        if self.security.enforce_wx < current.security.enforce_wx
            || self.security.enforce_sandbox_consent < current.security.enforce_sandbox_consent
            || self.security.enforce_iommu < current.security.enforce_iommu
            || self.security.enforce_kaslr < current.security.enforce_kaslr
            || self.security.enforce_smep_smap_pan < current.security.enforce_smep_smap_pan
            || self.security.enforce_fbe_vault_zeroize < current.security.enforce_fbe_vault_zeroize
            || self.security.enforce_measured_boot < current.security.enforce_measured_boot
            || self.security.kptr_restrict < current.security.kptr_restrict
            || self.fs.fbe_required < current.fs.fbe_required
            || self.fs.aead_verify_reads < current.fs.aead_verify_reads
        {
            return Err(SysConfigError::SecurityDowngrade("cannot weaken active security invariant"));
        }
        Ok(())
    }
}

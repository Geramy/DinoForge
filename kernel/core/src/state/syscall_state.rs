use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use drv_accel_rocjitsu::RocjitsuSimDevice;
use drv_amdgpu::AmdGpuDevice;
use drv_eth_universal::EthPciDevice;
use drv_intel_e1000e::IntelE1000eDevice;
use drv_iommu::AmdViIommu;
use drv_nvme::NvmeDevice;
use drv_touch_hid::{GoodixGt9xxHw, TouchEngine};
use drv_usb4::Usb4NhiHw;
use drv_usb_xhci::XhciController;
use drv_virtio_gpu::VirtioGpuHw;
use drv_virtio_input::VirtioInputHw;
use drv_virtio_net::VirtioNetDevice;
use drv_wifi_universal::WifiPciDevice;
use kernel_hal::{FrameAllocator, PhysAddr};
use kernel_net::eth_arp::ArpTable;
use kernel_net::offload_compiler::FlexibleOffloadFabric;
use kernel_net::sockets::{MAX_SOCKETS, SocketTable};
use kernel_net::vpp::VppRouteTable;
use runtime_abi::syscall::{
    CapId, ChildExtraFdDesc, GfxSurfaceInfo, NetStatus, StdioSlotDesc, VppStatsAbi,
};

use crate::cap::CapTable;
use crate::demand_elf::DemandAddressSpace;
use crate::elf_audit::StaticAuditReport;
use crate::mm::frame::BitmapFrameAllocator;
use crate::sandbox::{PendingConsentQueue, SandboxContext};
use crate::sched::CoreTopology;
use crate::sync::SpinLock;
use super::{
    ChildProcRecord, DMA_STAGING_SLOTS, FaultHandlerConfig, GfxLayerSlot, KernelCoherentDma,
    MAX_CHILD_PROCS, MAX_GFX_LAYERS, MAX_USER_THREADS, ProcessControlBlock, ProcessMm,
    SharedVmoKey, SharedVmoRegistry, UserThreadRecord, VmoBacking,
};

pub(crate) struct ActiveSyscallState {
    pub(crate) devices_ptr: usize,
    pub(crate) alloc_ptr: usize,
    pub(crate) hhdm_offset: u64,
    pub(crate) caps: CapTable,
    pub(crate) topo: Option<CoreTopology>,
    pub(crate) accel: Option<RocjitsuSimDevice<KernelCoherentDma>>,
    pub(crate) amd_gpu_hw: Option<AmdGpuDevice<KernelCoherentDma>>,
    pub(crate) accel_queues_mask: u32,
    pub(crate) iommu: AmdViIommu,
    pub(crate) virtio_gpu: Option<(VirtioGpuHw, u32)>,
    pub(crate) nvme_hw: Option<NvmeDevice<KernelCoherentDma>>,
    pub(crate) xhci_hw: Option<XhciController>,
    pub(crate) eth_pci: Option<EthPciDevice>,
    pub(crate) e1000e_nic: Option<IntelE1000eDevice<KernelCoherentDma>>,
    pub(crate) virtio_net: Option<VirtioNetDevice<KernelCoherentDma>>,
    pub(crate) wifi_pci: Option<WifiPciDevice>,
    pub(crate) usb4_nhi: Option<Usb4NhiHw>,
    pub(crate) arp_table: ArpTable,
    pub(crate) sockets: SocketTable,
    pub(crate) socket_cap_slots: [Option<CapId>; MAX_SOCKETS],
    pub(crate) socket_cap_slots_ext: Vec<Option<CapId>>,
    pub(crate) socket_cap_aliases: BTreeMap<u32, usize>,
    pub(crate) socket_slot_refs: [u16; MAX_SOCKETS],
    pub(crate) socket_slot_refs_ext: Vec<u16>,
    pub(crate) sysconfig_net_epoch: u64,
    pub(crate) next_ephemeral_port: u16,
    pub(crate) dhcp_dns_ip: [u8; 4],
    pub(crate) net_status: NetStatus,
    pub(crate) vpp_routes: VppRouteTable,
    pub(crate) offload_fabric: FlexibleOffloadFabric,
    pub(crate) vpp_stats: VppStatsAbi,
    pub(crate) proc_args: [u8; 128],
    pub(crate) proc_args_len: usize,
    pub(crate) proc_args_ext: Vec<u8>,
    pub(crate) proc_env: [u8; 256],
    pub(crate) proc_env_len: usize,
    pub(crate) proc_env_ext: Vec<u8>,
    pub(crate) stdio_handles: [u32; 3],
    pub(crate) stdio_slots: [StdioSlotDesc; 3],
    pub(crate) extra_fds: Vec<ChildExtraFdDesc>,
    pub(crate) cwd: [u8; 64],
    pub(crate) cwd_len: usize,
    pub(crate) cwd_ext: Option<String>,
    pub(crate) demand_aspace: DemandAddressSpace,
    pub(crate) fault_handler: Option<FaultHandlerConfig>,
    pub(crate) processes: BTreeMap<u32, ProcessControlBlock>,
    pub(crate) active_pid: u32,
    pub(crate) active_mm: Option<Arc<SpinLock<ProcessMm>>>,
    pub(crate) vmo_store: BTreeMap<u64, VmoBacking>,
    pub(crate) va_to_vmo: BTreeMap<u64, (u64, u64, usize)>,
    pub(crate) shared_ro_vmos: SharedVmoRegistry,
    pub(crate) shared_ro_va_map: BTreeMap<u64, SharedVmoKey>,
    pub(crate) child_procs: [Option<ChildProcRecord>; MAX_CHILD_PROCS],
    pub(crate) child_procs_ext: Vec<Option<ChildProcRecord>>,
    pub(crate) next_child_pid: u32,
    pub(crate) threads: [Option<UserThreadRecord>; MAX_USER_THREADS],
    pub(crate) threads_ext: Vec<Option<UserThreadRecord>>,
    pub(crate) gfx_info: GfxSurfaceInfo,
    pub(crate) gfx_fb_virt: u64,
    pub(crate) gfx_backbuf_virt: u64,
    pub(crate) gfx_rotation_deg: u16,
    pub(crate) gfx_phys_w: u32,
    pub(crate) gfx_phys_h: u32,
    pub(crate) gfx_phys_stride: u32,
    pub(crate) gfx_wallpaper_virt: u64,
    pub(crate) gfx_wallpaper_key: (u32, u32, u32, u32),
    pub(crate) gfx_cursor_pos: Option<(u32, u32)>,
    pub(crate) gfx_layers: [GfxLayerSlot; MAX_GFX_LAYERS],
    pub(crate) gfx_active_layer: u8,
    pub(crate) gfx_damage: Option<(u32, u32, u32, u32)>,
    pub(crate) gfx_frames_rendered: u64,
    pub(crate) next_user_mmap_va: u64,
    pub(crate) next_dma_iova: u64,
    pub(crate) active_sandbox: SandboxContext,
    pub(crate) consent_queue: PendingConsentQueue,
    pub(crate) active_app_id: [u8; 24],
    pub(crate) active_app_id_len: usize,
    pub(crate) active_audit: Option<StaticAuditReport>,
    pub(crate) active_has_manifest: bool,
    pub(crate) active_revoked: bool,
    pub(crate) virtio_inputs: [Option<VirtioInputHw>; 2],
    pub(crate) touch_engine: TouchEngine<GoodixGt9xxHw>,
    pub(crate) futex_wakes: u64,
    pub(crate) reclaimed_frames_total: usize,
    pub(crate) dma_staging_bufs: [Option<(u64, usize)>; DMA_STAGING_SLOTS],
    pub(crate) dma_staging_next: usize,
}

impl ActiveSyscallState {
    pub(crate) fn alloc_ephemeral_port(&mut self) -> u16 {
        let port = self.next_ephemeral_port;
        self.next_ephemeral_port = if port >= 65500 { 49152 } else { port + 1 };
        port
    }

    /// Synchronizes socket & ARP slab limits from active `SysConfig` when RCU epoch advances.
    pub(crate) fn sync_net_slabs_from_sysconfig(&mut self) {
        if !crate::sysconfig_rt::live_slabs_active() {
            return;
        }
        let ep = crate::sysconfig_rt::active_epoch();
        if self.sysconfig_net_epoch != ep {
            self.sockets
                .set_limits(crate::sysconfig_rt::current_net_slab_limits());
            self.arp_table
                .set_max_entries(crate::sysconfig_rt::current_arp_cache_limit());
            self.sysconfig_net_epoch = ep;
        }
    }

    pub(crate) fn get_socket_cap_slot(&self, sock_idx: usize) -> Option<CapId> {
        if sock_idx < MAX_SOCKETS {
            self.socket_cap_slots[sock_idx]
        } else {
            self.socket_cap_slots_ext
                .get(sock_idx - MAX_SOCKETS)
                .copied()
                .flatten()
        }
    }

    pub(crate) fn set_socket_cap_slot(&mut self, sock_idx: usize, cap: Option<CapId>) {
        if sock_idx < MAX_SOCKETS {
            self.socket_cap_slots[sock_idx] = cap;
        } else {
            let ext_idx = sock_idx - MAX_SOCKETS;
            if ext_idx >= self.socket_cap_slots_ext.len() {
                if cap.is_none() {
                    return;
                }
                self.socket_cap_slots_ext.resize(ext_idx + 1, None);
            }
            self.socket_cap_slots_ext[ext_idx] = cap;
        }
    }

    pub(crate) fn find_socket_slot(&self, cap: CapId) -> Option<usize> {
        self.socket_cap_slots
            .iter()
            .position(|entry| *entry == Some(cap))
            .or_else(|| {
                self.socket_cap_slots_ext
                    .iter()
                    .position(|entry| *entry == Some(cap))
                    .map(|i| MAX_SOCKETS + i)
            })
            .or_else(|| self.socket_cap_aliases.get(&cap.0).copied())
    }

    pub(crate) fn retain_socket_slot_ref(&mut self, sock_idx: usize) {
        if sock_idx < MAX_SOCKETS {
            self.socket_slot_refs[sock_idx] = self.socket_slot_refs[sock_idx].saturating_add(1);
        } else {
            let ext_idx = sock_idx - MAX_SOCKETS;
            if ext_idx >= self.socket_slot_refs_ext.len() {
                self.socket_slot_refs_ext.resize(ext_idx + 1, 0);
            }
            self.socket_slot_refs_ext[ext_idx] =
                self.socket_slot_refs_ext[ext_idx].saturating_add(1);
        }
    }

    pub(crate) fn release_socket_slot_ref(&mut self, sock_idx: usize) -> bool {
        let refs_zero = if sock_idx < MAX_SOCKETS {
            self.socket_slot_refs[sock_idx] = self.socket_slot_refs[sock_idx].saturating_sub(1);
            self.socket_slot_refs[sock_idx] == 0
        } else {
            let ext_idx = sock_idx - MAX_SOCKETS;
            if let Some(cnt) = self.socket_slot_refs_ext.get_mut(ext_idx) {
                *cnt = cnt.saturating_sub(1);
            }
            self.socket_slot_refs_ext.get(ext_idx).copied().unwrap_or(0) == 0
        };
        self.get_socket_cap_slot(sock_idx).is_none() && refs_zero
    }

    #[inline]
    pub(crate) fn link_socket_alias(&mut self, sock_idx: usize, new_cap: CapId) {
        self.socket_cap_aliases.insert(new_cap.0, sock_idx);
    }

    pub(crate) fn retain_socket_alias(&mut self, sock_idx: usize, new_cap: CapId) {
        self.retain_socket_slot_ref(sock_idx);
        self.socket_cap_aliases.insert(new_cap.0, sock_idx);
    }

    /// Unlinks `cap` from `socket_cap_slots` / `socket_cap_aliases`, returning `Some(sock_idx)`
    /// only when the last open capability referencing `sock_idx` is released.
    pub(crate) fn release_socket_cap_ref(&mut self, cap: CapId) -> Option<usize> {
        let sock_idx = self.find_socket_slot(cap)?;
        let dec = if self.get_socket_cap_slot(sock_idx) == Some(cap) {
            self.set_socket_cap_slot(sock_idx, None);
            false
        } else {
            self.socket_cap_aliases.remove(&cap.0).is_some()
        };
        let ready = if dec {
            self.release_socket_slot_ref(sock_idx)
        } else {
            let zero = if sock_idx < MAX_SOCKETS {
                self.socket_slot_refs[sock_idx] == 0
            } else {
                self.socket_slot_refs_ext.get(sock_idx - MAX_SOCKETS).copied().unwrap_or(0) == 0
            };
            self.get_socket_cap_slot(sock_idx).is_none() && zero
        };
        ready.then_some(sock_idx)
    }

    pub(crate) fn effective_max_child_procs(&self) -> usize {
        if crate::sysconfig_rt::live_slabs_active() {
            (crate::sysconfig_rt::live_hooks()
                .max_tasks
                .load(Ordering::Acquire) as usize)
                .clamp(MAX_CHILD_PROCS, 4096)
        } else {
            MAX_CHILD_PROCS
        }
    }

    #[allow(dead_code)]
    pub(crate) fn effective_max_threads(&self) -> usize {
        if crate::sysconfig_rt::live_slabs_active() {
            (crate::sysconfig_rt::live_hooks()
                .max_threads
                .load(Ordering::Acquire) as usize)
                .clamp(MAX_USER_THREADS, 8192)
        } else {
            MAX_USER_THREADS
        }
    }

    pub(crate) fn alloc_child_proc_slot(&mut self, rec: ChildProcRecord) -> bool {
        let cap = self.effective_max_child_procs();
        for slot in self.child_procs.iter_mut().take(cap) {
            if slot.is_none() {
                *slot = Some(rec);
                return true;
            }
        }
        if cap <= MAX_CHILD_PROCS {
            return false;
        }
        let ext_cap = cap - MAX_CHILD_PROCS;
        for slot in self.child_procs_ext.iter_mut().take(ext_cap) {
            if slot.is_none() {
                *slot = Some(rec);
                return true;
            }
        }
        if self.child_procs_ext.len() < ext_cap {
            self.child_procs_ext.push(Some(rec));
            return true;
        }
        false
    }

    pub(crate) fn mark_child_proc_exited(&mut self, pid: u32, exit_code: isize) -> bool {
        for rec in self
            .child_procs
            .iter_mut()
            .chain(self.child_procs_ext.iter_mut())
            .flatten()
        {
            if rec.pid == pid {
                rec.exited = true;
                rec.exit_code = exit_code;
                return true;
            }
        }
        false
    }

    pub(crate) fn remove_child_proc_pid(&mut self, pid: u32) {
        for slot in self
            .child_procs
            .iter_mut()
            .chain(self.child_procs_ext.iter_mut())
        {
            if slot.is_some_and(|r| r.pid == pid) {
                *slot = None;
            }
        }
    }

    pub(crate) fn has_free_child_proc_slot(&self) -> bool {
        let cap = self.effective_max_child_procs();
        if self.child_procs.iter().take(cap).any(|s| s.is_none()) {
            return true;
        }
        if cap <= MAX_CHILD_PROCS {
            return false;
        }
        let ext_cap = cap - MAX_CHILD_PROCS;
        self.child_procs_ext.iter().take(ext_cap).any(|s| s.is_none())
            || self.child_procs_ext.len() < ext_cap
    }

    pub(crate) fn child_proc_slot_len(&self) -> usize {
        self.child_procs.len() + self.child_procs_ext.len()
    }

    pub(crate) fn get_child_proc_at(&self, idx: usize) -> Option<ChildProcRecord> {
        if idx < MAX_CHILD_PROCS {
            self.child_procs[idx]
        } else {
            self.child_procs_ext
                .get(idx - MAX_CHILD_PROCS)
                .copied()
                .flatten()
        }
    }

    pub(crate) fn clear_child_proc_at(&mut self, idx: usize) {
        if idx < MAX_CHILD_PROCS {
            self.child_procs[idx] = None;
        } else if let Some(slot) = self.child_procs_ext.get_mut(idx - MAX_CHILD_PROCS) {
            *slot = None;
        }
    }

    pub(crate) fn mark_thread_exited(&mut self, tid: u32, exit_value: isize) -> bool {
        for rec in self
            .threads
            .iter_mut()
            .chain(self.threads_ext.iter_mut())
            .flatten()
        {
            if rec.tid == tid {
                rec.exited = true;
                rec.exit_value = exit_value;
                return true;
            }
        }
        false
    }

    pub(crate) fn reclaim_dma_staging_slot(&mut self, slot_idx: usize, page_size: usize) {
        if self.alloc_ptr == 0 || slot_idx >= DMA_STAGING_SLOTS {
            return;
        }
        if let Some((phys_base, pages)) = self.dma_staging_bufs[slot_idx].take() {
            let alloc = unsafe { &mut *(self.alloc_ptr as *mut BitmapFrameAllocator) };
            for p in 0..pages {
                alloc.dealloc_frame(PhysAddr::new(phys_base + (p * page_size) as u64));
            }
            self.reclaimed_frames_total = self.reclaimed_frames_total.saturating_add(pages);
        }
    }

    pub(crate) fn reclaim_all_dma_staging(&mut self, page_size: usize) {
        for i in 0..DMA_STAGING_SLOTS {
            self.reclaim_dma_staging_slot(i, page_size);
        }
    }
}

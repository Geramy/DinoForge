use alloc::string::String;
use kernel_hal::{Arch, FrameAllocator, PageTable, PhysAddr, VirtAddr};

use crate::elf_audit::StaticAuditReport;
use crate::mm::frame::BitmapFrameAllocator;
use crate::sandbox::SandboxContext;
use super::ActiveSyscallState;

impl ActiveSyscallState {
    /// Returns the active process working directory (supporting `>= 256`-byte paths).
    pub(crate) fn active_cwd_str(&self) -> &str {
        if let Some(ref ext) = self.cwd_ext {
            ext.as_str()
        } else {
            core::str::from_utf8(&self.cwd[..self.cwd_len.min(self.cwd.len())]).unwrap_or("/")
        }
    }

    /// Per-PID sandbox lookup falling back to `active_sandbox` when `pid == 0` or missing.
    #[allow(dead_code)]
    pub(crate) fn sandbox_for(&self, pid: u32) -> &SandboxContext {
        if pid != 0
            && let Some(pcb) = self.processes.get(&pid)
        {
            return &pcb.sandbox;
        }
        &self.active_sandbox
    }

    /// Per-PID mutable sandbox lookup falling back to `active_sandbox` when `pid == 0` or missing.
    #[allow(dead_code)]
    pub(crate) fn sandbox_mut_for(&mut self, pid: u32) -> &mut SandboxContext {
        if pid != 0
            && let Some(pcb) = self.processes.get_mut(&pid)
        {
            return &mut pcb.sandbox;
        }
        &mut self.active_sandbox
    }

    /// Per-PID working directory lookup falling back to `active_cwd_str()`.
    pub(crate) fn cwd_str_for(&self, pid: u32) -> &str {
        if pid != 0
            && let Some(pcb) = self.processes.get(&pid)
        {
            return pcb.cwd.as_str();
        }
        self.active_cwd_str()
    }

    /// Per-PID working directory update (also keeping legacy `cwd`/`cwd_ext` synced for active PID).
    #[allow(dead_code)]
    pub(crate) fn set_cwd_str_for(&mut self, pid: u32, path: &str) {
        let mut update_active = pid == 0 || pid == self.active_pid;
        if pid != 0
            && let Some(pcb) = self.processes.get_mut(&pid)
        {
            pcb.cwd.clear();
            pcb.cwd.push_str(path);
        } else {
            update_active = true;
        }
        if update_active {
            let bytes = path.as_bytes();
            if bytes.len() <= self.cwd.len() {
                self.cwd[..bytes.len()].copy_from_slice(bytes);
                self.cwd_len = bytes.len();
                self.cwd_ext = None;
            } else {
                self.cwd_len = 0;
                self.cwd_ext = Some(String::from(path));
            }
        }
    }

    /// Per-PID `app_id` lookup falling back to `active_app_id`.
    #[allow(dead_code)]
    pub(crate) fn app_id_for(&self, pid: u32) -> &str {
        if pid != 0
            && let Some(pcb) = self.processes.get(&pid)
        {
            return pcb.app_id.as_str();
        }
        core::str::from_utf8(
            &self.active_app_id[..self.active_app_id_len.min(self.active_app_id.len())],
        )
        .unwrap_or("")
    }

    /// Per-PID revocation check falling back to `active_revoked`.
    #[allow(dead_code)]
    pub(crate) fn is_revoked_for(&self, pid: u32) -> bool {
        if pid != 0
            && let Some(pcb) = self.processes.get(&pid)
        {
            return pcb.revoked;
        }
        self.active_revoked
    }

    /// Per-PID revocation update (also keeping `active_revoked` synced when targeting active PID).
    #[allow(dead_code)]
    pub(crate) fn set_revoked_for(&mut self, pid: u32, revoked: bool) {
        let mut update_active = pid == 0 || pid == self.active_pid;
        if pid != 0
            && let Some(pcb) = self.processes.get_mut(&pid)
        {
            pcb.revoked = revoked;
        } else {
            update_active = true;
        }
        if update_active {
            self.active_revoked = revoked;
        }
    }

    /// Per-PID manifest presence lookup falling back to `active_has_manifest`.
    #[allow(dead_code)]
    pub(crate) fn has_manifest_for(&self, pid: u32) -> bool {
        if pid != 0
            && let Some(pcb) = self.processes.get(&pid)
        {
            return pcb.has_manifest;
        }
        self.active_has_manifest
    }

    /// Per-PID static audit report lookup falling back to `active_audit`.
    #[allow(dead_code)]
    pub(crate) fn audit_for(&self, pid: u32) -> Option<StaticAuditReport> {
        if pid != 0
            && let Some(pcb) = self.processes.get(&pid)
        {
            return pcb.audit;
        }
        self.active_audit
    }

    fn free_removed_vmo_backing(&mut self, removed: crate::state::VmoBacking) {
        if self.alloc_ptr == 0 {
            return;
        }
        let alloc = unsafe { &mut *(self.alloc_ptr as *mut BitmapFrameAllocator) };
        let mut freed = 0usize;
        for pa in removed.pages.into_iter().flatten() {
            alloc.dealloc_frame(pa);
            freed += 1;
        }
        if let Some(contig) = removed.contiguous_phys
            && removed.contig_page_count > 0
        {
            let ps = removed.page_size as u64;
            for i in 0..removed.contig_page_count {
                alloc.dealloc_frame(PhysAddr::new(contig.as_u64() + (i as u64) * ps));
                freed += 1;
            }
        }
        self.reclaimed_frames_total = self.reclaimed_frames_total.saturating_add(freed);
    }

    /// Decrements `VmoBacking::map_refcount` for `vmo_key` and frees its physical frames back to
    /// `BitmapFrameAllocator` ONLY when no active mappings or open memfd handles remain.
    pub(crate) fn release_vmo_mapping(&mut self, vmo_key: u64) {
        let should_remove = if let Some(b) = self.vmo_store.get_mut(&vmo_key) {
            b.map_refcount = b.map_refcount.saturating_sub(1);
            b.map_refcount == 0 && b.fd_refcount == 0
        } else {
            false
        };
        if !should_remove {
            return;
        }
        if let Some(removed) = self.vmo_store.remove(&vmo_key) {
            self.free_removed_vmo_backing(removed);
        }
    }

    /// Increments `VmoBacking::fd_refcount` for an open `CapObject::Memfd` handle.
    pub(crate) fn retain_memfd_ref(&mut self, vmo_key: u64) {
        if let Some(b) = self.vmo_store.get_mut(&vmo_key) {
            b.fd_refcount = b.fd_refcount.saturating_add(1);
        }
    }

    /// Decrements `VmoBacking::fd_refcount` for a closed/dropped `CapObject::Memfd` handle and
    /// reclaims its physical frames once `fd_refcount == 0 && map_refcount == 0`.
    pub(crate) fn release_memfd_ref(&mut self, vmo_key: u64) {
        let should_remove = if let Some(b) = self.vmo_store.get_mut(&vmo_key) {
            b.fd_refcount = b.fd_refcount.saturating_sub(1);
            b.fd_refcount == 0 && b.map_refcount == 0
        } else {
            false
        };
        if !should_remove {
            return;
        }
        if let Some(removed) = self.vmo_store.remove(&vmo_key) {
            self.free_removed_vmo_backing(removed);
        }
    }

    /// Releases all shared read-only VMO mappings tracked for the active process, unmapping them
    /// from `pt` before `pt.reclaim_lower_half` runs so shared frames are never double-freed.
    pub(crate) fn release_active_shared_ro_pages<A: Arch>(&mut self, pt: &mut A::PageTable) {
        let va_map = core::mem::take(&mut self.shared_ro_va_map);
        let alloc_ptr = self.alloc_ptr;
        for (va, key) in va_map {
            let _ = pt.unmap(VirtAddr::new(va));
            if let Some(pa) = self.shared_ro_vmos.release(&key)
                && alloc_ptr != 0
            {
                let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
                alloc.dealloc_frame(pa);
                self.reclaimed_frames_total = self.reclaimed_frames_total.saturating_add(1);
            }
        }
        let vmo_maps = core::mem::take(&mut self.va_to_vmo);
        for (va_base, (vmo_key, mapped_len, page_size)) in vmo_maps {
            let ps = page_size.max(1) as u64;
            let pages = (mapped_len as usize).div_ceil(ps as usize);
            for p in 0..pages {
                let _ = pt.unmap(VirtAddr::new(va_base + (p as u64) * ps));
            }
            self.release_vmo_mapping(vmo_key);
        }
    }
}


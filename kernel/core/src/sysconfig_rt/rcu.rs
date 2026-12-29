use super::hooks::{
    ACTIVE_GENERATION, ACTIVE_KERNEL_RO_VA, ACTIVE_PHYS_PA, ACTIVE_SLOT, AlignedSysConfigPage,
    LIVE_SLABS_ACTIVE, PENDING_GENERATION, RCU_EPOCH, STATUS_FLAGS, SYSCONFIG_LIVE, WRITE_LOCK,
    read_slot_blob, set_system_ram_bytes, slot_bytes_ptr, write_slot_page,
};
use super::subsystems::sync_live_subsystems;
use super::types::{
    KERNEL_SYSCONFIG_RO_VA_BASE, SYSCONFIG_BOOT_HANDOFF_MAGIC, SysConfigBootHandoff,
    SysConfigBootInitReport, SysConfigSwapReport,
};
use super::verify::detect_reboot_required;
use crate::mm::frame::BitmapFrameAllocator;
use core::sync::atomic::Ordering;
use kernel_hal::{Arch, FrameAllocator, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr};
use runtime_abi::sysconfig::SysConfigBlob;
use runtime_abi::syscall::{
    SYSCONFIG_STATUS_BOOT_LKG_FALLBACK, SYSCONFIG_STATUS_HW_RO_MAPPED,
    SYSCONFIG_STATUS_REBOOT_REQUIRED, SYSCONFIG_STATUS_SIGNED_VERIFIED,
};

/// Performs an atomic RCU epoch swap and maps the newly active `SysConfigBlob` into hardware
/// read-only (`PageFlags::KERNEL_RO`, `R--`) memory when `alloc_ptr != 0`.
pub fn apply_verified_blob<A: Arch>(
    candidate: SysConfigBlob,
    alloc_ptr: usize,
    hhdm_offset: u64,
    signed_verified: bool,
    boot_lkg_fallback: bool,
) -> Result<SysConfigSwapReport, &'static str> {
    let _guard = WRITE_LOCK.lock();

    let cur_slot = ACTIVE_SLOT.load(Ordering::Acquire) & 1;
    let next_slot = 1 - cur_slot;
    let prev_blob = unsafe { read_slot_blob(cur_slot) };
    let reboot_required = detect_reboot_required(&prev_blob, &candidate);

    let next_page = AlignedSysConfigPage::from_blob(&candidate);
    unsafe { write_slot_page(next_slot, next_page) };

    let mut phys_pa = 0u64;
    let mut kernel_ro_va = 0u64;
    let mut hw_ro_mapped = false;

    if alloc_ptr != 0 {
        let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
        let Some(frame) = alloc.alloc_frame() else {
            return Err("out of frames for R-- sysconfig page");
        };
        phys_pa = frame.as_u64();
        let hhdm_dst = (hhdm_offset.wrapping_add(phys_pa)) as *mut u8;
        unsafe {
            A::fast_zero(hhdm_dst, A::PAGE_SIZE);
            core::ptr::copy_nonoverlapping(
                slot_bytes_ptr(next_slot),
                hhdm_dst,
                core::mem::size_of::<SysConfigBlob>(),
            );
        }

        let target_va = KERNEL_SYSCONFIG_RO_VA_BASE + (next_slot as u64) * (A::PAGE_SIZE as u64);
        let mut pt = A::active_page_table();
        let _ = pt.unmap(VirtAddr::new(target_va));
        if pt
            .map(
                VirtAddr::new(target_va),
                PhysAddr::new(phys_pa),
                PageFlags::KERNEL_RO,
                PageSize::Base,
                alloc,
            )
            .is_err()
        {
            alloc.dealloc_frame(frame);
            return Err("failed to map R-- sysconfig page");
        }
        <A::PageTable as PageTable>::flush_page_local(VirtAddr::new(target_va));
        A::flush_tlb_shootdown_ipi();
        kernel_ro_va = target_va;
        hw_ro_mapped = true;
    }

    let prev_flags = STATUS_FLAGS.load(Ordering::Acquire);
    let mut new_flags = prev_flags & SYSCONFIG_STATUS_REBOOT_REQUIRED;
    if reboot_required {
        new_flags |= SYSCONFIG_STATUS_REBOOT_REQUIRED;
    }
    if boot_lkg_fallback {
        new_flags |= SYSCONFIG_STATUS_BOOT_LKG_FALLBACK;
    }
    if signed_verified {
        new_flags |= SYSCONFIG_STATUS_SIGNED_VERIFIED;
    }
    if hw_ro_mapped {
        new_flags |= SYSCONFIG_STATUS_HW_RO_MAPPED;
    }

    let old_pa = ACTIVE_PHYS_PA.load(Ordering::Acquire);
    let new_epoch = RCU_EPOCH.load(Ordering::Acquire).wrapping_add(1).max(1);
    SYSCONFIG_LIVE.update(&candidate, new_epoch);
    LIVE_SLABS_ACTIVE.store(true, Ordering::Release);
    ACTIVE_PHYS_PA.store(phys_pa, Ordering::Release);
    ACTIVE_KERNEL_RO_VA.store(kernel_ro_va, Ordering::Release);
    ACTIVE_GENERATION.store(candidate.header.generation, Ordering::Release);
    STATUS_FLAGS.store(new_flags, Ordering::Release);
    PENDING_GENERATION.store(0, Ordering::Release);

    core::sync::atomic::fence(Ordering::Release);
    ACTIVE_SLOT.store(next_slot, Ordering::Release);
    RCU_EPOCH.store(new_epoch, Ordering::Release);

    if hw_ro_mapped && alloc_ptr != 0 {
        let old_va = KERNEL_SYSCONFIG_RO_VA_BASE + (cur_slot as u64) * (A::PAGE_SIZE as u64);
        let mut pt = A::active_page_table();
        if pt.unmap(VirtAddr::new(old_va)).is_ok() {
            <A::PageTable as PageTable>::flush_page_local(VirtAddr::new(old_va));
            A::flush_tlb_shootdown_ipi();
        }
        if old_pa != 0 {
            let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
            alloc.dealloc_frame(PhysAddr::new(old_pa));
        }
    }
    drop(_guard);

    sync_live_subsystems();

    Ok(SysConfigSwapReport {
        generation: candidate.header.generation,
        rcu_epoch: new_epoch,
        kernel_ro_va,
        phys_pa,
        reboot_required,
        hw_ro_mapped,
        signed_verified,
    })
}

/// Initializes kernel `R--` `SysConfig` state from the bootloader's [`SysConfigBootHandoff`]
/// (or a safe baseline when the ESP had no `SYSCONFIG.BIN`).
pub fn init_from_boot_handoff<A: Arch>(
    handoff_vaddr: Option<u64>,
    alloc_ptr: usize,
    hhdm_offset: u64,
    fallback_ram_bytes: u64,
) -> SysConfigBootInitReport {
    let release_mode = !cfg!(debug_assertions);
    let handoff_opt = handoff_vaddr.and_then(|va| {
        if va == 0 {
            return None;
        }
        let h = unsafe { core::ptr::read_unaligned(va as *const SysConfigBootHandoff) };
        if h.magic != SYSCONFIG_BOOT_HANDOFF_MAGIC {
            return None;
        }
        let ram = h.usable_ram_bytes.max(fallback_ram_bytes);
        if h.blob.validate_bounds_and_ram_with_release(ram, release_mode).is_err()
            || h.blob.verify_payload_sha256().is_err()
        {
            return None;
        }
        Some((h, ram))
    });

    if let Some((h, ram)) = handoff_opt {
        set_system_ram_bytes(ram);
        let signed = h.signed_verified != 0;
        let fallback = h.fallback_used != 0;
        if let Ok(rep) = apply_verified_blob::<A>(h.blob, alloc_ptr, hhdm_offset, signed, fallback) {
            return SysConfigBootInitReport {
                handoff_present: true,
                fallback_used: fallback,
                signed_verified: signed,
                generation: rep.generation,
                usable_ram_bytes: ram,
                kernel_ro_va: rep.kernel_ro_va,
            };
        }
    }

    let ram = fallback_ram_bytes.max(runtime_abi::sysconfig::SYSCONFIG_MIN_SYSTEM_RAM_BYTES);
    set_system_ram_bytes(ram);
    let mut base = SysConfigBlob::baseline_for_ram(ram);
    base.seal_payload_sha256();
    let kernel_ro_va = apply_verified_blob::<A>(base, alloc_ptr, hhdm_offset, false, false)
        .map(|r| r.kernel_ro_va)
        .unwrap_or(0);
    SysConfigBootInitReport {
        handoff_present: false,
        fallback_used: false,
        signed_verified: false,
        generation: base.header.generation,
        usable_ram_bytes: ram,
        kernel_ro_va,
    }
}
